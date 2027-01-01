package com.local.landrop

import android.Manifest
import android.content.ContentUris
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.util.Base64
import android.util.LruCache
import android.util.Size
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.text.Collator
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class LocalMediaItem(
    val id: String,
    val uri: String,
    val name: String,
    val relPath: String,
    val kind: String,
    val size: Long,
    val mtime: Long,
    val mime: String,
    val source: String,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("uri", uri)
        .put("name", name)
        .put("relPath", relPath)
        .put("kind", kind)
        .put("size", size)
        .put("sizeText", formatSize(size))
        .put("mtime", mtime)
        .put("mime", mime)
        .put("source", source)
}

/**
 * In-app MediaStore / SharedBox / SAF folder browser so Android never needs to
 * bounce the user out to an inconsistent system picker unless explicitly requested.
 */
class MediaBrowser(
    private val context: Context,
    private val fileStore: FileStore,
) {
    companion object {
        private const val PREF_SCAN_DIRS = "recent_scan_dirs"
        private const val PREF_RECENT_USED = "recent_used_files"
        private const val MAX_SCAN_DIRS = 6
        private const val MAX_RECENT_USED = 20
        private val DEFAULT_SCAN_DIRS = listOf("Download", "Documents")
        const val DEFAULT_SORT = "time_desc"
    }

    private val resolver = context.contentResolver
    private val prefs = context.getSharedPreferences(LanDropEngine.PREFS, Context.MODE_PRIVATE)
    private val thumbCache = LruCache<String, String>(64)
    private val zhCollator: Collator = Collator.getInstance(Locale.CHINA).apply {
        strength = Collator.PRIMARY
    }
    private val recentLock = Any()

    private fun normalizeSort(sort: String?): String = when (sort) {
        "time_asc", "name_asc", "name_desc", "time_desc" -> sort
        else -> DEFAULT_SORT
    }

    private fun compareNames(a: String, b: String): Int {
        val cmp = synchronized(zhCollator) { zhCollator.compare(a, b) }
        return if (cmp != 0) cmp else a.lowercase(Locale.ROOT).compareTo(b.lowercase(Locale.ROOT))
    }

    private fun sortItems(items: List<LocalMediaItem>, sort: String): List<LocalMediaItem> =
        when (normalizeSort(sort)) {
            "time_asc" -> items.sortedWith(compareBy<LocalMediaItem> { it.mtime }.thenComparator { a, b -> compareNames(a.name, b.name) })
            "name_asc" -> items.sortedWith { a, b -> compareNames(a.name, b.name) }
            "name_desc" -> items.sortedWith { a, b -> compareNames(b.name, a.name) }
            else -> items.sortedWith(compareByDescending<LocalMediaItem> { it.mtime }.thenComparator { a, b -> compareNames(a.name, b.name) })
        }

    private fun sortFiles(files: List<File>, sort: String): List<File> =
        when (normalizeSort(sort)) {
            "time_asc" -> files.sortedWith(compareBy<File> { it.lastModified() }.thenComparator { a, b -> compareNames(a.name, b.name) })
            "name_asc" -> files.sortedWith { a, b -> compareNames(a.name, b.name) }
            "name_desc" -> files.sortedWith { a, b -> compareNames(b.name, a.name) }
            else -> files.sortedWith(compareByDescending<File> { it.lastModified() }.thenComparator { a, b -> compareNames(a.name, b.name) })
        }

    private fun mediaStoreOrderBy(sort: String): String = when (normalizeSort(sort)) {
        "time_asc" -> "${MediaStore.MediaColumns.DATE_MODIFIED} ASC"
        "name_asc" -> "${MediaStore.MediaColumns.DISPLAY_NAME} COLLATE NOCASE ASC"
        "name_desc" -> "${MediaStore.MediaColumns.DISPLAY_NAME} COLLATE NOCASE DESC"
        else -> "${MediaStore.MediaColumns.DATE_MODIFIED} DESC"
    }

    private fun formatTimeAgo(tsMs: Long): String {
        if (tsMs <= 0L) return ""
        val diff = (System.currentTimeMillis() - tsMs).coerceAtLeast(0L)
        val min = diff / 60_000L
        val hr = diff / 3_600_000L
        val day = diff / 86_400_000L
        return when {
            min < 1 -> "刚刚"
            min < 60 -> "$min 分钟前"
            hr < 24 -> "$hr 小时前"
            day == 1L -> "昨天"
            day < 7 -> "$day 天前"
            else -> SimpleDateFormat("MM-dd", Locale.ROOT).format(Date(tsMs))
        }
    }

    private fun sanitizeRelDirName(raw: String): String {
        val norm = raw.replace('\\', '/').trim().trim('/')
        if (norm.isBlank()) return ""
        val parts = norm.split('/').filter { it.isNotBlank() && it != "." && it != ".." }
        if (parts.isEmpty()) return ""
        val clean = parts.joinToString("/")
        val lower = clean.lowercase(Locale.ROOT)
        if (lower == "android/data" || lower.startsWith("android/data/") ||
            lower == "android/obb" || lower.startsWith("android/obb/")
        ) return ""
        return clean
    }

    fun getRecentScanDirs(): List<String> {
        val raw = prefs.getString(PREF_SCAN_DIRS, null) ?: return DEFAULT_SCAN_DIRS
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return DEFAULT_SCAN_DIRS
        val out = ArrayList<String>()
        val seen = HashSet<String>()
        for (i in 0 until arr.length()) {
            val clean = sanitizeRelDirName(arr.optString(i, ""))
            if (clean.isBlank()) continue
            val key = clean.lowercase(Locale.ROOT)
            if (seen.add(key)) out.add(clean)
            if (out.size >= MAX_SCAN_DIRS) break
        }
        return if (out.isEmpty()) DEFAULT_SCAN_DIRS else out
    }

    fun setRecentScanDirs(rawDirs: List<String>): List<String> {
        val granted = hasAllFilesAccess()
        val out = ArrayList<String>()
        val seen = HashSet<String>()
        for (entry in rawDirs) {
            val clean = sanitizeRelDirName(entry)
            if (clean.isBlank()) continue
            val finalRel = if (granted) {
                val f = runCatching { fileStore.resolveManagedPath(clean, forbidAndroidData = true) }.getOrNull()
                if (f == null || !f.isDirectory || fileStore.isRestrictedAndroidPath(f)) continue
                val rel = fileStore.relativeToStorage(f)
                if (rel.isBlank()) continue
                rel
            } else {
                clean
            }
            val key = finalRel.lowercase(Locale.ROOT)
            if (seen.add(key)) out.add(finalRel)
            if (out.size >= MAX_SCAN_DIRS) break
        }
        val saved = if (out.isEmpty()) DEFAULT_SCAN_DIRS else out
        val arr = JSONArray()
        saved.forEach { arr.put(it) }
        prefs.edit().putString(PREF_SCAN_DIRS, arr.toString()).apply()
        return saved
    }

    fun recordRecentFile(
        uri: String,
        name: String,
        relPath: String = "",
        size: Long = 0L,
        source: String = "media",
    ) {
        if (uri.isBlank() || name.isBlank()) return
        synchronized(recentLock) {
            val raw = prefs.getString(PREF_RECENT_USED, null)
            val prev = raw?.let { runCatching { JSONArray(it) }.getOrNull() } ?: JSONArray()
            val next = JSONArray()
            next.put(
                JSONObject()
                    .put("uri", uri)
                    .put("name", name)
                    .put("relPath", relPath)
                    .put("size", size.coerceAtLeast(0L))
                    .put("source", source)
                    .put("kind", guessKind(name, ""))
                    .put("mime", guessMime(name))
                    .put("usedAt", System.currentTimeMillis())
            )
            for (i in 0 until prev.length()) {
                if (next.length() >= MAX_RECENT_USED) break
                val o = prev.optJSONObject(i) ?: continue
                val oUri = o.optString("uri", "")
                val oRel = o.optString("relPath", "")
                val oSrc = o.optString("source", "")
                if (oUri.isBlank() || oUri == uri) continue
                if (relPath.isNotBlank() && oRel == relPath && oSrc == source) continue
                next.put(o)
            }
            prefs.edit().putString(PREF_RECENT_USED, next.toString()).apply()
        }
    }

    fun listRecommended(query: String = "", limit: Int = 8): JSONObject {
        val q = query.trim().lowercase(Locale.ROOT)
        val granted = hasAllFilesAccess()
        val scanDirs = getRecentScanDirs()

        data class Candidate(
            val item: LocalMediaItem,
            val usedAt: Long,
            val folderTag: String,
        )

        val byKey = LinkedHashMap<String, Candidate>()

        // 1. Recently used LanDrop files LRU
        val recentArr = synchronized(recentLock) {
            prefs.getString(PREF_RECENT_USED, null)?.let { runCatching { JSONArray(it) }.getOrNull() } ?: JSONArray()
        }
        val root = if (granted) fileStore.externalStorageRoot() else null
        for (i in 0 until recentArr.length()) {
            val o = recentArr.optJSONObject(i) ?: continue
            val uriStr = o.optString("uri", "")
            val name = o.optString("name", "")
            val relPath = o.optString("relPath", "")
            val source = o.optString("source", "media")
            val usedAt = o.optLong("usedAt", 0L)
            if (uriStr.isBlank() || name.isBlank()) continue
            if (q.isNotEmpty() && !name.lowercase(Locale.ROOT).contains(q) && !relPath.lowercase(Locale.ROOT).contains(q)) {
                continue
            }
            val parsed = runCatching { Uri.parse(uriStr) }.getOrNull() ?: continue
            var size = o.optLong("size", 0L).coerceAtLeast(0L)
            var mtime = usedAt
            var dedupeKey = uriStr
            var folderTag = "最近使用"

            if (source == "shared" || uriStr.startsWith("shared:")) {
                val rel = relPath.ifBlank { uriStr.removePrefix("shared:") }
                val entry = fileStore.findSharedEntry(rel) ?: continue
                entry.file?.let {
                    size = it.length().coerceAtLeast(0L)
                    mtime = it.lastModified()
                }
                folderTag = "共享箱"
                dedupeKey = "shared:$rel"
            } else if (parsed.scheme == "file" && !parsed.path.isNullOrBlank()) {
                if (!granted) continue
                val f = File(parsed.path!!)
                if (!f.isFile || !f.canRead() || fileStore.isRestrictedAndroidPath(f)) continue
                size = f.length().coerceAtLeast(0L)
                mtime = f.lastModified()
                val rel = if (root != null) fileStore.relativeToStorage(f) else relPath
                dedupeKey = if (rel.isNotBlank()) "fs:$rel" else uriStr
                folderTag = "最近使用"
            } else if (parsed.scheme == "content") {
                val exists = runCatching {
                    resolver.query(parsed, arrayOf(MediaStore.MediaColumns._ID), null, null, null)?.use { it.moveToFirst() } ?: false
                }.getOrDefault(false)
                if (!exists) continue
                folderTag = "最近使用"
            } else {
                continue
            }

            byKey[dedupeKey] = Candidate(
                item = LocalMediaItem(
                    id = "rec:$dedupeKey",
                    uri = uriStr,
                    name = name,
                    relPath = relPath.ifBlank { name },
                    kind = o.optString("kind").ifBlank { guessKind(name, "") },
                    size = size,
                    mtime = mtime,
                    mime = o.optString("mime").ifBlank { guessMime(name) },
                    source = source,
                ),
                usedAt = usedAt,
                folderTag = folderTag,
            )
        }

        // 2. Scan configured common folders when All Files Access is granted (bounded BFS, no full-disk scan)
        if (granted && root != null) {
            for (dirRel in scanDirs) {
                val baseDir = runCatching { fileStore.resolveManagedPath(dirRel, forbidAndroidData = true) }
                    .getOrNull()?.takeIf { it.isDirectory && !fileStore.isRestrictedAndroidPath(it) } ?: continue
                val tag = dirRel.substringAfterLast('/').ifBlank { dirRel }
                val queue = ArrayDeque<Pair<File, Int>>()
                queue.add(baseDir to 0)
                var visited = 0
                val maxVisitedPerDir = 400
                val maxDepth = 3
                while (queue.isNotEmpty() && visited < maxVisitedPerDir) {
                    val (cur, depth) = queue.removeFirst()
                    val children = runCatching { cur.listFiles() }.getOrNull() ?: continue
                    for (child in children) {
                        if (visited >= maxVisitedPerDir) break
                        val name = child.name
                        if (name.startsWith(".")) continue
                        val canonical = runCatching { child.canonicalFile }.getOrNull() ?: continue
                        if (canonical.path != child.absolutePath) continue
                        if (child.isDirectory) {
                            if (depth < maxDepth && !fileStore.isRestrictedAndroidPath(canonical)) {
                                queue.add(canonical to depth + 1)
                            }
                            continue
                        }
                        if (!child.isFile) continue
                        val lower = name.lowercase(Locale.ROOT)
                        if (lower.endsWith(".part") || lower.endsWith(".tmp")) continue
                        visited++
                        val fRel = fileStore.relativeToStorage(canonical)
                        if (q.isNotEmpty() && !lower.contains(q) && !fRel.lowercase(Locale.ROOT).contains(q)) continue
                        val key = "fs:$fRel"
                        if (byKey.containsKey(key)) continue
                        byKey[key] = Candidate(
                            item = LocalMediaItem(
                                id = key,
                                uri = Uri.fromFile(canonical).toString(),
                                name = name,
                                relPath = fRel,
                                kind = guessKind(name, ""),
                                size = canonical.length().coerceAtLeast(0L),
                                mtime = canonical.lastModified(),
                                mime = guessMime(name),
                                source = "fs",
                            ),
                            usedAt = 0L,
                            folderTag = tag,
                        )
                    }
                }
            }
        } else {
            // Fallback without All Files Access: top 30 MediaStore.Images + top 30 Downloads
            val fallbackImgs = ArrayList<LocalMediaItem>()
            if (hasMediaPermission()) {
                queryMediaCollection(
                    collection = MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                    kind = "image",
                    query = q,
                    limit = 30,
                    orderBy = mediaStoreOrderBy("time_desc"),
                    out = fallbackImgs,
                )
            }
            for (it in fallbackImgs) {
                if (byKey.containsKey(it.uri)) continue
                byKey[it.uri] = Candidate(it, usedAt = 0L, folderTag = "相册")
            }
            val fallbackDl = listDownloads(q, limit = 30, sort = "time_desc")
            for (it in fallbackDl) {
                if (byKey.containsKey(it.uri)) continue
                byKey[it.uri] = Candidate(it, usedAt = 0L, folderTag = "下载")
            }
        }

        val boostMs = 6L * 3600L * 1000L
        val ranked = byKey.values
            .sortedByDescending { c ->
                val baseTs = if (c.usedAt > 0L) maxOf(c.usedAt, c.item.mtime) else c.item.mtime
                baseTs + (if (c.usedAt > 0L) boostMs else 0L)
            }
            .take(limit)

        val arr = JSONArray()
        for (c in ranked) {
            val displayTs = if (c.usedAt > 0L) maxOf(c.usedAt, c.item.mtime) else c.item.mtime
            arr.put(
                c.item.toJson()
                    .put("folderTag", c.folderTag)
                    .put("timeAgo", formatTimeAgo(displayTs))
                    .put("isRecent", c.usedAt > 0L)
                    .put("usedAt", c.usedAt)
            )
        }
        return JSONObject()
            .put("hasAllFilesAccess", granted)
            .put("query", query)
            .put("scanDirs", JSONArray().apply { scanDirs.forEach { put(it) } })
            .put("items", arr)
    }

    fun hasAllFilesAccess(): Boolean = fileStore.hasAllFilesAccess()

    fun hasMediaPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= 33) {
            val img = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_IMAGES) == PackageManager.PERMISSION_GRANTED
            val vid = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_VIDEO) == PackageManager.PERMISSION_GRANTED
            val partial = Build.VERSION.SDK_INT >= 34 &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED) == PackageManager.PERMISSION_GRANTED
            img || vid || partial
        } else {
            ContextCompat.checkSelfPermission(context, Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
        }
    }

    fun isPartialMediaAccess(): Boolean {
        if (Build.VERSION.SDK_INT < 34) return false
        val img = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_IMAGES) == PackageManager.PERMISSION_GRANTED
        val vid = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_VIDEO) == PackageManager.PERMISSION_GRANTED
        val partial = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED) == PackageManager.PERMISSION_GRANTED
        return partial && !img && !vid
    }

    fun requiredMediaPermissions(): Array<String> = when {
        Build.VERSION.SDK_INT >= 34 -> arrayOf(
            Manifest.permission.READ_MEDIA_IMAGES,
            Manifest.permission.READ_MEDIA_VIDEO,
            Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED,
        )
        Build.VERSION.SDK_INT == 33 -> arrayOf(
            Manifest.permission.READ_MEDIA_IMAGES,
            Manifest.permission.READ_MEDIA_VIDEO,
        )
        else -> arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE)
    }

    fun listMedia(category: String, query: String = "", limit: Int = 80, sort: String = DEFAULT_SORT): List<LocalMediaItem> {
        val q = query.trim().lowercase(Locale.ROOT)
        val normSort = normalizeSort(sort)
        val raw = when (category) {
            "shared" -> listShared(q, limit, normSort)
            "images" -> listMediaStore(includeVideo = false, query = q, limit = limit, sort = normSort)
            "downloads" -> listDownloads(q, limit, normSort)
            else -> listMediaStore(includeVideo = true, query = q, limit = limit, sort = normSort)
        }
        return raw.take(limit)
    }

    private fun listShared(query: String, limit: Int, sort: String): List<LocalMediaItem> {
        val mapped = fileStore.listShared()
            .asSequence()
            .filter { query.isEmpty() || it.name.lowercase(Locale.ROOT).contains(query) || it.relPath.lowercase(Locale.ROOT).contains(query) }
            .map { f ->
                val kind = guessKind(f.name, "")
                LocalMediaItem(
                    id = "shared:${f.relPath}",
                    uri = "shared:${f.relPath}",
                    name = f.name,
                    relPath = f.relPath,
                    kind = kind,
                    size = f.size,
                    mtime = f.mtime,
                    mime = guessMime(f.name),
                    source = "shared",
                )
            }
            .toList()
        return sortItems(mapped, sort).take(limit)
    }

    private fun listMediaStore(includeVideo: Boolean, query: String, limit: Int, sort: String): List<LocalMediaItem> {
        if (!hasMediaPermission()) return emptyList()
        val fetchLimit = maxOf(limit * 2, 160)
        val orderBy = mediaStoreOrderBy(sort)
        val items = ArrayList<LocalMediaItem>()
        queryMediaCollection(
            collection = MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
            kind = "image",
            query = query,
            limit = fetchLimit,
            orderBy = orderBy,
            out = items,
        )
        if (includeVideo) {
            queryMediaCollection(
                collection = MediaStore.Video.Media.EXTERNAL_CONTENT_URI,
                kind = "video",
                query = query,
                limit = fetchLimit,
                orderBy = orderBy,
                out = items,
            )
        }
        return sortItems(items, sort).take(limit)
    }

    private fun queryMediaCollection(
        collection: Uri,
        kind: String,
        query: String,
        limit: Int,
        orderBy: String = "${MediaStore.MediaColumns.DATE_MODIFIED} DESC",
        out: MutableList<LocalMediaItem>,
    ) {
        val proj = arrayOf(
            MediaStore.MediaColumns._ID,
            MediaStore.MediaColumns.DISPLAY_NAME,
            MediaStore.MediaColumns.SIZE,
            MediaStore.MediaColumns.DATE_MODIFIED,
            MediaStore.MediaColumns.MIME_TYPE,
        )
        runCatching {
            resolver.query(
                collection,
                proj,
                null,
                null,
                orderBy,
            )?.use { c ->
                val idIdx = c.getColumnIndex(MediaStore.MediaColumns._ID)
                val nameIdx = c.getColumnIndex(MediaStore.MediaColumns.DISPLAY_NAME)
                val sizeIdx = c.getColumnIndex(MediaStore.MediaColumns.SIZE)
                val modIdx = c.getColumnIndex(MediaStore.MediaColumns.DATE_MODIFIED)
                val mimeIdx = c.getColumnIndex(MediaStore.MediaColumns.MIME_TYPE)
                var added = 0
                while (c.moveToNext() && added < limit) {
                    if (idIdx < 0) break
                    val id = c.getLong(idIdx)
                    val name = (if (nameIdx >= 0) c.getString(nameIdx) else null).orEmpty().ifBlank { "media_$id" }
                    if (query.isNotEmpty() && !name.lowercase(Locale.ROOT).contains(query)) continue
                    val size = if (sizeIdx >= 0) c.getLong(sizeIdx).coerceAtLeast(0L) else 0L
                    val mtimeSec = if (modIdx >= 0) c.getLong(modIdx) else 0L
                    val mime = (if (mimeIdx >= 0) c.getString(mimeIdx) else null).orEmpty().ifBlank { guessMime(name) }
                    val uri = ContentUris.withAppendedId(collection, id).toString()
                    out.add(
                        LocalMediaItem(
                            id = "$kind:$id",
                            uri = uri,
                            name = name,
                            relPath = name,
                            kind = kind,
                            size = size,
                            mtime = mtimeSec * 1000L,
                            mime = mime,
                            source = "media",
                        )
                    )
                    added++
                }
            }
        }
    }

    fun listDirectory(
        relDir: String,
        query: String = "",
        dirsOnly: Boolean = false,
        imagesOnly: Boolean = false,
        limit: Int = 200,
        sort: String = DEFAULT_SORT,
    ): JSONObject {
        val granted = hasAllFilesAccess()
        val res = JSONObject()
            .put("hasAllFilesAccess", granted)
            .put("relDir", "")
            .put("breadcrumbs", JSONArray())
            .put("shortcuts", JSONArray())
            .put("items", JSONArray())
        if (!granted) return res

        val root = fileStore.externalStorageRoot()
        val target = runCatching { fileStore.resolveManagedPath(relDir, forbidAndroidData = true) }
            .getOrElse { root }
            .let { if (it.isDirectory) it else root }
        val currentRel = fileStore.relativeToStorage(target)
        res.put("relDir", currentRel)

        val crumbs = JSONArray()
        crumbs.put(JSONObject().put("label", "内部存储").put("path", ""))
        if (currentRel.isNotEmpty()) {
            var acc = ""
            for (seg in currentRel.split('/').filter { it.isNotBlank() }) {
                acc = if (acc.isEmpty()) seg else "$acc/$seg"
                crumbs.put(JSONObject().put("label", seg).put("path", acc))
            }
        }
        res.put("breadcrumbs", crumbs)

        val shortcuts = JSONArray()
        val shortcutDefs = listOf(
            "" to "内部存储",
            "Download" to "Download",
            "Documents" to "Documents",
            "DCIM" to "DCIM",
            "Pictures" to "Pictures",
            "Movies" to "Movies",
            "Music" to "Music",
        )
        for ((p, label) in shortcutDefs) {
            val f = if (p.isEmpty()) root else File(root, p)
            if (f.isDirectory) {
                shortcuts.put(JSONObject().put("label", label).put("path", p))
            }
        }
        res.put("shortcuts", shortcuts)

        val q = query.trim().lowercase(Locale.ROOT)
        val children = runCatching { target.listFiles() }.getOrNull().orEmpty()
        val dirs = ArrayList<File>()
        val files = ArrayList<File>()
        for (f in children) {
            val name = f.name
            if (name.startsWith(".")) continue
            if (q.isNotEmpty() && !name.lowercase(Locale.ROOT).contains(q)) continue
            if (f.isDirectory) {
                if (fileStore.isRestrictedAndroidPath(f)) continue
                dirs.add(f)
            } else if (!dirsOnly && f.isFile) {
                val kind = guessKind(name, "")
                if (imagesOnly && kind != "image") continue
                files.add(f)
            }
        }
        val sortedDirs = sortFiles(dirs, sort)
        val sortedFiles = sortFiles(files, sort)

        val items = JSONArray()
        for (d in sortedDirs) {
            if (items.length() >= limit) break
            val dRel = fileStore.relativeToStorage(d)
            val childCount = runCatching {
                d.list { _, n -> !n.startsWith(".") }?.size ?: 0
            }.getOrDefault(0)
            items.put(
                JSONObject()
                    .put("id", "dir:$dRel")
                    .put("uri", Uri.fromFile(d).toString())
                    .put("name", d.name)
                    .put("relPath", dRel)
                    .put("isDir", true)
                    .put("kind", "folder")
                    .put("size", 0L)
                    .put("sizeText", "$childCount 项")
                    .put("childCount", childCount)
                    .put("mtime", d.lastModified())
                    .put("mime", "")
                    .put("source", "fs")
            )
        }
        for (f in sortedFiles) {
            if (items.length() >= limit) break
            val fRel = fileStore.relativeToStorage(f)
            val kind = guessKind(f.name, "")
            val sz = f.length().coerceAtLeast(0L)
            items.put(
                JSONObject()
                    .put("id", "fs:$fRel")
                    .put("uri", Uri.fromFile(f).toString())
                    .put("name", f.name)
                    .put("relPath", fRel)
                    .put("isDir", false)
                    .put("kind", kind)
                    .put("size", sz)
                    .put("sizeText", formatSize(sz))
                    .put("childCount", 0)
                    .put("mtime", f.lastModified())
                    .put("mime", guessMime(f.name))
                    .put("source", "fs")
            )
        }
        res.put("items", items)
        return res
    }

    fun collectFsFolderEntries(relDir: String, maxFiles: Int = 300, maxDepth: Int = 12): List<Pair<Uri, String>> {
        if (!hasAllFilesAccess()) return emptyList()
        val rootDir = runCatching { fileStore.resolveManagedPath(relDir, forbidAndroidData = true) }
            .getOrNull()?.takeIf { it.isDirectory } ?: return emptyList()
        val rootName = fileStore.safeName(rootDir.name).ifBlank { "folder" }
        val result = ArrayList<Pair<Uri, String>>()

        fun walk(dir: File, prefix: String, depth: Int) {
            if (depth > maxDepth || result.size >= maxFiles) return
            val children = runCatching { dir.listFiles() }.getOrNull() ?: return
            for (child in children) {
                if (result.size >= maxFiles) break
                val name = child.name
                if (name.startsWith(".")) continue
                val canonical = runCatching { child.canonicalFile }.getOrNull() ?: continue
                if (canonical.path != child.absolutePath) continue
                val rel = "$prefix/${fileStore.safeName(name)}"
                if (child.isDirectory) {
                    if (!fileStore.isRestrictedAndroidPath(canonical)) {
                        walk(canonical, rel, depth + 1)
                    }
                } else if (child.isFile && child.canRead()) {
                    result.add(Uri.fromFile(canonical) to rel)
                }
            }
        }
        walk(rootDir, rootName, 0)
        return result
    }

    fun createFolder(parentRel: String, rawName: String): String {
        if (!hasAllFilesAccess()) throw IOException("请先授予「所有文件访问」权限")
        val cleanName = fileStore.safeName(rawName.trim())
        if (cleanName.isBlank() || cleanName == "." || cleanName == ".." || cleanName == "file") {
            if (rawName.trim().isBlank()) throw IOException("请输入文件夹名称")
        }
        val parent = fileStore.resolveManagedPath(parentRel, forbidAndroidData = true)
        if (!parent.isDirectory || !parent.canWrite()) {
            throw IOException("当前目录不可写，无法新建文件夹")
        }
        val target = File(parent, cleanName).canonicalFile
        if (!target.path.startsWith(parent.canonicalPath + File.separator)) {
            throw IOException("文件夹名称无效")
        }
        if (target.exists()) {
            if (target.isDirectory) return fileStore.relativeToStorage(target)
            throw IOException("已存在同名文件")
        }
        if (!target.mkdirs()) throw IOException("创建文件夹失败")
        return fileStore.relativeToStorage(target)
    }

    private fun listDownloads(query: String, limit: Int, sort: String = DEFAULT_SORT): List<LocalMediaItem> {
        val normSort = normalizeSort(sort)
        if (hasAllFilesAccess()) {
            val root = fileStore.externalStorageRoot()
            val scanDirs = listOf(File(root, "Download"), File(root, "Documents")).filter { it.isDirectory }
            val found = ArrayList<File>()
            for (base in scanDirs) {
                runCatching {
                    for (f in base.walkTopDown().maxDepth(2).onEnter {
                        !it.name.startsWith(".") && it.canonicalFile == it && !fileStore.isRestrictedAndroidPath(it)
                    }) {
                        if (!f.isFile || f.name.startsWith(".")) continue
                        if (query.isNotEmpty() && !f.name.lowercase(Locale.ROOT).contains(query)) continue
                        found.add(f)
                        if (found.size >= limit * 3) break
                    }
                }
            }
            val sorted = sortFiles(found, normSort)
            if (sorted.isNotEmpty()) {
                return sorted.take(limit).map { f ->
                    val rel = fileStore.relativeToStorage(f)
                    LocalMediaItem(
                        id = "fs:$rel",
                        uri = Uri.fromFile(f).toString(),
                        name = f.name,
                        relPath = rel,
                        kind = guessKind(f.name, ""),
                        size = f.length().coerceAtLeast(0L),
                        mtime = f.lastModified(),
                        mime = guessMime(f.name),
                        source = "fs",
                    )
                }
            }
        }
        val orderBy = mediaStoreOrderBy(normSort)
        val fetchLimit = maxOf(limit * 2, 160)
        val out = ArrayList<LocalMediaItem>()
        val proj = arrayOf(
            MediaStore.MediaColumns._ID,
            MediaStore.MediaColumns.DISPLAY_NAME,
            MediaStore.MediaColumns.SIZE,
            MediaStore.MediaColumns.DATE_MODIFIED,
            MediaStore.MediaColumns.MIME_TYPE,
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching {
                resolver.query(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    proj,
                    null,
                    null,
                    orderBy,
                )?.use { c ->
                    val idIdx = c.getColumnIndex(MediaStore.MediaColumns._ID)
                    val nameIdx = c.getColumnIndex(MediaStore.MediaColumns.DISPLAY_NAME)
                    val sizeIdx = c.getColumnIndex(MediaStore.MediaColumns.SIZE)
                    val modIdx = c.getColumnIndex(MediaStore.MediaColumns.DATE_MODIFIED)
                    val mimeIdx = c.getColumnIndex(MediaStore.MediaColumns.MIME_TYPE)
                    while (c.moveToNext() && out.size < fetchLimit) {
                        if (idIdx < 0) break
                        val id = c.getLong(idIdx)
                        val name = (if (nameIdx >= 0) c.getString(nameIdx) else null).orEmpty().ifBlank { "file_$id" }
                        if (query.isNotEmpty() && !name.lowercase(Locale.ROOT).contains(query)) continue
                        val size = if (sizeIdx >= 0) c.getLong(sizeIdx).coerceAtLeast(0L) else 0L
                        val mtimeSec = if (modIdx >= 0) c.getLong(modIdx) else 0L
                        val mime = (if (mimeIdx >= 0) c.getString(mimeIdx) else null).orEmpty().ifBlank { guessMime(name) }
                        val uri = ContentUris.withAppendedId(MediaStore.Downloads.EXTERNAL_CONTENT_URI, id).toString()
                        out.add(
                            LocalMediaItem(
                                id = "dl:$id",
                                uri = uri,
                                name = name,
                                relPath = name,
                                kind = guessKind(name, mime),
                                size = size,
                                mtime = mtimeSec * 1000L,
                                mime = mime,
                                source = "downloads",
                            )
                        )
                    }
                }
            }
        }
        if (out.isEmpty() && hasMediaPermission()) {
            val filesUri = MediaStore.Files.getContentUri("external")
            val sel = "${MediaStore.Files.FileColumns.MEDIA_TYPE} NOT IN (${MediaStore.Files.FileColumns.MEDIA_TYPE_IMAGE}, ${MediaStore.Files.FileColumns.MEDIA_TYPE_VIDEO})"
            runCatching {
                resolver.query(
                    filesUri,
                    proj,
                    sel,
                    null,
                    orderBy,
                )?.use { c ->
                    val idIdx = c.getColumnIndex(MediaStore.MediaColumns._ID)
                    val nameIdx = c.getColumnIndex(MediaStore.MediaColumns.DISPLAY_NAME)
                    val sizeIdx = c.getColumnIndex(MediaStore.MediaColumns.SIZE)
                    val modIdx = c.getColumnIndex(MediaStore.MediaColumns.DATE_MODIFIED)
                    val mimeIdx = c.getColumnIndex(MediaStore.MediaColumns.MIME_TYPE)
                    while (c.moveToNext() && out.size < fetchLimit) {
                        if (idIdx < 0) break
                        val id = c.getLong(idIdx)
                        val name = (if (nameIdx >= 0) c.getString(nameIdx) else null).orEmpty()
                        if (name.isBlank()) continue
                        if (query.isNotEmpty() && !name.lowercase(Locale.ROOT).contains(query)) continue
                        val size = if (sizeIdx >= 0) c.getLong(sizeIdx).coerceAtLeast(0L) else 0L
                        val mtimeSec = if (modIdx >= 0) c.getLong(modIdx) else 0L
                        val mime = (if (mimeIdx >= 0) c.getString(mimeIdx) else null).orEmpty().ifBlank { guessMime(name) }
                        val uri = ContentUris.withAppendedId(filesUri, id).toString()
                        out.add(
                            LocalMediaItem(
                                id = "doc:$id",
                                uri = uri,
                                name = name,
                                relPath = name,
                                kind = guessKind(name, mime),
                                size = size,
                                mtime = mtimeSec * 1000L,
                                mime = mime,
                                source = "downloads",
                            )
                        )
                    }
                }
            }
        }
        return sortItems(out, normSort).take(limit)
    }

    fun getThumbnailDataUrl(uriStr: String, maxPx: Int = 220): String? {
        if (uriStr.isBlank()) return null
        val key = "$uriStr@$maxPx"
        thumbCache.get(key)?.let { return it }
        val bmp = decodeBitmap(uriStr, savedPath = "", maxPx = maxPx, allowVideoFrame = true) ?: return null
        val dataUrl = encodeJpegDataUrl(bmp, quality = 74)
        bmp.recycle()
        if (dataUrl != null) thumbCache.put(key, dataUrl)
        return dataUrl
    }

    fun getFullImageDataUrl(uriStr: String, savedPath: String = "", maxPx: Int = 1280): String? {
        val bmp = decodeBitmap(uriStr, savedPath = savedPath, maxPx = maxPx, allowVideoFrame = false) ?: return null
        val dataUrl = encodeJpegDataUrl(bmp, quality = 86)
        bmp.recycle()
        return dataUrl
    }

    private fun decodeBitmap(uriStr: String, savedPath: String, maxPx: Int, allowVideoFrame: Boolean): Bitmap? {
        if (uriStr.startsWith("shared:")) {
            val rel = uriStr.removePrefix("shared:")
            val entry = fileStore.findSharedEntry(rel) ?: return null
            if (entry.file != null) return decodeFileSampled(entry.file, maxPx, allowVideoFrame)
            if (entry.uri != null) return decodeUriSampled(entry.uri, maxPx, allowVideoFrame)
            return null
        }
        if (uriStr.isNotBlank()) {
            val uri = runCatching { Uri.parse(uriStr) }.getOrNull()
            if (uri != null) {
                if (uri.scheme == "file" && !uri.path.isNullOrBlank()) {
                    return decodeFileSampled(File(uri.path!!), maxPx, allowVideoFrame)
                }
                if (uri.scheme == "content") {
                    val b = decodeUriSampled(uri, maxPx, allowVideoFrame)
                    if (b != null) return b
                }
            }
        }
        if (savedPath.isNotBlank()) {
            val f = File(savedPath)
            if (f.isFile && f.canRead()) return decodeFileSampled(f, maxPx, allowVideoFrame)
        }
        return null
    }

    private fun decodeUriSampled(uri: Uri, maxPx: Int, allowVideoFrame: Boolean): Bitmap? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && maxPx <= 512) {
            runCatching {
                return resolver.loadThumbnail(uri, Size(maxPx, maxPx), null)
            }
        }
        val mime = runCatching { resolver.getType(uri) }.getOrNull().orEmpty()
        if (allowVideoFrame && mime.startsWith("video/")) {
            val mmr = MediaMetadataRetriever()
            try {
                mmr.setDataSource(context, uri)
                val frame = mmr.getFrameAtTime(0)
                if (frame != null) return scaleDownIfNeeded(frame, maxPx)
            } catch (_: Exception) {
            } finally {
                runCatching { mmr.release() }
            }
        }
        return runCatching {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return@runCatching null
            val opts = BitmapFactory.Options().apply {
                inSampleSize = computeInSampleSize(bounds.outWidth, bounds.outHeight, maxPx)
            }
            val raw = resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
                ?: return@runCatching null
            scaleDownIfNeeded(raw, maxPx)
        }.getOrNull()
    }

    private fun decodeFileSampled(file: File, maxPx: Int, allowVideoFrame: Boolean = false): Bitmap? {
        if (allowVideoFrame && guessKind(file.name, "") == "video") {
            val mmr = MediaMetadataRetriever()
            try {
                mmr.setDataSource(file.absolutePath)
                val frame = mmr.getFrameAtTime(0)
                if (frame != null) return scaleDownIfNeeded(frame, maxPx)
            } catch (_: Exception) {
            } finally {
                runCatching { mmr.release() }
            }
        }
        return runCatching {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeFile(file.absolutePath, bounds)
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return@runCatching null
            val opts = BitmapFactory.Options().apply {
                inSampleSize = computeInSampleSize(bounds.outWidth, bounds.outHeight, maxPx)
            }
            val raw = BitmapFactory.decodeFile(file.absolutePath, opts) ?: return@runCatching null
            scaleDownIfNeeded(raw, maxPx)
        }.getOrNull()
    }

    private fun computeInSampleSize(w: Int, h: Int, maxPx: Int): Int {
        var sample = 1
        val maxDim = maxOf(w, h)
        while (maxDim / sample > maxPx * 2) sample *= 2
        return sample
    }

    private fun scaleDownIfNeeded(bmp: Bitmap, maxPx: Int): Bitmap {
        val maxDim = maxOf(bmp.width, bmp.height)
        if (maxDim <= maxPx) return bmp
        val ratio = maxPx.toFloat() / maxDim.toFloat()
        val tw = (bmp.width * ratio).toInt().coerceAtLeast(1)
        val th = (bmp.height * ratio).toInt().coerceAtLeast(1)
        val scaled = Bitmap.createScaledBitmap(bmp, tw, th, true)
        if (scaled !== bmp) bmp.recycle()
        return scaled
    }

    private fun encodeJpegDataUrl(bmp: Bitmap, quality: Int): String? {
        return runCatching {
            val bos = ByteArrayOutputStream()
            if (!bmp.compress(Bitmap.CompressFormat.JPEG, quality, bos)) return@runCatching null
            "data:image/jpeg;base64," + Base64.encodeToString(bos.toByteArray(), Base64.NO_WRAP)
        }.getOrNull()
    }

    fun collectFolderEntries(treeUri: Uri, maxFiles: Int = 300, maxDepth: Int = 12): List<Pair<Uri, String>> {
        val rootDocId = runCatching { DocumentsContract.getTreeDocumentId(treeUri) }.getOrNull()?.takeIf { it.isNotBlank() }
            ?: return emptyList()
        val rootDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, rootDocId)
        val rootName = fileStore.safeName(fileStore.displayName(rootDocUri)).ifBlank { "folder" }
        val result = ArrayList<Pair<Uri, String>>()

        fun walk(parentDocId: String, prefix: String, depth: Int) {
            if (depth > maxDepth || result.size >= maxFiles) return
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
            val cols = arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
            )
            runCatching {
                resolver.query(childrenUri, cols, null, null, null)?.use { c ->
                    while (c.moveToNext() && result.size < maxFiles) {
                        val docId = c.getString(0) ?: continue
                        val name = c.getString(1) ?: continue
                        val mime = c.getString(2).orEmpty()
                        if (name.startsWith(".")) continue
                        val cleanName = fileStore.safeName(name)
                        val rel = "$prefix/$cleanName"
                        if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                            walk(docId, rel, depth + 1)
                        } else {
                            val fileUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
                            result.add(fileUri to rel)
                        }
                    }
                }
            }
        }

        walk(rootDocId, rootName, 0)
        return result
    }

    private fun guessKind(name: String, mime: String): String {
        val m = mime.lowercase(Locale.ROOT)
        if (m.startsWith("image/")) return "image"
        if (m.startsWith("video/")) return "video"
        if (m.startsWith("audio/")) return "audio"
        val ext = name.substringAfterLast('.', "").lowercase(Locale.ROOT)
        return when (ext) {
            "png", "jpg", "jpeg", "gif", "webp", "bmp", "avif", "heic" -> "image"
            "mp4", "mov", "mkv", "avi", "webm", "m4v" -> "video"
            "mp3", "wav", "flac", "aac", "m4a", "ogg" -> "audio"
            "zip", "rar", "7z", "tar", "gz", "dmg", "apk", "iso" -> "archive"
            else -> "doc"
        }
    }

    private fun guessMime(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase(Locale.ROOT)
        return when (ext) {
            "png" -> "image/png"
            "jpg", "jpeg" -> "image/jpeg"
            "gif" -> "image/gif"
            "webp" -> "image/webp"
            "bmp" -> "image/bmp"
            "avif" -> "image/avif"
            "mp4", "m4v" -> "video/mp4"
            "mov" -> "video/quicktime"
            "pdf" -> "application/pdf"
            "txt", "md", "log" -> "text/plain"
            "zip" -> "application/zip"
            else -> "application/octet-stream"
        }
    }
}
