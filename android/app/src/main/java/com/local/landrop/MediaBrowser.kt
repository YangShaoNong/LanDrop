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
    private val resolver = context.contentResolver
    private val thumbCache = LruCache<String, String>(64)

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

    fun listMedia(category: String, query: String = "", limit: Int = 80): List<LocalMediaItem> {
        val q = query.trim().lowercase(Locale.ROOT)
        val raw = when (category) {
            "shared" -> listShared(q, limit)
            "images" -> listMediaStore(includeVideo = false, query = q, limit = limit)
            "downloads" -> listDownloads(q, limit)
            else -> listMediaStore(includeVideo = true, query = q, limit = limit)
        }
        return raw.take(limit)
    }

    private fun listShared(query: String, limit: Int): List<LocalMediaItem> {
        return fileStore.listShared()
            .asSequence()
            .filter { query.isEmpty() || it.name.lowercase(Locale.ROOT).contains(query) || it.relPath.lowercase(Locale.ROOT).contains(query) }
            .sortedByDescending { it.mtime }
            .take(limit)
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
    }

    private fun listMediaStore(includeVideo: Boolean, query: String, limit: Int): List<LocalMediaItem> {
        if (!hasMediaPermission()) return emptyList()
        val items = ArrayList<LocalMediaItem>()
        queryMediaCollection(
            collection = MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
            kind = "image",
            query = query,
            limit = limit,
            out = items,
        )
        if (includeVideo) {
            queryMediaCollection(
                collection = MediaStore.Video.Media.EXTERNAL_CONTENT_URI,
                kind = "video",
                query = query,
                limit = limit,
                out = items,
            )
        }
        items.sortByDescending { it.mtime }
        return items.take(limit)
    }

    private fun queryMediaCollection(
        collection: Uri,
        kind: String,
        query: String,
        limit: Int,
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
                "${MediaStore.MediaColumns.DATE_MODIFIED} DESC",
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
        dirs.sortBy { it.name.lowercase(Locale.ROOT) }
        files.sortByDescending { it.lastModified() }

        val items = JSONArray()
        for (d in dirs) {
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
        for (f in files) {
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

    private fun listDownloads(query: String, limit: Int): List<LocalMediaItem> {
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
                        if (found.size >= limit * 2) break
                    }
                }
            }
            found.sortByDescending { it.lastModified() }
            if (found.isNotEmpty()) {
                return found.take(limit).map { f ->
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
                    "${MediaStore.MediaColumns.DATE_MODIFIED} DESC",
                )?.use { c ->
                    val idIdx = c.getColumnIndex(MediaStore.MediaColumns._ID)
                    val nameIdx = c.getColumnIndex(MediaStore.MediaColumns.DISPLAY_NAME)
                    val sizeIdx = c.getColumnIndex(MediaStore.MediaColumns.SIZE)
                    val modIdx = c.getColumnIndex(MediaStore.MediaColumns.DATE_MODIFIED)
                    val mimeIdx = c.getColumnIndex(MediaStore.MediaColumns.MIME_TYPE)
                    while (c.moveToNext() && out.size < limit) {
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
                    "${MediaStore.MediaColumns.DATE_MODIFIED} DESC",
                )?.use { c ->
                    val idIdx = c.getColumnIndex(MediaStore.MediaColumns._ID)
                    val nameIdx = c.getColumnIndex(MediaStore.MediaColumns.DISPLAY_NAME)
                    val sizeIdx = c.getColumnIndex(MediaStore.MediaColumns.SIZE)
                    val modIdx = c.getColumnIndex(MediaStore.MediaColumns.DATE_MODIFIED)
                    val mimeIdx = c.getColumnIndex(MediaStore.MediaColumns.MIME_TYPE)
                    while (c.moveToNext() && out.size < limit) {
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
        return out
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
