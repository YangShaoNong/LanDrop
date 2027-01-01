package com.local.landrop

import android.Manifest
import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.OpenableColumns
import androidx.core.content.ContextCompat
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.Locale
import java.util.UUID

/**
 * Stores received files where the phone's file manager can see them, and owns
 * the shared-folder directory. Incoming downloads are written as pending
 * MediaStore entries so other apps never see half-received files.
 */
class FileStore(private val context: Context) {
    companion object {
        // Public folder shown in the phone's Files app: Internal storage > Download > LanDrop.
        const val RECEIVE_DIR = "Download/LanDrop"
        const val DEFAULT_SHARED_LABEL = "应用内默认共享箱"
        private const val PREF_RECEIVE_TREE = "receive_tree_uri"
        private const val PREF_RECEIVE_PATH = "receive_dir_path"
        private const val PREF_RECEIVE_LABEL = "receive_tree_label"
        private const val PREF_SHARED_TREE = "shared_tree_uri"
        private const val PREF_SHARED_PATH = "shared_dir_path"
        private const val PREF_SHARED_LABEL = "shared_tree_label"
        private const val TEMP_DOC_KEY = "pending_saf_"
        private val publishLock = Any()
    }

    private val prefs = context.getSharedPreferences(LanDropEngine.PREFS, Context.MODE_PRIVATE)
    private val resolver = context.contentResolver
    private val pendingDownloads = HashSet<String>()

    init {
        // The application owns a single FileStore. Snapshot only work left by
        // the previous process, never delete user documents based on a suffix.
        runCatching {
            clearStages(context.filesDir)
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)?.let { clearStages(it) }
            }
        }
        val pending = prefs.all.filterKeys { it.startsWith(TEMP_DOC_KEY) }
        if (pending.isNotEmpty()) Thread({
            for ((key, value) in pending) runCatching {
                val uri = Uri.parse(value as String)
                val tempName = key.removePrefix(TEMP_DOC_KEY)
                // Some providers preserve the document ID when renamed.
                val actual = displayName(uri)
                if (actual == tempName || actual.startsWith("$tempName.")) discardDocument(uri, key)
                else prefs.edit().remove(key).apply()
            }
        }, "landrop-cleanup").start()
    }

    private fun clearStages(root: File) {
        val stage = File(root.canonicalFile, ".landrop-staging")
        if (stage.isDirectory && stage.canonicalFile == stage.absoluteFile) {
            stage.listFiles()?.filter { it.name.startsWith("transfer-") && it.name.endsWith(".part") }
                ?.forEach { it.delete() }
        }
    }

    private fun newStage(root: File): File {
        val stage = File(root.canonicalFile, ".landrop-staging")
        if ((!stage.mkdirs() && !stage.isDirectory) || stage.canonicalFile != stage.absoluteFile) {
            throw IOException("无法创建临时目录")
        }
        return File.createTempFile("transfer-", ".part", stage)
    }

    private fun discardDocument(uri: Uri, key: String) {
        if (DocumentsContract.deleteDocument(resolver, uri)) prefs.edit().remove(key).apply()
    }

    internal data class Saved(val name: String, val uri: String = "", val path: String = "")
    internal data class PublishResult(val skipped: Boolean, val saved: Saved)

    /** finish is the only publication point. Call it after closing and verifying the stream. */
    class IncomingTarget internal constructor(
        requestedName: String,
        val mime: String,
        private val writer: () -> OutputStream,
        private val publish: () -> Saved,
        private val discard: () -> Unit,
    ) {
        private var saved = Saved(requestedName)
        private var opened = false
        private var closed = false
        val displayName get() = saved.name
        val savedUri get() = saved.uri
        val savedPath get() = saved.path

        @Synchronized fun open(): OutputStream {
            check(!opened && !closed)
            opened = true
            return writer()
        }

        @Synchronized fun finish() {
            check(opened && !closed)
            saved = publish()
            closed = true
        }

        @Synchronized fun abort() {
            if (closed) return
            runCatching { discard() }
            closed = true
        }
    }

    private fun openOutput(uri: Uri) = resolver.openOutputStream(uri, "w")
        ?: throw IOException("无法打开接收文件的保存位置")

    fun hasAllFilesAccess(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            val read = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
            val write = ContextCompat.checkSelfPermission(context, Manifest.permission.WRITE_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
            read && write
        }
    }

    fun externalStorageRoot(): File = Environment.getExternalStorageDirectory().canonicalFile

    fun isRestrictedAndroidPath(target: File): Boolean {
        val root = externalStorageRoot()
        val rel = runCatching { target.canonicalFile.relativeTo(root).invariantSeparatorsPath }.getOrNull() ?: return true
        val lower = rel.lowercase(Locale.ROOT)
        return lower == "android/data" || lower.startsWith("android/data/") ||
            lower == "android/obb" || lower.startsWith("android/obb/")
    }

    fun resolveManagedPath(rawPath: String, forbidAndroidData: Boolean = false): File {
        val root = externalStorageRoot()
        val trimmed = rawPath.trim()
        val candidate = when {
            trimmed.isEmpty() || trimmed == "/" -> root
            trimmed.startsWith("/") -> File(trimmed)
            else -> File(root, trimmed.trimStart('/'))
        }.canonicalFile
        if (candidate.path != root.path && !candidate.path.startsWith(root.path + File.separator)) {
            throw IOException("路径超出内部存储范围")
        }
        if (forbidAndroidData && isRestrictedAndroidPath(candidate)) {
            throw IOException("系统限制直接访问 Android/data 或 Android/obb 目录")
        }
        return candidate
    }

    fun relativeToStorage(file: File): String {
        val root = externalStorageRoot()
        val canonical = file.canonicalFile
        return if (canonical.path == root.path) ""
        else canonical.relativeTo(root).invariantSeparatorsPath
    }

    fun requireExternalDocument(uri: Uri) {
        val authority = uri.authority?.substringAfterLast('@')
        if (uri.scheme != "content" || authority.isNullOrBlank() ||
            authority.equals("${context.packageName}.files", ignoreCase = true)) {
            throw IOException("请从系统文件选择器选择文件")
        }
    }

    fun requireReadableUri(uri: Uri, allowManagedFs: Boolean = false, allowInternalShared: Boolean = false) {
        if (uri.scheme == "file") {
            if (!allowManagedFs || !hasAllFilesAccess()) {
                throw IOException("尚未授予「所有文件访问」权限")
            }
            val f = resolveManagedPath(uri.path.orEmpty())
            if (!f.isFile || !f.canRead()) {
                throw IOException("无法读取所选文件")
            }
            return
        }
        val authority = uri.authority?.substringAfterLast('@')
        if (allowInternalShared && uri.scheme == "content" &&
            authority.equals("${context.packageName}.files", ignoreCase = true)) {
            return
        }
        requireExternalDocument(uri)
    }

    fun openInputStream(uri: Uri): InputStream {
        if (uri.scheme == "file") {
            val f = resolveManagedPath(uri.path.orEmpty())
            return f.inputStream()
        }
        return resolver.openInputStream(uri) ?: throw IOException("无法读取文件")
    }

    // ---------- editable receive folder ----------
    fun hasCustomReceiveDir(): Boolean =
        !prefs.getString(PREF_RECEIVE_TREE, null).isNullOrBlank() ||
            !prefs.getString(PREF_RECEIVE_PATH, null).isNullOrBlank()

    /** Human-readable location shown only in the local UI. */
    fun receiveDirLabel(): String =
        if (hasCustomReceiveDir()) prefs.getString(PREF_RECEIVE_LABEL, null)?.takeIf { it.isNotBlank() } ?: "自定义文件夹"
        else RECEIVE_DIR

    private fun customReceiveTree(): Uri? =
        prefs.getString(PREF_RECEIVE_TREE, null)?.takeIf { it.isNotBlank() }?.let(Uri::parse)

    private fun customReceivePathStr(): String? =
        prefs.getString(PREF_RECEIVE_PATH, null)?.takeIf { it.isNotBlank() }

    private fun customReceiveDirFile(): File? {
        val raw = customReceivePathStr() ?: return null
        if (!hasAllFilesAccess()) {
            throw IOException("尚未授予「所有文件访问」权限，无法写入自定义目录，请重新授权或恢复默认")
        }
        return resolveManagedPath(raw, forbidAndroidData = true)
    }

    fun setCustomReceivePath(relOrAbsPath: String): String {
        if (!hasAllFilesAccess()) {
            throw IOException("请先授予「所有文件访问」权限")
        }
        val dir = resolveManagedPath(relOrAbsPath, forbidAndroidData = true)
        if (!dir.exists() && !dir.mkdirs()) {
            throw IOException("无法创建所选文件夹，请重新选择")
        }
        if (!dir.isDirectory || !dir.canWrite()) {
            throw IOException("所选文件夹不可写，请重新选择")
        }
        val rel = relativeToStorage(dir)
        val label = if (rel.isEmpty()) "内部存储" else "内部存储/$rel"
        val oldTree = prefs.getString(PREF_RECEIVE_TREE, null)
        prefs.edit()
            .remove(PREF_RECEIVE_TREE)
            .putString(PREF_RECEIVE_PATH, dir.canonicalPath)
            .putString(PREF_RECEIVE_LABEL, label)
            .apply()
        if (!oldTree.isNullOrBlank()) releaseTreePermissionIfUnused(oldTree)
        return label
    }

    /**
     * Saves a folder-tree URI returned by the system folder picker and keeps its
     * persistable read/write grant, so later uploads work after app restarts.
     */
    fun setCustomReceiveDir(uri: Uri): String {
        val treeId = runCatching { DocumentsContract.getTreeDocumentId(uri) }.getOrNull()?.takeIf { it.isNotBlank() }
            ?: throw IOException("所选文件夹无效，请重新选择")
        runCatching {
            resolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
            )
        }.getOrElse { throw IOException("无法获得该文件夹的读写权限，请重新选择") }
        val rootDocument = DocumentsContract.buildDocumentUriUsingTree(uri, treeId)
        val accessible = runCatching {
            resolver.query(rootDocument, arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID), null, null, null)
                ?.use { it.moveToFirst() } ?: false
        }.getOrDefault(false)
        if (!accessible) throw IOException("无法读取所选文件夹，请重新选择")
        val label = describeTree(uri, treeId)
        val old = prefs.getString(PREF_RECEIVE_TREE, null)
        prefs.edit()
            .remove(PREF_RECEIVE_PATH)
            .putString(PREF_RECEIVE_TREE, uri.toString())
            .putString(PREF_RECEIVE_LABEL, label)
            .apply()
        if (!old.isNullOrBlank() && old != uri.toString()) releaseTreePermissionIfUnused(old)
        return label
    }

    fun resetCustomReceiveDir() {
        val old = prefs.getString(PREF_RECEIVE_TREE, null)
        prefs.edit().remove(PREF_RECEIVE_TREE).remove(PREF_RECEIVE_PATH).remove(PREF_RECEIVE_LABEL).apply()
        if (!old.isNullOrBlank()) releaseTreePermissionIfUnused(old)
    }

    private fun releaseTreePermissionIfUnused(raw: String) {
        val inReceive = prefs.getString(PREF_RECEIVE_TREE, null) == raw
        val inShared = prefs.getString(PREF_SHARED_TREE, null) == raw
        if (!inReceive && !inShared) releaseTreePermission(raw)
    }

    private fun releaseTreePermission(raw: String) {
        runCatching {
            resolver.releasePersistableUriPermission(
                Uri.parse(raw),
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
            )
        }
    }

    private fun describeTree(uri: Uri, treeId: String): String {
        val volume = treeId.substringBefore(':', "")
        val rel = treeId.substringAfter(':', "").trim('/')
        val volumeLabel = when {
            volume.equals("primary", ignoreCase = true) -> "内部存储"
            volume.matches(Regex("[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}")) -> "存储卡"
            else -> ""
        }
        if (volumeLabel.isNotEmpty()) return if (rel.isBlank()) volumeLabel else "$volumeLabel/$rel"
        val rootDocument = DocumentsContract.buildDocumentUriUsingTree(uri, treeId)
        val displayName = runCatching {
            resolver.query(
                rootDocument,
                arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
        }.getOrNull()
        return displayName?.takeIf { it.isNotBlank() } ?: "自定义文件夹"
    }

    internal fun safeName(rawName: String): String {
        var name = rawName.replace('\\', '/').substringAfterLast('/')
        name = name.filterNot { it.isISOControl() || it in '\u202a'..'\u202e' || it in '\u2066'..'\u2069' }
        name = name.replace(Regex("[\\x00-\\x1f<>:\"/\\\\|?*]"), "_").trim().trimEnd('.', ' ')
        // Keep dotfiles, short extensions and complete UTF-8 characters, with
        // headroom for a conflict suffix and provider-specific pending prefix.
        val dot = name.lastIndexOf('.')
        val suffix = if (dot > 0 && name.length - dot <= 20) name.substring(dot) else ""
        val byteBudget = 220 - suffix.toByteArray().size
        var stem = name.removeSuffix(suffix).take(180 - suffix.length).trimEnd { it.isHighSurrogate() }
        while (stem.toByteArray().size > byteBudget) {
            stem = stem.dropLast(1).trimEnd { it.isHighSurrogate() }
        }
        return (stem + suffix).trimEnd('.', ' ').ifEmpty { "file" }
    }

    private fun safeRelative(relPath: String, fallbackName: String): Pair<List<String>, String> {
        val parts = relPath.replace('\\', '/').split('/')
            .filter { it.isNotBlank() && it != "." && it != ".." }
            .map { safeName(it) }
            .filter { it.isNotEmpty() }
        val name = parts.lastOrNull()?.takeIf { it.isNotBlank() } ?: safeName(fallbackName)
        val dirs = if (parts.isEmpty()) emptyList() else parts.dropLast(1).take(24)
        return Pair(dirs, name)
    }

    internal fun safeRelativePath(relPath: String, fallbackName: String): String {
        val (dirs, name) = safeRelative(relPath, fallbackName)
        return if (dirs.isEmpty()) name else dirs.joinToString("/") + "/" + name
    }

    fun availableReceiveSpaceBytes(): Long {
        val extSpace = runCatching {
            val dir = Environment.getExternalStorageDirectory()?.takeIf { it.exists() }
                ?: context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
                ?: context.filesDir
            StatFs(dir.path).availableBytes
        }.getOrDefault(Long.MAX_VALUE)
        val cacheSpace = runCatching {
            StatFs(context.cacheDir.path).availableBytes
        }.getOrDefault(Long.MAX_VALUE)
        return minOf(extSpace, cacheSpace)
    }

    fun existsInReceiveDir(relPath: String): Boolean {
        val (dirs, requestedName) = safeRelative(relPath, "file")
        if (customReceivePathStr() != null) {
            return runCatching {
                val root = customReceiveDirFile() ?: return false
                val dir = if (dirs.isEmpty()) root else File(root, dirs.joinToString("/")).canonicalFile
                if (dir.path != root.path && !dir.path.startsWith(root.path + File.separator)) return false
                File(dir, requestedName).exists()
            }.getOrDefault(false)
        }
        val treeUri = customReceiveTree()
        if (treeUri != null) {
            var parent = DocumentsContract.buildDocumentUriUsingTree(treeUri, DocumentsContract.getTreeDocumentId(treeUri))
            for (dir in dirs) {
                val children = treeChildren(treeUri, parent) ?: return false
                val existing = children.firstOrNull {
                    it.mime == DocumentsContract.Document.MIME_TYPE_DIR && it.name == dir
                } ?: return false
                parent = DocumentsContract.buildDocumentUriUsingTree(treeUri, existing.documentId)
            }
            val children = treeChildren(treeUri, parent) ?: return false
            return children.any {
                it.mime != DocumentsContract.Document.MIME_TYPE_DIR &&
                    it.name.equals(requestedName, ignoreCase = true)
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val base = buildString {
                append(RECEIVE_DIR).append('/')
                if (dirs.isNotEmpty()) append(dirs.joinToString("/")).append('/')
            }
            val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
            resolver.query(
                collection,
                arrayOf(MediaStore.Downloads.DISPLAY_NAME),
                "${MediaStore.Downloads.RELATIVE_PATH}=?",
                arrayOf(base),
                null,
            )?.use { cursor ->
                while (cursor.moveToNext()) {
                    val n = cursor.getString(0) ?: continue
                    if (n.equals(requestedName, ignoreCase = true)) return true
                }
            }
            return false
        }
        val root = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: return false
        val dir = File(root.canonicalFile, "LanDrop/" + dirs.joinToString("/"))
        return File(dir, requestedName).exists()
    }

    @Synchronized
    internal fun publishStagedFile(stageFile: File, relPath: String, mime: String?, conflict: String): PublishResult {
        val (dirs, requestedName) = safeRelative(relPath, "file")
        val mimeType = mimeOf(requestedName, mime)
        val policy = when (conflict) {
            "overwrite", "skip", "rename" -> conflict
            else -> "rename"
        }
        if (customReceivePathStr() != null) {
            val root = customReceiveDirFile() ?: throw IOException("自定义接收目录不可用")
            val dir = if (dirs.isEmpty()) root else File(root, dirs.joinToString("/")).canonicalFile
            if (dir.path != root.path && !dir.path.startsWith(root.path + File.separator)) {
                throw IOException("接收路径超出自定义目录")
            }
            if ((!dir.mkdirs() && !dir.isDirectory) || !dir.canWrite()) {
                throw IOException("无法创建自定义接收子目录")
            }
            synchronized(publishLock) {
                val direct = File(dir, requestedName)
                if (policy == "skip" && direct.exists()) {
                    return PublishResult(skipped = true, saved = Saved(requestedName, path = direct.absolutePath))
                }
                val dest = if (policy == "overwrite") {
                    if (direct.exists()) direct.delete()
                    direct
                } else {
                    val candidate = availableName(requestedName) { File(dir, it).exists() }
                    File(dir, candidate)
                }
                stageFile.inputStream().use { ins ->
                    dest.outputStream().use { outs -> ins.copyTo(outs, 128 * 1024) }
                }
                return PublishResult(skipped = false, saved = Saved(dest.name, path = dest.absolutePath))
            }
        }
        val treeUri = customReceiveTree()
        if (treeUri != null) {
            return publishStagedInTree(treeUri, dirs, requestedName, mimeType, stageFile, policy)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return publishStagedInMediaStore(dirs, requestedName, mimeType, stageFile, policy)
        }
        val root = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: throw IOException("下载目录不可用")
        val dir = File(root.canonicalFile, "LanDrop/" + dirs.joinToString("/"))
        if ((!dir.mkdirs() && !dir.isDirectory) || dir.canonicalFile != dir.absoluteFile) throw IOException("无法创建保存目录")
        synchronized(publishLock) {
            val direct = File(dir, requestedName)
            if (policy == "skip" && direct.exists()) {
                return PublishResult(skipped = true, saved = Saved(requestedName, path = direct.absolutePath))
            }
            val dest = if (policy == "overwrite") {
                if (direct.exists()) direct.delete()
                direct
            } else {
                val candidate = availableName(requestedName) { File(dir, it).exists() }
                File(dir, candidate)
            }
            stageFile.inputStream().use { ins ->
                dest.outputStream().use { outs -> ins.copyTo(outs, 128 * 1024) }
            }
            return PublishResult(skipped = false, saved = Saved(dest.name, path = dest.absolutePath))
        }
    }

    private fun publishStagedInMediaStore(
        dirs: List<String>,
        requestedName: String,
        mimeType: String,
        stageFile: File,
        policy: String,
    ): PublishResult {
        val base = buildString {
            append(RECEIVE_DIR).append('/')
            if (dirs.isNotEmpty()) append(dirs.joinToString("/")).append('/')
        }
        val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
        val existingByLower = HashMap<String, MutableList<Long>>()
        resolver.query(
            collection,
            arrayOf(MediaStore.Downloads._ID, MediaStore.Downloads.DISPLAY_NAME),
            "${MediaStore.Downloads.RELATIVE_PATH}=?",
            arrayOf(base),
            null,
        )?.use { cursor ->
            while (cursor.moveToNext()) {
                val id = cursor.getLong(0)
                val n = cursor.getString(1) ?: continue
                existingByLower.getOrPut(n.lowercase(Locale.ROOT)) { ArrayList() }.add(id)
            }
        } ?: throw IOException("无法读取下载目录")

        val reqLower = requestedName.lowercase(Locale.ROOT)
        val existingIds = existingByLower[reqLower]
        if (policy == "skip" && !existingIds.isNullOrEmpty()) {
            val existingUri = ContentUris.withAppendedId(collection, existingIds.first()).toString()
            return PublishResult(skipped = true, saved = Saved(requestedName, uri = existingUri))
        }

        val chosen = if (policy == "overwrite") {
            var cleared = true
            if (!existingIds.isNullOrEmpty()) {
                for (id in existingIds) {
                    val uri = ContentUris.withAppendedId(collection, id)
                    val deleted = runCatching { resolver.delete(uri, null, null) > 0 }.getOrDefault(false)
                    if (!deleted) cleared = false
                }
            }
            if (cleared) {
                requestedName
            } else {
                availableName(requestedName) {
                    it.lowercase(Locale.ROOT) in existingByLower || (base + it).lowercase(Locale.ROOT) in pendingDownloads
                }
            }
        } else {
            availableName(requestedName) {
                it.lowercase(Locale.ROOT) in existingByLower || (base + it).lowercase(Locale.ROOT) in pendingDownloads
            }
        }

        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, chosen)
            put(MediaStore.Downloads.MIME_TYPE, mimeType)
            put(MediaStore.Downloads.RELATIVE_PATH, base)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val finalUri = resolver.insert(collection, values) ?: throw IOException("无法在“Download/LanDrop”创建文件")
        val reservation = (base + chosen).lowercase(Locale.ROOT)
        pendingDownloads.add(reservation)
        try {
            stageFile.inputStream().use { ins ->
                openOutput(finalUri).use { outs ->
                    ins.copyTo(outs, 128 * 1024)
                    outs.flush()
                }
            }
            val done = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
            if (resolver.update(finalUri, done, null, null) != 1) throw IOException("无法发布接收文件")
            pendingDownloads.remove(reservation)
            return PublishResult(skipped = false, saved = Saved(displayName(finalUri), uri = finalUri.toString()))
        } catch (e: Exception) {
            runCatching { resolver.delete(finalUri, null, null) }
            pendingDownloads.remove(reservation)
            throw e
        }
    }

    private fun publishStagedInTree(
        treeUri: Uri,
        dirs: List<String>,
        requestedName: String,
        mimeType: String,
        stageFile: File,
        policy: String,
        dirLabel: String = "自定义接收位置",
    ): PublishResult {
        var parent = DocumentsContract.buildDocumentUriUsingTree(treeUri, DocumentsContract.getTreeDocumentId(treeUri))
        for (dir in dirs) {
            val children = treeChildren(treeUri, parent)
                ?: throw IOException("无法读取${dirLabel}，请重新选择文件夹或恢复默认")
            val existing = children.firstOrNull {
                it.mime == DocumentsContract.Document.MIME_TYPE_DIR && it.name == dir
            }
            parent = if (existing != null) {
                DocumentsContract.buildDocumentUriUsingTree(treeUri, existing.documentId)
            } else {
                runCatching {
                    DocumentsContract.createDocument(
                        resolver,
                        parent,
                        DocumentsContract.Document.MIME_TYPE_DIR,
                        dir,
                    )
                }.getOrNull() ?: throw IOException("无法在${dirLabel}创建子文件夹")
            }
        }
        synchronized(publishLock) {
            val initialChildren = treeChildren(treeUri, parent) ?: throw IOException("无法读取${dirLabel}")
            val existingFile = initialChildren.firstOrNull {
                it.mime != DocumentsContract.Document.MIME_TYPE_DIR &&
                    it.name.equals(requestedName, ignoreCase = true)
            }
            if (policy == "skip" && existingFile != null) {
                val existingUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, existingFile.documentId)
                return PublishResult(skipped = true, saved = Saved(existingFile.name, uri = existingUri.toString()))
            }
            val tempName = "landrop-${UUID.randomUUID()}.part"
            val key = TEMP_DOC_KEY + tempName
            val created = DocumentsContract.createDocument(resolver, parent, mimeType, tempName)
                ?: throw IOException("无法写入${dirLabel}，请重新选择文件夹或恢复默认")
            if (!prefs.edit().putString(key, created.toString()).commit()) {
                discardDocument(created, key)
                throw IOException("无法记录临时文件")
            }
            try {
                stageFile.inputStream().use { ins ->
                    openOutput(created).use { outs ->
                        ins.copyTo(outs, 128 * 1024)
                        outs.flush()
                    }
                }
                val children = treeChildren(treeUri, parent) ?: throw IOException("无法读取${dirLabel}")
                val targetName = if (policy == "overwrite") {
                    val toDelete = children.filter {
                        it.mime != DocumentsContract.Document.MIME_TYPE_DIR &&
                            it.name.equals(requestedName, ignoreCase = true)
                    }
                    var cleared = true
                    for (item in toDelete) {
                        val uri = DocumentsContract.buildDocumentUriUsingTree(treeUri, item.documentId)
                        if (!runCatching { DocumentsContract.deleteDocument(resolver, uri) }.getOrDefault(false)) {
                            cleared = false
                        }
                    }
                    if (cleared) requestedName else {
                        val names = children.mapTo(HashSet()) { it.name.lowercase(Locale.ROOT) }
                        availableName(requestedName) { it.lowercase(Locale.ROOT) in names }
                    }
                } else {
                    val names = children.mapTo(HashSet()) { it.name.lowercase(Locale.ROOT) }
                    availableName(requestedName) { it.lowercase(Locale.ROOT) in names }
                }
                val finalUri = DocumentsContract.renameDocument(resolver, created, targetName)
                    ?: throw IOException("${dirLabel}不支持重命名，请恢复默认目录")
                prefs.edit().remove(key).apply()
                return PublishResult(skipped = false, saved = Saved(displayName(finalUri), uri = finalUri.toString()))
            } catch (e: Exception) {
                runCatching { discardDocument(created, key) }
                throw e
            }
        }
    }

    private fun mimeOf(name: String, provided: String?): String {
        val type = provided?.substringBefore(';')?.trim()?.lowercase(Locale.ROOT)
        if (type != null && type.matches(Regex("[a-z0-9.+_-]{1,64}/[a-z0-9.+_-]{1,127}")) &&
            type != DocumentsContract.Document.MIME_TYPE_DIR) return type
        return android.webkit.MimeTypeMap.getSingleton()
            .getMimeTypeFromExtension(name.substringAfterLast('.', "").lowercase(Locale.US))
            ?: "application/octet-stream"
    }

    @android.annotation.SuppressLint("Range")
    fun displayName(uri: Uri): String {
        if (uri.scheme == "file") {
            return uri.path?.let { File(it).name }?.takeIf { it.isNotBlank() } ?: "file"
        }
        runCatching {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst() && !c.isNull(0)) {
                    val n = c.getString(0)
                    if (!n.isNullOrBlank()) return n
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() } ?: "file"
    }

    @android.annotation.SuppressLint("Range")
    fun sizeOf(uri: Uri): Long {
        if (uri.scheme == "file") {
            val f = uri.path?.let(::File)
            return if (f != null && f.isFile) f.length() else -1L
        }
        runCatching {
            resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst() && !c.isNull(0)) return c.getLong(0)
            }
        }
        runCatching {
            resolver.openAssetFileDescriptor(uri, "r")?.use { fd ->
                if (fd.length >= 0) return fd.length
            }
        }
        return -1L
    }

    fun mimeOfUri(uri: Uri, name: String): String =
        if (uri.scheme == "file") mimeOf(name, null) else mimeOf(name, resolver.getType(uri))

    /**
     * Creates the destination for an incoming upload. Returns a pending entry
     * on API 29+; older devices get a private external file exposed via the
     * app's FileProvider.
     */
    @Synchronized fun createIncoming(relPath: String, mime: String?): IncomingTarget {
        val (dirs, requestedName) = safeRelative(relPath, "file")
        val mimeType = mimeOf(requestedName, mime)
        if (customReceivePathStr() != null) {
            val root = customReceiveDirFile() ?: throw IOException("自定义接收目录不可用")
            val dir = if (dirs.isEmpty()) root else File(root, dirs.joinToString("/")).canonicalFile
            if (dir.path != root.path && !dir.path.startsWith(root.path + File.separator)) {
                throw IOException("接收路径超出自定义目录")
            }
            if ((!dir.mkdirs() && !dir.isDirectory) || !dir.canWrite()) {
                throw IOException("无法创建自定义接收子目录")
            }
            val tmp = newStage(context.filesDir)
            return IncomingTarget(
                requestedName, mimeType,
                writer = { tmp.outputStream() },
                publish = {
                    try {
                        synchronized(publishLock) {
                            val candidate = availableName(requestedName) { File(dir, it).exists() }
                            val dest = File(dir, candidate)
                            tmp.inputStream().use { ins ->
                                dest.outputStream().use { outs -> ins.copyTo(outs, 128 * 1024) }
                            }
                            Saved(dest.name, path = dest.absolutePath)
                        }
                    } finally {
                        tmp.delete()
                    }
                },
                discard = { tmp.delete() },
            )
        }
        val treeUri = customReceiveTree()
        if (treeUri != null) return createIncomingInTree(treeUri, dirs, requestedName, mimeType)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val base = buildString {
                append(RECEIVE_DIR).append('/')
                if (dirs.isNotEmpty()) append(dirs.joinToString("/")).append('/')
            }
            val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
            val names = HashSet<String>()
            resolver.query(collection, arrayOf(MediaStore.Downloads.DISPLAY_NAME),
                "${MediaStore.Downloads.RELATIVE_PATH}=?", arrayOf(base), null)?.use { cursor ->
                while (cursor.moveToNext()) cursor.getString(0)?.let { names.add(it.lowercase(Locale.ROOT)) }
            } ?: throw IOException("无法读取下载目录")
            // Some providers omit even our own pending entries from queries.
            val chosen = availableName(requestedName) {
                it.lowercase(Locale.ROOT) in names || (base + it).lowercase(Locale.ROOT) in pendingDownloads
            }
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, chosen)
                put(MediaStore.Downloads.MIME_TYPE, mimeType)
                put(MediaStore.Downloads.RELATIVE_PATH, base)
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val finalUri = resolver.insert(collection, values) ?: throw IOException("无法在“Download/LanDrop”创建文件")
            val reservation = (base + chosen).lowercase(Locale.ROOT)
            pendingDownloads.add(reservation)
            return IncomingTarget(
                chosen, mimeType,
                writer = { openOutput(finalUri) },
                publish = {
                    val done = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
                    if (resolver.update(finalUri, done, null, null) != 1) throw IOException("无法发布接收文件")
                    synchronized(this) { pendingDownloads.remove(reservation) }
                    Saved(displayName(finalUri), uri = finalUri.toString())
                },
                discard = {
                    try { resolver.delete(finalUri, null, null) }
                    finally { synchronized(this) { pendingDownloads.remove(reservation) } }
                },
            )
        }

        val root = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: throw IOException("下载目录不可用")
        val dir = File(root.canonicalFile, "LanDrop/" + dirs.joinToString("/"))
        if ((!dir.mkdirs() && !dir.isDirectory) || dir.canonicalFile != dir.absoluteFile) throw IOException("无法创建保存目录")
        val tmp = newStage(root)
        return IncomingTarget(
            requestedName, mimeType,
            writer = { tmp.outputStream() },
            publish = {
                val dest = publishFile(tmp, dir, requestedName)
                Saved(dest.name, path = dest.absolutePath)
            },
            discard = { tmp.delete() },
        )
    }

    private data class TreeChild(val documentId: String, val name: String, val mime: String)

    private fun treeChildren(treeUri: Uri, parentDocument: Uri): List<TreeChild>? {
        val parentId = DocumentsContract.getDocumentId(parentDocument)
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentId)
        val columns = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
        )
        val out = ArrayList<TreeChild>()
        val cursor = resolver.query(childrenUri, columns, null, null, null) ?: return null
        cursor.use { c ->
            while (c.moveToNext()) {
                val id = c.getString(0) ?: continue
                out.add(TreeChild(id, c.getString(1) ?: "", c.getString(2) ?: ""))
            }
        }
        return out
    }

    /**
     * Writes into a folder chosen through ACTION_OPEN_DOCUMENT_TREE. Providers
     * must support rename so we never stream into a final document name.
     */
    private fun createIncomingInTree(
        treeUri: Uri,
        dirs: List<String>,
        requestedName: String,
        mimeType: String,
    ): IncomingTarget {
        var parent = DocumentsContract.buildDocumentUriUsingTree(treeUri, DocumentsContract.getTreeDocumentId(treeUri))
        for (dir in dirs) {
            val children = treeChildren(treeUri, parent)
                ?: throw IOException("无法读取自定义接收位置，请重新选择文件夹或恢复默认")
            val existing = children.firstOrNull {
                it.mime == DocumentsContract.Document.MIME_TYPE_DIR && it.name == dir
            }
            parent = if (existing != null) {
                DocumentsContract.buildDocumentUriUsingTree(treeUri, existing.documentId)
            } else {
                runCatching {
                    DocumentsContract.createDocument(
                        resolver,
                        parent,
                        DocumentsContract.Document.MIME_TYPE_DIR,
                        dir,
                    )
                }.getOrNull() ?: throw IOException("无法在自定义接收位置创建子文件夹")
            }
        }
        val tempName = "landrop-${UUID.randomUUID()}.part"
        val key = TEMP_DOC_KEY + tempName
        val created = DocumentsContract.createDocument(resolver, parent, mimeType, tempName)
            ?: throw IOException("无法写入自定义接收位置，请重新选择文件夹或恢复默认")
        if (!prefs.edit().putString(key, created.toString()).commit()) {
            discardDocument(created, key)
            throw IOException("无法记录临时文件")
        }
        return IncomingTarget(
            requestedName, mimeType,
            writer = { openOutput(created) },
            publish = {
                synchronized(publishLock) {
                    val children = treeChildren(treeUri, parent) ?: throw IOException("无法读取接收目录")
                    val names = children.mapTo(HashSet()) { it.name.lowercase(Locale.ROOT) }
                    val candidate = availableName(requestedName) { it.lowercase(Locale.ROOT) in names }
                    val finalUri = DocumentsContract.renameDocument(resolver, created, candidate)
                        ?: throw IOException("该文件夹不支持重命名，请恢复默认接收目录")
                    prefs.edit().remove(key).apply()
                    Saved(displayName(finalUri), uri = finalUri.toString())
                }
            },
            discard = { discardDocument(created, key) },
        )
    }

    private fun availableName(name: String, exists: (String) -> Boolean): String {
        if (!exists(name)) return name
        for (n in 1 until 1000) {
            val candidate = numberedName(name, n)
            if (!exists(candidate)) return candidate
        }
        throw IOException("同名文件过多，请更换文件名")
    }

    // Both directories belong to the app and staging is on the same volume.
    // Only serialize name selection and rename, not the transfer itself.
    private fun publishFile(tmp: File, dir: File, name: String): File = synchronized(publishLock) {
        val candidate = availableName(name) { File(dir, it).exists() }
        val dest = File(dir, candidate)
        if (!tmp.renameTo(dest)) throw IOException("无法发布接收文件")
        dest
    }

    private fun numberedName(name: String, n: Int): String {
        val dot = name.lastIndexOf('.')
        return if (dot > 0) name.substring(0, dot) + " ($n)" + name.substring(dot)
        else "$name ($n)"
    }

    // ---------- shared box ----------
    class SharedEntry(val name: String, val file: File? = null, val uri: Uri? = null)

    private data class TreeChildMeta(
        val documentId: String,
        val name: String,
        val mime: String,
        val size: Long,
        val mtime: Long,
    )

    private fun treeChildrenWithMeta(treeUri: Uri, parentDocument: Uri): List<TreeChildMeta>? {
        val parentId = DocumentsContract.getDocumentId(parentDocument)
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentId)
        val columns = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED,
        )
        val out = ArrayList<TreeChildMeta>()
        val cursor = resolver.query(childrenUri, columns, null, null, null) ?: return null
        cursor.use { c ->
            while (c.moveToNext()) {
                val id = c.getString(0) ?: continue
                val name = c.getString(1) ?: ""
                val mime = c.getString(2) ?: ""
                val size = if (c.isNull(3)) 0L else c.getLong(3)
                val mtime = if (c.isNull(4)) 0L else c.getLong(4)
                out.add(TreeChildMeta(id, name, mime, size, mtime))
            }
        }
        return out
    }

    fun hasCustomSharedDir(): Boolean =
        !prefs.getString(PREF_SHARED_TREE, null).isNullOrBlank() ||
            !prefs.getString(PREF_SHARED_PATH, null).isNullOrBlank()

    fun sharedDirLabel(): String =
        if (hasCustomSharedDir()) prefs.getString(PREF_SHARED_LABEL, null)?.takeIf { it.isNotBlank() } ?: "自定义文件夹"
        else DEFAULT_SHARED_LABEL

    private fun customSharedTree(): Uri? =
        prefs.getString(PREF_SHARED_TREE, null)?.takeIf { it.isNotBlank() }?.let(Uri::parse)

    private fun customSharedPathStr(): String? =
        prefs.getString(PREF_SHARED_PATH, null)?.takeIf { it.isNotBlank() }

    private fun customSharedDirFileOrNull(): File? {
        val raw = customSharedPathStr() ?: return null
        if (!hasAllFilesAccess()) return null
        return runCatching { resolveManagedPath(raw, forbidAndroidData = true) }.getOrNull()?.takeIf { it.isDirectory }
    }

    fun setCustomSharedPath(relOrAbsPath: String): String {
        if (!hasAllFilesAccess()) {
            throw IOException("请先授予「所有文件访问」权限")
        }
        val dir = resolveManagedPath(relOrAbsPath, forbidAndroidData = true)
        if (!dir.isDirectory || !dir.canRead()) {
            throw IOException("无法读取所选文件夹，请重新选择")
        }
        val rel = relativeToStorage(dir)
        val label = if (rel.isEmpty()) "内部存储" else "内部存储/$rel"
        val oldTree = prefs.getString(PREF_SHARED_TREE, null)
        prefs.edit()
            .remove(PREF_SHARED_TREE)
            .putString(PREF_SHARED_PATH, dir.canonicalPath)
            .putString(PREF_SHARED_LABEL, label)
            .apply()
        if (!oldTree.isNullOrBlank()) releaseTreePermissionIfUnused(oldTree)
        return label
    }

    fun setCustomSharedDir(uri: Uri): String {
        val treeId = runCatching { DocumentsContract.getTreeDocumentId(uri) }.getOrNull()?.takeIf { it.isNotBlank() }
            ?: throw IOException("所选文件夹无效，请重新选择")
        val rwGranted = runCatching {
            resolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
            )
            true
        }.getOrDefault(false)
        if (!rwGranted) {
            runCatching {
                resolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION,
                )
            }.getOrElse { throw IOException("无法获得该文件夹的访问权限，请重新选择") }
        }
        val rootDocument = DocumentsContract.buildDocumentUriUsingTree(uri, treeId)
        val accessible = runCatching {
            resolver.query(rootDocument, arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID), null, null, null)
                ?.use { it.moveToFirst() } ?: false
        }.getOrDefault(false)
        if (!accessible) throw IOException("无法读取所选文件夹，请重新选择")
        val label = describeTree(uri, treeId)
        val old = prefs.getString(PREF_SHARED_TREE, null)
        prefs.edit()
            .remove(PREF_SHARED_PATH)
            .putString(PREF_SHARED_TREE, uri.toString())
            .putString(PREF_SHARED_LABEL, label)
            .apply()
        if (!old.isNullOrBlank() && old != uri.toString()) releaseTreePermissionIfUnused(old)
        return label
    }

    fun resetCustomSharedDir() {
        val old = prefs.getString(PREF_SHARED_TREE, null)
        prefs.edit().remove(PREF_SHARED_TREE).remove(PREF_SHARED_PATH).remove(PREF_SHARED_LABEL).apply()
        if (!old.isNullOrBlank()) releaseTreePermissionIfUnused(old)
    }

    fun openSharedPfd(uri: Uri) = resolver.openFileDescriptor(uri, "r")

    fun openSharedStream(uri: Uri) = resolver.openInputStream(uri)

    val sharedDir: File
        get() = File(context.filesDir, "shared").apply { if (!exists()) mkdirs() }

    private fun walkSharedTree(
        treeUri: Uri,
        parentDoc: Uri,
        prefix: String,
        depth: Int,
        visited: HashSet<String>,
        out: ArrayList<SharedFile>,
    ) {
        if (out.size >= 500 || depth > 4) return
        val parentId = runCatching { DocumentsContract.getDocumentId(parentDoc) }.getOrNull() ?: return
        if (!visited.add(parentId)) return
        val children = runCatching { treeChildrenWithMeta(treeUri, parentDoc) }.getOrNull() ?: return
        for (item in children) {
            if (out.size >= 500) break
            val name = item.name
            if (name.isBlank() || name == "." || name == ".." || '/' in name || '\\' in name || '\u0000' in name) continue
            if (name.startsWith("landrop-") && name.endsWith(".part")) continue
            val rel = if (prefix.isEmpty()) name else "$prefix/$name"
            if (item.mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                if (depth < 4) {
                    val subDoc = DocumentsContract.buildDocumentUriUsingTree(treeUri, item.documentId)
                    walkSharedTree(treeUri, subDoc, rel, depth + 1, visited, out)
                }
            } else {
                out += SharedFile(name, rel, item.size.coerceAtLeast(0L), item.mtime)
            }
        }
    }

    fun listShared(): List<SharedFile> {
        if (customSharedPathStr() != null) {
            val root = customSharedDirFileOrNull() ?: return emptyList()
            val out = ArrayList<SharedFile>()
            runCatching {
                for (f in root.walkTopDown().maxDepth(4).onEnter {
                    !it.name.startsWith(".") && it.canonicalFile == it && !isRestrictedAndroidPath(it)
                }) {
                    if (out.size >= 500) break
                    if (f.isFile && !f.name.startsWith(".") &&
                        !(f.name.startsWith("landrop-") && f.name.endsWith(".part")) &&
                        f.canonicalFile == f
                    ) {
                        val rel = runCatching { f.canonicalFile.relativeTo(root).invariantSeparatorsPath }.getOrNull()
                        if (!rel.isNullOrBlank()) {
                            out += SharedFile(f.name, rel, f.length(), f.lastModified())
                        }
                    }
                }
            }
            return out.sortedWith(compareByDescending<SharedFile> { it.mtime }.thenBy { it.name })
        }
        val treeUri = customSharedTree()
        if (treeUri != null) {
            return runCatching {
                val out = ArrayList<SharedFile>()
                val rootDoc = DocumentsContract.buildDocumentUriUsingTree(
                    treeUri,
                    DocumentsContract.getTreeDocumentId(treeUri),
                )
                walkSharedTree(treeUri, rootDoc, "", 1, HashSet(), out)
                out.sortedWith(compareByDescending<SharedFile> { it.mtime }.thenBy { it.name })
            }.getOrDefault(emptyList())
        }
        val root = sharedDir.canonicalFile
        val out = ArrayList<SharedFile>()
        for (f in root.walkTopDown().maxDepth(4).onEnter { it.canonicalFile == it }) {
            if (out.size == 500) break
            if (f.isFile && f.canonicalFile == f) {
                val rel = runCatching { f.canonicalFile.relativeTo(root).invariantSeparatorsPath }.getOrNull()
                if (!rel.isNullOrBlank()) {
                    out += SharedFile(f.name, rel, f.length(), f.lastModified())
                }
            }
        }
        return out.sortedWith(compareByDescending<SharedFile> { it.mtime }.thenBy { it.name })
    }

    fun findShared(relPath: String): File? {
        val root = sharedDir.canonicalFile
        val parts = relPath.replace('\\', '/').split('/')
        if (parts.size > 4 || parts.any { it.isBlank() || it == "." || it == ".." || '\u0000' in it }) return null
        val candidate = File(root, parts.joinToString("/"))
        if (candidate.canonicalFile != candidate) return null
        if (candidate.path == root.path) return null
        if (!candidate.path.startsWith(root.path + File.separator)) return null
        return candidate.takeIf { it.isFile }
    }

    fun findSharedEntry(relPath: String): SharedEntry? {
        val parts = relPath.replace('\\', '/').split('/')
        if (parts.isEmpty() || parts.size > 4 || parts.any { it.isBlank() || it == "." || it == ".." || '\u0000' in it }) {
            return null
        }
        if (customSharedPathStr() != null) {
            val root = customSharedDirFileOrNull() ?: return null
            val candidate = runCatching { File(root, parts.joinToString("/")).canonicalFile }.getOrNull() ?: return null
            if (candidate.path == root.path || !candidate.path.startsWith(root.path + File.separator)) return null
            return candidate.takeIf { it.isFile }?.let { SharedEntry(it.name, file = it) }
        }
        val treeUri = customSharedTree()
        if (treeUri == null) {
            return findShared(relPath)?.let { SharedEntry(it.name, file = it) }
        }
        return runCatching {
            var parent = DocumentsContract.buildDocumentUriUsingTree(
                treeUri,
                DocumentsContract.getTreeDocumentId(treeUri),
            )
            for (dir in parts.dropLast(1)) {
                val children = treeChildren(treeUri, parent) ?: return@runCatching null
                val sub = children.firstOrNull {
                    it.mime == DocumentsContract.Document.MIME_TYPE_DIR && it.name == dir
                } ?: return@runCatching null
                parent = DocumentsContract.buildDocumentUriUsingTree(treeUri, sub.documentId)
            }
            val fileName = parts.last()
            val children = treeChildren(treeUri, parent) ?: return@runCatching null
            val match = children.firstOrNull {
                it.mime != DocumentsContract.Document.MIME_TYPE_DIR && it.name == fileName
            } ?: return@runCatching null
            SharedEntry(
                name = match.name,
                uri = DocumentsContract.buildDocumentUriUsingTree(treeUri, match.documentId),
            )
        }.getOrNull()
    }

    fun deleteShared(relPath: String): Boolean = synchronized(publishLock) {
        if (customSharedPathStr() != null) {
            val f = findSharedEntry(relPath)?.file ?: return false
            return runCatching { f.delete() }.getOrDefault(false)
        }
        if (customSharedTree() != null) {
            val uri = findSharedEntry(relPath)?.uri ?: return false
            return runCatching { DocumentsContract.deleteDocument(resolver, uri) }.getOrDefault(false)
        }
        val f = findShared(relPath) ?: return false
        runCatching { f.delete() }.getOrDefault(false)
    }

    /** Copies a user-picked document into the shared box and returns its new listing entry. */
    fun importToShared(uri: Uri, allowManagedFs: Boolean = false): SharedFile {
        requireReadableUri(uri, allowManagedFs = allowManagedFs)
        val original = safeName(displayName(uri))
        val expected = sizeOf(uri)
        val tmp = newStage(context.filesDir)
        try {
            val copied = openInputStream(uri).use { ins -> tmp.outputStream().use { outs -> ins.copyTo(outs, 128 * 1024) } }
            if (expected >= 0 && copied != expected) throw IOException("文件读取不完整，请重新导入")
            if (customSharedPathStr() != null) {
                val root = customSharedDirFileOrNull() ?: throw IOException("尚未授予「所有文件访问」权限，无法写入自定义共享箱")
                if (!root.canWrite()) throw IOException("当前自定义共享箱目录不可写")
                val f = synchronized(publishLock) {
                    val candidate = availableName(original) { File(root, it).exists() }
                    val dest = File(root, candidate)
                    tmp.inputStream().use { ins -> dest.outputStream().use { outs -> ins.copyTo(outs, 128 * 1024) } }
                    dest
                }
                return SharedFile(f.name, f.name, copied, f.lastModified())
            }
            val treeUri = customSharedTree()
            if (treeUri != null) {
                val res = publishStagedInTree(
                    treeUri,
                    emptyList(),
                    original,
                    mimeOfUri(uri, original),
                    tmp,
                    "rename",
                    dirLabel = "自定义共享箱",
                )
                return SharedFile(res.saved.name, res.saved.name, copied, System.currentTimeMillis())
            }
            val f = publishFile(tmp, sharedDir, original)
            return SharedFile(f.name, f.name, copied, f.lastModified())
        } finally {
            tmp.delete()
        }
    }
}
