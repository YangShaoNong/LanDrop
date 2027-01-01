package com.local.landrop

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class Peer(
    val deviceId: String,
    val deviceName: String,
    val ip: String,
    val port: Int,
    val os: String,
    val fingerprint: String,
    val source: String = "udp",
    val lastSeen: Long = System.currentTimeMillis(),
    val wanTransport: String = "",
    val wanRttMs: Int = 0,
    val tunnelBaseUrl: String = "",
) {
    // Stable routing label for selection/preferences, never opened as a URL.
    val url: String
        get() = when (source) {
            "tunnel" -> "tunnel://$deviceId"
            "wan" -> "wan://$deviceId"
            else -> "http://$ip:$port"
        }
    internal val endpoint: String
        get() = if (source == "tunnel" && tunnelBaseUrl.isNotBlank()) tunnelBaseUrl else "https://$ip:$port"
}

data class TrustedPeer(val deviceId: String, val deviceName: String, val fingerprint: String)

data class TimelineItem(
    val id: Long,
    val type: String,
    val direction: String,
    val peer: String,
    val text: String = "",
    val filename: String = "",
    val total: Long = 0,
    val bytes: Long = 0,
    val status: String = "active",
    val error: String = "",
    val timestamp: Long = System.currentTimeMillis(),
    val savedUri: String = "",
    val savedPath: String = "",
    val speedBps: Long = 0L,
    val etaSec: Long = -1L,
    val resumable: Boolean = false,
    val skipped: Boolean = false,
    val peerId: String = "",
    val sourceUri: String = "",
)

data class SharedFile(
    val name: String,
    val relPath: String,
    val size: Long,
    val mtime: Long,
) {
    val sizeText: String get() = formatSize(size)
}

data class UiState(
    val deviceId: String,
    val deviceName: String,
    val ip: String,
    val port: Int,
    val discoveryPort: Int,
    val fingerprint: String,
    val trusted: List<TrustedPeer>,
    val peers: List<Peer>,
    val selectedPeerId: String?,
    val timeline: List<TimelineItem>,
    val shared: List<SharedFile>,
    val unpinnedPeers: List<String> = emptyList(),
)

fun formatSize(bytes: Long): String {
    var n = bytes.toDouble()
    val units = arrayOf("B", "KB", "MB", "GB", "TB")
    for (i in units.indices) {
        if (n < 1024.0 || i == units.lastIndex) {
            return if (i == 0) "${n.toLong()} B" else String.format(Locale.US, "%.1f %s", n, units[i])
        }
        n /= 1024.0
    }
    return "$bytes B"
}

fun formatClock(ts: Long): String =
    SimpleDateFormat("HH:mm", Locale.CHINA).format(Date(ts))

fun formatSpeed(bps: Long): String {
    if (bps <= 0L) return ""
    val mbps = bps.toDouble() / (1024.0 * 1024.0)
    return if (mbps >= 0.1) {
        String.format(Locale.US, "%.1f MB/s", mbps)
    } else {
        "${formatSize(bps)}/s"
    }
}

fun formatEta(seconds: Long): String {
    if (seconds < 0L) return ""
    val s = seconds.coerceAtMost(99 * 3600L)
    val h = s / 3600
    val m = (s % 3600) / 60
    val sec = s % 60
    return when {
        h > 0 -> String.format(Locale.US, "%d:%02d:%02d", h, m, sec)
        m > 0 -> String.format(Locale.US, "%02d:%02d", m, sec)
        else -> "${sec}s"
    }
}

fun fileIconFor(name: String): String {
    val ext = name.substringAfterLast('.', "").lowercase(Locale.US)
    return when (ext) {
        "png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "heic" -> "🖼️"
        "mp4", "mov", "mkv", "avi", "webm", "flv" -> "🎬"
        "mp3", "wav", "flac", "aac", "m4a" -> "🎵"
        "zip", "rar", "7z", "tar", "gz", "dmg", "pkg", "exe", "apk" -> "📦"
        "pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx", "md", "txt" -> "📄"
        "py", "js", "ts", "html", "css", "json", "swift", "go", "rs", "kt", "java" -> "💻"
        else -> "📎"
    }
}

fun osIconFor(os: String): String {
    val s = os.lowercase(Locale.US)
    return when {
        s.contains("darwin") || s.contains("mac") -> "🍎"
        s.contains("win") -> "🪟"
        s.contains("android") -> "📱"
        s.contains("linux") -> "🐧"
        else -> "💻"
    }
}
