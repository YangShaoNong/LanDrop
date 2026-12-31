package com.local.landrop

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection

/**
 * Android client for Scheme D (Pluggable HTTPS Tunnel).
 * Uses standard Web PKI HTTPS (default system proxy / VPN routing -> 100% compatible with mobile proxies)
 * layered with end-to-end ECDSA device identity binding + SHA-256 fingerprint pinning.
 */
internal class TunnelClient(
    private val context: Context,
    private val deviceId: String,
    private val deviceNameProvider: () -> String,
    private val secureLink: SecureLink,
    private val trustStore: TrustStore,
    private val fileStore: FileStore,
    private val onStateChanged: () -> Unit,
    private val onIncomingText: (peerId: String, peerName: String, text: String) -> Unit,
    private val onIncomingFileEvent: (item: TimelineItem) -> Unit,
) {
    private val random = SecureRandom()
    private val stopFlag = AtomicBoolean(false)
    private val ioPool = Executors.newCachedThreadPool()
    private val sessions = ConcurrentHashMap<String, TunnelSession>()
    private val digestPattern = Regex("^[0-9a-f]{64}$")

    private class TunnelSession(
        val deviceId: String,
        val deviceName: String,
        val os: String,
        val fingerprint: String,
        val baseUrl: String,
        val stopEvent: AtomicBoolean = AtomicBoolean(false),
        @Volatile var lastSeen: Long = SystemClock.elapsedRealtime(),
        @Volatile var lastError: String = "",
    )

    companion object {
        fun parseTunnelLink(raw: String): Pair<String, String> {
            val text = raw.trim()
            if (text.isEmpty()) throw IllegalArgumentException("请输入或粘贴 HTTPS 隧道链接")
            var targetUrl = text
            var expectedFp = ""
            if (text.lowercase(Locale.US).startsWith("landrop://")) {
                val u = Uri.parse(text)
                targetUrl = (u.getQueryParameter("u") ?: u.getQueryParameter("url") ?: "").trim()
                expectedFp = (u.getQueryParameter("f") ?: u.getQueryParameter("fp") ?: "").trim().lowercase(Locale.US)
                if (targetUrl.isEmpty()) throw IllegalArgumentException("链接缺少隧道地址参数")
            }
            val parsed = runCatching { URI(targetUrl) }.getOrNull()
                ?: throw IllegalArgumentException("无效的隧道链接格式")
            val scheme = parsed.scheme?.lowercase(Locale.US) ?: ""
            val host = parsed.host ?: ""
            if (scheme != "https" || host.isBlank()) {
                throw IllegalArgumentException("隧道地址必须使用 https://")
            }
            val frag = parsed.fragment?.trim().orEmpty()
            if (frag.isNotEmpty() && expectedFp.isEmpty()) {
                if (frag.lowercase(Locale.US).startsWith("ld=")) {
                    expectedFp = frag.substring(3).trim().lowercase(Locale.US)
                }
            }
            if (expectedFp.isNotEmpty() && !expectedFp.matches(Regex("^[0-9a-f]{64}$"))) {
                throw IllegalArgumentException("链接中的设备指纹格式无效")
            }
            val portPart = if (parsed.port > 0) ":${parsed.port}" else ""
            val hostPart = if (host.contains(':') && !host.startsWith("[")) "[$host]" else host
            val pathPart = (parsed.rawPath ?: "").trimEnd('/')
            val baseUrl = "https://$hostPart$portPart$pathPart"
            return baseUrl to expectedFp
        }
    }

    fun openTunnelConnection(urlStr: String): HttpsURLConnection {
        val url = URL(urlStr)
        require(url.protocol == "https") { "隧道请求必须使用 HTTPS" }
        return (url.openConnection() as HttpsURLConnection).apply {
            instanceFollowRedirects = false
            useCaches = false
            setRequestProperty("Accept-Encoding", "identity")
            setRequestProperty("Connection", "close")
        }
    }

    private fun readText(stream: InputStream?, limit: Int = 2_000_000): String {
        if (stream == null) return ""
        return stream.bufferedReader(Charsets.UTF_8).use { r ->
            val sb = StringBuilder()
            val buf = CharArray(4096)
            while (true) {
                val n = r.read(buf)
                if (n < 0) break
                if (sb.length + n > limit) throw IOException("响应内容过大")
                sb.append(buf, 0, n)
            }
            sb.toString()
        }
    }

    private fun randomHex(bytes: Int): String = ByteArray(bytes).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    fun fetchVerifiedChallenge(baseUrl: String, expectedFp: String): String {
        val cNonce = randomHex(16)
        val conn = openTunnelConnection("$baseUrl/api/challenge?c=$cNonce").apply {
            connectTimeout = 8000
            readTimeout = 10_000
            requestMethod = "GET"
        }
        return try {
            val code = conn.responseCode
            val raw = readText(if (code in 200..299) conn.inputStream else conn.errorStream, 65536)
            if (code != 200) throw IOException("无法获取身份验证挑战（HTTP $code）")
            val obj = JSONObject(raw)
            val nonce = obj.optString("nonce", "").lowercase(Locale.US)
            val fp = obj.optString("fingerprint", "").lowercase(Locale.US)
            val cert = obj.optString("certificate", "")
            val sig = obj.optString("server_sig", "")
            if (!nonce.matches(digestPattern) || fp != expectedFp) {
                throw AuthException("目标隧道设备指纹发生变化，请重新核对连接")
            }
            val transcript = "LanDrop-Tunnel-Challenge|$cNonce|$nonce|$expectedFp"
            if (cert.isBlank() || sig.isBlank() || !secureLink.verify(cert, expectedFp, transcript, sig)) {
                throw AuthException("目标隧道挑战签名校验失败")
            }
            nonce
        } finally {
            runCatching { conn.disconnect() }
        }
    }

    private fun signedRequest(baseUrl: String, expectedFp: String, method: String, path: String, query: String = ""): HttpsURLConnection {
        val nonce = fetchVerifiedChallenge(baseUrl, expectedFp)
        val proof = listOf("LanDrop/2.2", expectedFp, deviceId, nonce, method, path).joinToString("\n")
        val sig = secureLink.sign(proof)
        return openTunnelConnection("$baseUrl$path$query").apply {
            requestMethod = method
            setRequestProperty("X-LD-Id", deviceId)
            setRequestProperty("X-LD-Cert", secureLink.certificate)
            setRequestProperty("X-LD-Nonce", nonce)
            setRequestProperty("X-LD-Signature", sig)
        }
    }

    private fun sendHello(baseUrl: String, serverFp: String) {
        val nonce = fetchVerifiedChallenge(baseUrl, serverFp)
        val transcript = "LanDrop-Tunnel-Hello|$nonce|$serverFp|$deviceId"
        val sig = secureLink.sign(transcript)
        val payload = JSONObject()
            .put("nonce", nonce)
            .put("device_id", deviceId)
            .put("device_name", deviceNameProvider())
            .put("os", "Android")
            .put("fingerprint", secureLink.fingerprint)
            .put("certificate", secureLink.certificate)
            .put("signature", sig)
            .toString().toByteArray(Charsets.UTF_8)
        val conn = openTunnelConnection("$baseUrl/api/tunnel/hello").apply {
            connectTimeout = 8000
            readTimeout = 12_000
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            setFixedLengthStreamingMode(payload.size)
        }
        try {
            conn.outputStream.use { it.write(payload) }
            val code = conn.responseCode
            val raw = readText(if (code in 200..299) conn.inputStream else conn.errorStream, 65536)
            if (code != 200) {
                val err = runCatching { JSONObject(raw).optString("error", "") }.getOrNull().orEmpty()
                throw IOException(err.ifBlank { "隧道握手失败（HTTP $code）" })
            }
        } finally {
            runCatching { conn.disconnect() }
        }
    }

    fun connect(rawLink: String): JSONObject {
        val (baseUrl, expectedFp) = parseTunnelLink(rawLink)
        val cNonce = randomHex(16)
        val conn = openTunnelConnection("$baseUrl/api/info?nonce=$cNonce").apply {
            connectTimeout = 8000
            readTimeout = 12_000
            requestMethod = "GET"
            setRequestProperty("Accept", "application/json")
        }
        val info = try {
            val code = conn.responseCode
            val raw = readText(if (code in 200..299) conn.inputStream else conn.errorStream, 65536)
            if (code != 200) throw IOException("无法连接目标隧道（HTTP $code）")
            JSONObject(raw)
        } finally {
            runCatching { conn.disconnect() }
        }
        val pid = info.optString("device_id", "")
        val pname = info.optString("device_name", pid).ifBlank { pid }
        val pos = info.optString("os", "Unknown")
        val fp = info.optString("fingerprint", "").lowercase(Locale.US)
        val cert = info.optString("certificate", "")
        val sig = info.optString("server_sig", "")
        if (pid.isBlank() || !fp.matches(digestPattern)) throw IOException("目标设备身份信息无效")
        if (pid == deviceId || fp == secureLink.fingerprint) throw IllegalArgumentException("不能连接本机自己")
        if (expectedFp.isNotEmpty() && fp != expectedFp) throw AuthException("目标隧道设备指纹与链接不一致，已中止连接")
        val infoTranscript = "LanDrop-Tunnel-Info|$cNonce|$pid|$fp"
        if (cert.isBlank() || sig.isBlank() || !secureLink.verify(cert, fp, infoTranscript, sig)) {
            throw AuthException("目标隧道设备签名校验失败，请确认电脑端为最新 LanDrop")
        }
        sendHello(baseUrl, fp)

        val sess = TunnelSession(pid, pname, pos, fp, baseUrl)
        sessions.put(pid, sess)?.stopEvent?.set(true)
        ioPool.execute { pollLoop(sess) }
        onStateChanged()
        return JSONObject()
            .put("ok", true)
            .put("deviceId", pid)
            .put("deviceName", pname)
            .put("fingerprint", fp)
            .put("baseUrl", baseUrl)
    }

    private fun pollLoop(sess: TunnelSession) {
        while (!stopFlag.get() && !sess.stopEvent.get()) {
            try {
                val conn = signedRequest(sess.baseUrl, sess.fingerprint, "GET", "/api/tunnel/poll", "?wait=20").apply {
                    connectTimeout = 8000
                    readTimeout = 30_000
                }
                val (code, raw) = try {
                    val st = conn.responseCode
                    val body = readText(if (st in 200..299) conn.inputStream else conn.errorStream, 2_000_000)
                    st to body
                } finally {
                    runCatching { conn.disconnect() }
                }
                if (code == 401 || code == 403) {
                    // Waiting for desktop host to trust this phone; keep hello alive
                    sess.lastSeen = SystemClock.elapsedRealtime()
                    runCatching { sendHello(sess.baseUrl, sess.fingerprint) }
                    sleepQuietly(2500L)
                    continue
                }
                if (code != 200) {
                    sleepQuietly(1500L)
                    continue
                }
                sess.lastSeen = SystemClock.elapsedRealtime()
                sess.lastError = ""
                val events = JSONObject(raw).optJSONArray("events") ?: continue
                for (i in 0 until events.length()) {
                    val ev = events.optJSONObject(i) ?: continue
                    handleEvent(sess, ev)
                }
            } catch (e: Exception) {
                if (stopFlag.get() || sess.stopEvent.get()) break
                sess.lastError = e.message ?: "连接波动"
                sleepQuietly(2000L)
            }
        }
    }

    private fun handleEvent(sess: TunnelSession, ev: JSONObject) {
        val type = ev.optString("type", "")
        val reqId = ev.optString("req_id", "")
        if (type == "text") {
            val text = ev.optString("text", "")
            if (text.isNotBlank()) {
                onIncomingText(sess.deviceId, sess.deviceName, text)
            }
            if (reqId.isNotBlank()) sendAck(sess, JSONObject().put("req_id", reqId).put("ok", true))
        } else if (type == "file_offer") {
            ioPool.execute { downloadOfferedFile(sess, ev) }
        }
    }

    private fun sendAck(sess: TunnelSession, body: JSONObject) {
        runCatching {
            val payload = body.toString().toByteArray(Charsets.UTF_8)
            val conn = signedRequest(sess.baseUrl, sess.fingerprint, "POST", "/api/tunnel/ack").apply {
                connectTimeout = 8000
                readTimeout = 15_000
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setFixedLengthStreamingMode(payload.size)
            }
            try {
                conn.outputStream.use { it.write(payload) }
                conn.responseCode
                runCatching { readText(conn.inputStream, 4096) }
            } finally {
                runCatching { conn.disconnect() }
            }
        }
    }

    private fun downloadOfferedFile(sess: TunnelSession, ev: JSONObject) {
        val reqId = ev.optString("req_id", "")
        val jobId = ev.optString("job_id", "")
        val relPath = ev.optString("rel_path", ev.optString("filename", "file.bin"))
        val safeName = fileStore.safeName(relPath.substringAfterLast('/').substringAfterLast('\\'))
        val size = ev.optLong("size", 0L)
        val expectedSha = ev.optString("sha256", "").lowercase(Locale.US)
        val conflict = ev.optString("conflict", "rename")
        val tmpDir = File(context.cacheDir, "tunnel_in").apply { mkdirs() }
        val tmpFile = File(tmpDir, "$jobId.part")
        try {
            val md = MessageDigest.getInstance("SHA-256")
            var received = 0L
            FileOutputStream(tmpFile).use { out ->
                while (received < size) {
                    val take = minOf(4L * 1024L * 1024L, size - received).toInt()
                    val q = "?job_id=${URLEncoder.encode(jobId, "UTF-8")}&offset=$received&length=$take"
                    val conn = signedRequest(sess.baseUrl, sess.fingerprint, "GET", "/api/tunnel/file", q).apply {
                        connectTimeout = 8000
                        readTimeout = 60_000
                    }
                    try {
                        val code = conn.responseCode
                        if (code != 200) throw IOException("分块拉取失败（HTTP $code）")
                        val buf = ByteArray(128 * 1024)
                        var chunkGot = 0L
                        conn.inputStream.use { ins ->
                            while (true) {
                                val n = ins.read(buf)
                                if (n < 0) break
                                out.write(buf, 0, n)
                                md.update(buf, 0, n)
                                chunkGot += n
                            }
                        }
                        if (chunkGot <= 0L) throw IOException("文件分块为空")
                        received += chunkGot
                    } finally {
                        runCatching { conn.disconnect() }
                    }
                }
            }
            val actualSha = md.digest().joinToString("") { "%02x".format(it) }
            if (received != size || actualSha != expectedSha) {
                throw IOException("文件 SHA-256 校验不一致")
            }
            val pub = fileStore.publishStagedFile(tmpFile, safeName, null, conflict)
            onIncomingFileEvent(
                TimelineItem(
                    id = 0, type = "file", direction = "received", peer = sess.deviceName, peerId = sess.deviceId,
                    filename = pub.saved.name, total = size, bytes = size, status = "done",
                    savedUri = pub.saved.uri, savedPath = pub.saved.path, skipped = pub.skipped,
                )
            )
            sendAck(sess, JSONObject().put("req_id", reqId).put("job_id", jobId).put("ok", true).put("sha256", actualSha).put("skipped", pub.skipped))
        } catch (e: Exception) {
            sendAck(sess, JSONObject().put("req_id", reqId).put("job_id", jobId).put("ok", false).put("error", e.message ?: "下载失败"))
        } finally {
            runCatching { tmpFile.delete() }
        }
    }

    private fun sleepQuietly(ms: Long) {
        try {
            Thread.sleep(ms)
        } catch (_: InterruptedException) {
        }
    }

    fun tunnelPeers(): List<Peer> = sessions.values.filter { !it.stopEvent.get() }.map {
        Peer(
            deviceId = it.deviceId,
            deviceName = it.deviceName,
            ip = "HTTPS 隧道",
            port = 443,
            os = it.os,
            fingerprint = it.fingerprint,
            source = "tunnel",
            lastSeen = it.lastSeen,
            wanTransport = "tunnel",
            tunnelBaseUrl = it.baseUrl,
        )
    }

    fun statusJson(): org.json.JSONArray {
        val arr = org.json.JSONArray()
        for (s in sessions.values) {
            if (s.stopEvent.get()) continue
            val trusted = trustStore.find(s.deviceId)?.fingerprint == s.fingerprint
            arr.put(
                JSONObject()
                    .put("deviceId", s.deviceId)
                    .put("deviceName", s.deviceName)
                    .put("os", s.os)
                    .put("baseUrl", s.baseUrl)
                    .put("trusted", trusted)
                    .put("error", s.lastError)
            )
        }
        return arr
    }

    fun disconnect(deviceId: String) {
        val sess = sessions.remove(deviceId) ?: return
        sess.stopEvent.set(true)
        ioPool.execute {
            runCatching {
                val conn = signedRequest(sess.baseUrl, sess.fingerprint, "POST", "/api/tunnel/bye").apply {
                    connectTimeout = 4000
                    readTimeout = 4000
                    doOutput = true
                    setFixedLengthStreamingMode(0)
                }
                try {
                    conn.responseCode
                } finally {
                    runCatching { conn.disconnect() }
                }
            }
        }
        onStateChanged()
    }

    fun stop() {
        stopFlag.set(true)
        sessions.values.forEach { it.stopEvent.set(true) }
        sessions.clear()
    }
}
