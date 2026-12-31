package com.local.landrop

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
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
 * Uses standard Web PKI HTTPS with Keep-Alive connection reuse (compatible with mobile proxies),
 * 1-RTT fast handshake with automatic classic fallback, and piggybacked X-LD-Next-Nonce caching.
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
        val cachedNonces: ArrayDeque<Pair<String, Long>> = ArrayDeque(),
        @Volatile var remoteTrustedAt: Long = 0L,
        @Volatile var lastSeen: Long = SystemClock.elapsedRealtime(),
        @Volatile var lastError: String = "",
    )

    companion object {
        private const val NONCE_TTL_MS = 45_000L
        private const val MAX_CACHED_NONCES = 4
        private const val TUNNEL_CONNECT_TIMEOUT_MS = 15_000
        private const val TUNNEL_READ_TIMEOUT_MS = 15_000
        private const val TUNNEL_POLL_READ_TIMEOUT_MS = 35_000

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
            setRequestProperty("Connection", "keep-alive")
        }
    }

    fun finishConnection(conn: HttpsURLConnection, failed: Boolean) {
        if (failed) {
            runCatching { conn.disconnect() }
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

    private fun randomHex(bytes: Int): String =
        ByteArray(bytes).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }

    private fun pushNonce(sess: TunnelSession, nonce: String?) {
        val clean = nonce?.trim()?.lowercase(Locale.US).orEmpty()
        if (!clean.matches(digestPattern)) return
        val now = SystemClock.elapsedRealtime()
        synchronized(sess.cachedNonces) {
            while (sess.cachedNonces.isNotEmpty() && now - sess.cachedNonces.first().second >= NONCE_TTL_MS) {
                sess.cachedNonces.removeFirst()
            }
            sess.cachedNonces.addLast(clean to now)
            while (sess.cachedNonces.size > MAX_CACHED_NONCES) {
                sess.cachedNonces.removeFirst()
            }
        }
    }

    fun recordResponseMeta(
        deviceId: String,
        conn: HttpsURLConnection?,
        jsonObj: JSONObject? = null,
        markTrusted: Boolean = false,
    ) {
        val sess = sessions[deviceId] ?: return
        val headerNonce = conn?.getHeaderField("X-LD-Next-Nonce")
        pushNonce(sess, headerNonce)
        val bodyNonce = jsonObj?.optString("next_nonce", "")
        if (!bodyNonce.isNullOrBlank() && bodyNonce != headerNonce) {
            pushNonce(sess, bodyNonce)
        }
        if (markTrusted) {
            sess.remoteTrustedAt = SystemClock.elapsedRealtime()
        }
        sess.lastSeen = SystemClock.elapsedRealtime()
    }

    fun isRecentlyVerifiedByHost(deviceId: String, maxAgeMs: Long = 35_000L): Boolean {
        val sess = sessions[deviceId] ?: return false
        if (sess.stopEvent.get()) return false
        val verifiedAt = sess.remoteTrustedAt
        return verifiedAt > 0L && (SystemClock.elapsedRealtime() - verifiedAt) <= maxAgeMs
    }

    fun clearRemoteVerified(deviceId: String) {
        sessions[deviceId]?.remoteTrustedAt = 0L
    }

    fun clearCachedNonces(deviceId: String) {
        val sess = sessions[deviceId] ?: return
        synchronized(sess.cachedNonces) {
            sess.cachedNonces.clear()
        }
    }

    fun takeOrFetchNonce(deviceId: String, baseUrl: String, expectedFp: String): Pair<String, Boolean> {
        val sess = sessions[deviceId]
        if (sess != null) {
            val now = SystemClock.elapsedRealtime()
            synchronized(sess.cachedNonces) {
                while (sess.cachedNonces.isNotEmpty()) {
                    val (nonce, ts) = sess.cachedNonces.removeFirst()
                    if (now - ts < NONCE_TTL_MS && nonce.matches(digestPattern)) {
                        return nonce to true
                    }
                }
            }
        }
        return fetchVerifiedChallenge(baseUrl, expectedFp) to false
    }

    fun fetchVerifiedChallenge(baseUrl: String, expectedFp: String): String {
        val cNonce = randomHex(16)
        val conn = openTunnelConnection("$baseUrl/api/challenge?c=$cNonce").apply {
            connectTimeout = TUNNEL_CONNECT_TIMEOUT_MS
            readTimeout = TUNNEL_READ_TIMEOUT_MS
            requestMethod = "GET"
        }
        var failed = false
        return try {
            val code = conn.responseCode
            val raw = readText(if (code in 200..299) conn.inputStream else conn.errorStream, 65536)
            if (code != 200) {
                failed = true
                throw IOException("无法获取身份验证挑战（HTTP $code）")
            }
            val obj = JSONObject(raw)
            val nonce = obj.optString("nonce", "").lowercase(Locale.US)
            val fp = obj.optString("fingerprint", "").lowercase(Locale.US)
            val cert = obj.optString("certificate", "")
            val sig = obj.optString("server_sig", "")
            if (!nonce.matches(digestPattern) || fp != expectedFp) {
                failed = true
                throw AuthException("目标隧道设备指纹发生变化，请重新核对连接")
            }
            val transcript = "LanDrop-Tunnel-Challenge|$cNonce|$nonce|$expectedFp"
            if (cert.isBlank() || sig.isBlank() || !secureLink.verify(cert, expectedFp, transcript, sig)) {
                failed = true
                throw AuthException("目标隧道挑战签名校验失败")
            }
            nonce
        } catch (e: Exception) {
            failed = true
            throw e
        } finally {
            finishConnection(conn, failed)
        }
    }

    private fun signedRequest(
        sess: TunnelSession,
        method: String,
        path: String,
        query: String = "",
    ): Pair<HttpsURLConnection, Boolean> {
        val (nonce, fromCache) = takeOrFetchNonce(sess.deviceId, sess.baseUrl, sess.fingerprint)
        val proof = listOf("LanDrop/2.2", sess.fingerprint, deviceId, nonce, method, path).joinToString("\n")
        val sig = secureLink.sign(proof)
        val conn = openTunnelConnection("${sess.baseUrl}$path$query").apply {
            requestMethod = method
            setRequestProperty("X-LD-Id", deviceId)
            setRequestProperty("X-LD-Cert", secureLink.certificate)
            setRequestProperty("X-LD-Nonce", nonce)
            setRequestProperty("X-LD-Signature", sig)
        }
        return conn to fromCache
    }

    private fun tryFastHello(baseUrl: String, expectedFp: String): Pair<JSONObject?, String> {
        val cNonce = randomHex(16)
        val ts = System.currentTimeMillis() / 1000L
        val transcript = "LanDrop-Tunnel-FastHello|$cNonce|$ts|$expectedFp|$deviceId"
        val sig = secureLink.sign(transcript)
        val payload = JSONObject()
            .put("mode", "fast")
            .put("c_nonce", cNonce)
            .put("ts", ts)
            .put("device_id", deviceId)
            .put("device_name", deviceNameProvider())
            .put("os", "Android")
            .put("fingerprint", secureLink.fingerprint)
            .put("certificate", secureLink.certificate)
            .put("signature", sig)
            .toString().toByteArray(Charsets.UTF_8)
        val conn = openTunnelConnection("$baseUrl/api/tunnel/hello").apply {
            connectTimeout = TUNNEL_CONNECT_TIMEOUT_MS
            readTimeout = TUNNEL_READ_TIMEOUT_MS
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            setFixedLengthStreamingMode(payload.size)
        }
        var failed = false
        try {
            conn.outputStream.use { it.write(payload) }
            val code = conn.responseCode
            val raw = readText(if (code in 200..299) conn.inputStream else conn.errorStream, 65536)
            val obj = runCatching { JSONObject(raw) }.getOrNull()
            if (code == 400 || code == 401 || code == 409) {
                val fallbackNonce = obj?.optString("nonce", "")?.lowercase(Locale.US).orEmpty()
                return null to (if (fallbackNonce.matches(digestPattern)) fallbackNonce else "")
            }
            if (code != 200 || obj == null || !obj.optBoolean("ok", false)) {
                failed = true
                val err = obj?.optString("error", "").orEmpty()
                throw IOException(err.ifBlank { "隧道握手失败（HTTP $code）" })
            }
            val pid = obj.optString("device_id", "")
            val fp = obj.optString("fingerprint", "").lowercase(Locale.US)
            val cert = obj.optString("certificate", "")
            val serverSig = obj.optString("server_sig", "")
            if (pid.isBlank() || fp != expectedFp) {
                failed = true
                throw AuthException("目标隧道设备指纹与链接不一致，已中止连接")
            }
            if (pid == deviceId || fp == secureLink.fingerprint) {
                failed = true
                throw IllegalArgumentException("不能连接本机自己")
            }
            val infoTranscript = "LanDrop-Tunnel-Info|$cNonce|$pid|$fp"
            if (cert.isBlank() || serverSig.isBlank() || !secureLink.verify(cert, fp, infoTranscript, serverSig)) {
                failed = true
                throw AuthException("目标隧道设备签名校验失败，请确认电脑端为最新 LanDrop")
            }
            return obj to ""
        } catch (e: Exception) {
            failed = true
            throw e
        } finally {
            finishConnection(conn, failed)
        }
    }

    private fun sendHello(baseUrl: String, serverFp: String, preNonce: String? = null): JSONObject {
        val nonce = if (!preNonce.isNullOrBlank() && preNonce.lowercase(Locale.US).matches(digestPattern)) {
            preNonce.lowercase(Locale.US)
        } else {
            fetchVerifiedChallenge(baseUrl, serverFp)
        }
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
            connectTimeout = TUNNEL_CONNECT_TIMEOUT_MS
            readTimeout = TUNNEL_READ_TIMEOUT_MS
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            setFixedLengthStreamingMode(payload.size)
        }
        var failed = false
        try {
            conn.outputStream.use { it.write(payload) }
            val code = conn.responseCode
            val raw = readText(if (code in 200..299) conn.inputStream else conn.errorStream, 65536)
            if (code != 200) {
                failed = true
                val err = runCatching { JSONObject(raw).optString("error", "") }.getOrNull().orEmpty()
                throw IOException(err.ifBlank { "隧道握手失败（HTTP $code）" })
            }
            return runCatching { JSONObject(raw) }.getOrDefault(JSONObject())
        } catch (e: Exception) {
            failed = true
            throw e
        } finally {
            finishConnection(conn, failed)
        }
    }

    fun connect(rawLink: String): JSONObject {
        val (baseUrl, expectedFp) = parseTunnelLink(rawLink)

        // 1-RTT fast handshake when link includes expected fingerprint
        if (expectedFp.isNotEmpty()) {
            val (fastObj, fallbackNonce) = tryFastHello(baseUrl, expectedFp)
            if (fastObj != null) {
                val pid = fastObj.optString("device_id", "")
                val pname = fastObj.optString("device_name", pid).ifBlank { pid }
                val pos = fastObj.optString("os", "Unknown")
                val fp = fastObj.optString("fingerprint", "").lowercase(Locale.US)
                val sess = TunnelSession(pid, pname, pos, fp, baseUrl)
                pushNonce(sess, fastObj.optString("next_nonce", ""))
                if (fastObj.optBoolean("trusted_by_host", false)) {
                    sess.remoteTrustedAt = SystemClock.elapsedRealtime()
                }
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
            // Fallback to classic /api/info + /api/tunnel/hello (reusing challenge_nonce when available)
            return connectClassic(baseUrl, expectedFp, fallbackNonce)
        }

        return connectClassic(baseUrl, expectedFp, "")
    }

    private fun connectClassic(baseUrl: String, expectedFp: String, preChallengeNonce: String): JSONObject {
        val cNonce = randomHex(16)
        val conn = openTunnelConnection("$baseUrl/api/info?nonce=$cNonce").apply {
            connectTimeout = TUNNEL_CONNECT_TIMEOUT_MS
            readTimeout = TUNNEL_READ_TIMEOUT_MS
            requestMethod = "GET"
            setRequestProperty("Accept", "application/json")
        }
        var failed = false
        val info = try {
            val code = conn.responseCode
            val raw = readText(if (code in 200..299) conn.inputStream else conn.errorStream, 65536)
            if (code != 200) {
                failed = true
                throw IOException("无法连接目标隧道（HTTP $code）")
            }
            JSONObject(raw)
        } catch (e: Exception) {
            failed = true
            throw e
        } finally {
            finishConnection(conn, failed)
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
        val preNonce = preChallengeNonce.ifBlank { info.optString("challenge_nonce", "") }
        val helloRes = sendHello(baseUrl, fp, preNonce)

        val sess = TunnelSession(pid, pname, pos, fp, baseUrl)
        pushNonce(sess, helloRes.optString("next_nonce", ""))
        if (helloRes.optBoolean("trusted_by_host", false)) {
            sess.remoteTrustedAt = SystemClock.elapsedRealtime()
        }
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
        var retriedNonce = false
        while (!stopFlag.get() && !sess.stopEvent.get()) {
            try {
                val (conn, fromCache) = signedRequest(sess, "GET", "/api/tunnel/poll", "?wait=20")
                conn.connectTimeout = TUNNEL_CONNECT_TIMEOUT_MS
                conn.readTimeout = TUNNEL_POLL_READ_TIMEOUT_MS
                var failed = false
                val (code, raw) = try {
                    val st = conn.responseCode
                    val body = readText(if (st in 200..299) conn.inputStream else conn.errorStream, 2_000_000)
                    if (st == 200) {
                        val parsed = runCatching { JSONObject(body) }.getOrNull()
                        recordResponseMeta(sess.deviceId, conn, parsed, markTrusted = true)
                    } else if (st >= 500) {
                        failed = true
                    }
                    st to body
                } catch (e: Exception) {
                    failed = true
                    throw e
                } finally {
                    finishConnection(conn, failed)
                }
                if (code == 401 && fromCache && !retriedNonce) {
                    retriedNonce = true
                    clearCachedNonces(sess.deviceId)
                    continue
                }
                retriedNonce = false
                if (code == 401 || code == 403) {
                    clearRemoteVerified(sess.deviceId)
                    sess.lastSeen = SystemClock.elapsedRealtime()
                    runCatching {
                        val helloRes = sendHello(sess.baseUrl, sess.fingerprint)
                        pushNonce(sess, helloRes.optString("next_nonce", ""))
                        if (helloRes.optBoolean("trusted_by_host", false)) {
                            sess.remoteTrustedAt = SystemClock.elapsedRealtime()
                        }
                    }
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
                retriedNonce = false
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
            var attempt = 0
            while (attempt < 2) {
                val (conn, fromCache) = signedRequest(sess, "POST", "/api/tunnel/ack")
                conn.connectTimeout = TUNNEL_CONNECT_TIMEOUT_MS
                conn.readTimeout = TUNNEL_READ_TIMEOUT_MS
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                conn.setFixedLengthStreamingMode(payload.size)
                var failed = false
                val code = try {
                    conn.outputStream.use { it.write(payload) }
                    val st = conn.responseCode
                    val respText = readText(if (st in 200..299) conn.inputStream else conn.errorStream, 4096)
                    if (st == 200) {
                        recordResponseMeta(sess.deviceId, conn, runCatching { JSONObject(respText) }.getOrNull(), markTrusted = true)
                    }
                    st
                } catch (e: Exception) {
                    failed = true
                    throw e
                } finally {
                    finishConnection(conn, failed)
                }
                if (code == 401 && fromCache && attempt == 0) {
                    clearCachedNonces(sess.deviceId)
                    attempt++
                    continue
                }
                break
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
                    var chunkDone = false
                    var attempt = 0
                    while (!chunkDone && attempt < 2) {
                        val (conn, fromCache) = signedRequest(sess, "GET", "/api/tunnel/file", q)
                        conn.connectTimeout = TUNNEL_CONNECT_TIMEOUT_MS
                        conn.readTimeout = 60_000
                        var failed = false
                        try {
                            val code = conn.responseCode
                            if (code == 401 && fromCache && attempt == 0) {
                                runCatching { readText(conn.errorStream, 4096) }
                                clearCachedNonces(sess.deviceId)
                                attempt++
                                continue
                            }
                            if (code != 200) {
                                failed = true
                                runCatching { readText(conn.errorStream, 4096) }
                                throw IOException("分块拉取失败（HTTP $code）")
                            }
                            recordResponseMeta(sess.deviceId, conn, markTrusted = true)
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
                            if (chunkGot <= 0L) {
                                failed = true
                                throw IOException("文件分块为空")
                            }
                            received += chunkGot
                            chunkDone = true
                        } catch (e: Exception) {
                            failed = true
                            throw e
                        } finally {
                            finishConnection(conn, failed)
                        }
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
                val (conn, _) = signedRequest(sess, "POST", "/api/tunnel/bye")
                conn.connectTimeout = 4000
                conn.readTimeout = 4000
                conn.doOutput = true
                conn.setFixedLengthStreamingMode(0)
                try {
                    conn.responseCode
                    runCatching { readText(conn.inputStream, 4096) }
                } finally {
                    finishConnection(conn, true)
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
