package com.local.landrop

import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import java.security.MessageDigest

internal const val MAX_JSON_BODY = 1_048_576
private const val MAX_CLIENTS = 16
private val headerName = Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+")
private val contentLength = Regex("[0-9]{1,19}")

internal fun ByteArray.toHexStringLower(): String = buildString(size * 2) {
    val hex = "0123456789abcdef"
    for (b in this@toHexStringLower) {
        append(hex[(b.toInt() and 255) ushr 4])
        append(hex[b.toInt() and 15])
    }
}

/** Tiny HTTPS server exposed to Mac / Windows on the LAN. */
class LanHttpServer(private val engine: LanDropEngine, private val port: Int) {
    @Volatile private var serverSocket: SSLServerSocket? = null
    @Volatile private var running = false
    private val clients = HashSet<SSLSocket>()
    private val challenges = Challenges()

    @Synchronized
    fun start(): Boolean {
        if (running) return true
        return try {
            val socket = engine.secureLink.serverSocket()
            serverSocket = socket
            socket.reuseAddress = true
            socket.bind(InetSocketAddress("0.0.0.0", port))
            running = true
            Thread({ acceptLoop(socket) }, "landrop-http-$port").apply {
                isDaemon = true
                start()
            }
            true
        } catch (_: Throwable) {
            stop()
            false
        }
    }

    @Synchronized
    fun stop() {
        running = false
        runCatching { serverSocket?.close() }
        serverSocket = null
        synchronized(clients) {
            clients.forEach { runCatching { it.close() } }
            clients.clear()
        }
    }

    private fun acceptLoop(socket: SSLServerSocket) {
        while (running && socket === serverSocket) {
            val client = try {
                socket.accept() as SSLSocket
            } catch (_: Throwable) {
                if (running) { try { Thread.sleep(150) } catch (_: InterruptedException) {} }
                continue
            }
            val accepted = synchronized(clients) {
                running && socket === serverSocket && clients.size < MAX_CLIENTS && clients.add(client)
            }
            if (!accepted) {
                runCatching { client.close() }
                continue
            }
            Thread({ handleClient(client) }, "landrop-http-client").apply {
                isDaemon = true
                start()
            }
        }
    }

    private fun handleClient(client: SSLSocket) {
        try {
            client.soTimeout = 10_000
            client.startHandshake()
            if (client.session.protocol != "TLSv1.3") return
            val input = BufferedInputStream(client.getInputStream(), 64 * 1024)
            val requestLine = readLine(input) ?: return
            val parts = requestLine.split(' ')
            if (parts.size != 3 || parts[2] !in setOf("HTTP/1.0", "HTTP/1.1") ||
                !parts[1].startsWith('/') || requestLine.any { it.code !in 32..126 }) return
            val method = parts[0].uppercase()
            val target = parts[1]
            val path = target.substringBefore('?')
            val headers = HashMap<String, String>()
            val out = client.getOutputStream()
            var headerBytes = 0
            var headerCount = 0
            while (true) {
                val line = readLine(input) ?: return
                if (line.isEmpty()) break
                headerBytes += line.length + 2
                if (headerBytes > 65_536 || ++headerCount > 128) {
                    writeJson(out, 400, errorJson("请求头过大")); return
                }
                val colon = line.indexOf(':')
                if (colon <= 0) { writeJson(out, 400, errorJson("请求头无效")); return }
                val key = line.substring(0, colon).lowercase()
                val value = line.substring(colon + 1).trim(' ', '\t')
                if (!key.matches(headerName) || value.any { (it.code < 32 && it != '\t') || it.code == 127 } ||
                    key == "transfer-encoding" || (key == "content-length" &&
                        (!value.matches(contentLength) || value.toLongOrNull() == null)) ||
                    (key in headers && (key == "content-length" || key == "content-type" || key.startsWith("x-")))) {
                    writeJson(out, 400, errorJson("重复或不支持的请求头")); return
                }
                headers[key] = value
            }

            if (method == "GET" && path == "/api/info") {
                writeJson(out, 200, engine.infoJson())
                return
            }
            if (method == "GET" && path == "/api/challenge") {
                writeJson(out, 200, JSONObject().put("nonce", challenges.issue()))
                return
            }
            val sender = authenticate(headers, method, path)
            if (sender == null) {
                writeJson(out, 403, errorJson("未通过设备验证，请在两端核对指纹并信任对方"))
                return
            }
            client.soTimeout = 120_000
            // History and the local peer roster are private to the native UI.
            if (method == "GET" && path == "/api/auth-check") {
                writeJson(out, 200, JSONObject().put("ok", true))
                return
            }
            if (method == "GET" && path == "/api/shared") {
                writeJson(out, 200, engine.sharedJson())
                return
            }
            if (method == "GET" && path == "/api/shared/download") {
                val query = parseQuery(target.substringAfter('?', ""))
                val rel = query["path"] ?: query["rel_path"] ?: ""
                val entry = engine.fileStore.findSharedEntry(rel)
                if (entry == null) {
                    writeJson(out, 404, errorJson("共享文件不存在")); return
                }
                sendSharedEntry(out, entry); return
            }
            if (method == "POST" && path == "/api/upload") {
                if (headers["expect"]?.contains("100-continue", ignoreCase = true) == true) {
                    out.write("HTTP/1.1 100 Continue\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    out.flush()
                }
                val length = headers["content-length"]?.toLongOrNull() ?: -1L
                val (code, obj) = engine.handleUpload(headers, input, length, sender.deviceName, sender.deviceId)
                writeJson(out, code, obj)
                return
            }
            if (method == "POST" && path == "/api/upload/init") {
                if (headers["expect"]?.contains("100-continue", ignoreCase = true) == true) {
                    out.write("HTTP/1.1 100 Continue\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    out.flush()
                }
                val obj = readJsonBody(headers, input, out) ?: return
                val (code, resp) = engine.handleUploadInit(obj, sender)
                writeJson(out, code, resp)
                return
            }
            if (method == "POST" && path == "/api/upload/chunk") {
                if (headers["expect"]?.contains("100-continue", ignoreCase = true) == true) {
                    out.write("HTTP/1.1 100 Continue\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    out.flush()
                }
                val length = headers["content-length"]?.toLongOrNull() ?: -1L
                val (code, resp) = engine.handleUploadChunk(headers, input, length, sender)
                writeJson(out, code, resp)
                return
            }
            if (method == "POST" && path == "/api/upload/complete") {
                if (headers["expect"]?.contains("100-continue", ignoreCase = true) == true) {
                    out.write("HTTP/1.1 100 Continue\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    out.flush()
                }
                val obj = readJsonBody(headers, input, out) ?: return
                val (code, resp) = engine.handleUploadComplete(obj, sender)
                writeJson(out, code, resp)
                return
            }
            if (method == "POST" && path == "/api/upload/cancel") {
                if (headers["expect"]?.contains("100-continue", ignoreCase = true) == true) {
                    out.write("HTTP/1.1 100 Continue\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    out.flush()
                }
                val obj = readJsonBody(headers, input, out) ?: return
                val (code, resp) = engine.handleUploadCancel(obj, sender)
                writeJson(out, code, resp)
                return
            }
            if (method == "POST" && path == "/api/clipboard") {
                val obj = readJsonBody(headers, input, out) ?: return
                val text = obj.opt("text") as? String ?: ""
                if (text.isBlank()) { writeJson(out, 400, errorJson("text is empty")); return }
                engine.receiveClipboard(text, sender.deviceName, sender.deviceId)
                writeJson(out, 200, JSONObject().put("ok", true))
                return
            }
            writeJson(out, 404, errorJson("not found"))
        } catch (_: Throwable) {
            // Peer disconnected or request was malformed; close this connection only.
        } finally {
            runCatching { client.close() }
            synchronized(clients) { clients.remove(client) }
        }
    }

    private fun readJsonBody(headers: Map<String, String>, input: InputStream, out: OutputStream): JSONObject? {
        val length = headers["content-length"]?.toLongOrNull() ?: -1L
        if (length < 0) { writeJson(out, 411, errorJson("缺少 Content-Length")); return null }
        if (length > MAX_JSON_BODY) { writeJson(out, 413, errorJson("请求内容过大")); return null }
        val bytes = readExactly(input, length.toInt())
        return try {
            JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
        } catch (_: Exception) {
            writeJson(out, 400, errorJson("invalid json"))
            null
        }
    }

    private fun readExactly(input: InputStream, length: Int): ByteArray {
        val bytes = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val n = input.read(bytes, offset, length - offset)
            if (n < 0) throw IOException("body ended early")
            offset += n
        }
        return bytes
    }

    private fun errorJson(message: String): JSONObject =
        JSONObject().put("ok", false).put("error", message)

    private fun authenticate(headers: Map<String, String>, method: String, path: String): TrustedPeer? {
        val id = headers["x-ld-id"] ?: return null
        val cert = headers["x-ld-cert"] ?: return null
        val signature = headers["x-ld-signature"] ?: return null
        val nonce = headers["x-ld-nonce"] ?: return null
        val trusted = engine.trustStore.find(id) ?: return null
        if (!challenges.consume(nonce)) return null
        val message = signedRequest(engine.fingerprint, id, nonce, method, path)
        val valid = runCatching {
            engine.secureLink.verify(cert, trusted.fingerprint, message, signature)
        }.getOrDefault(false)
        return trusted.takeIf { valid && engine.trustStore.find(id) == trusted }
    }

    private fun writeJson(out: OutputStream, code: Int, obj: JSONObject) {
        val body = obj.toString().toByteArray(Charsets.UTF_8)
        val head = "HTTP/1.1 $code ${reason(code)}\r\n" +
            "Content-Type: application/json; charset=utf-8\r\n" +
            "Content-Length: ${body.size}\r\n" +
            "Cache-Control: no-store\r\n" +
            "Connection: close\r\n" + "\r\n"
        out.write(head.toByteArray(Charsets.ISO_8859_1))
        out.write(body)
        out.flush()
    }

    private fun writeDownloadHeaders(out: OutputStream, name: String, length: Long, sha256: String) {
        val mime = runCatching {
            java.net.URLConnection.guessContentTypeFromName(name)
        }.getOrNull() ?: "application/octet-stream"
        val head = "HTTP/1.1 200 OK\r\n" +
            "Content-Type: $mime\r\n" +
            "Content-Length: $length\r\n" +
            "X-Content-SHA256: $sha256\r\n" +
            "Content-Disposition: attachment; filename*=UTF-8''${java.net.URLEncoder.encode(name, "UTF-8").replace("+", "%20")}\r\n" +
            "Cache-Control: no-store\r\n" +
            "Connection: close\r\n" + "\r\n"
        out.write(head.toByteArray(Charsets.ISO_8859_1))
    }

    private fun sendSharedEntry(out: OutputStream, entry: FileStore.SharedEntry) {
        if (entry.file != null) {
            sendFile(out, entry.file)
            return
        }
        val uri = entry.uri ?: throw IOException("共享文件不可用")
        var headersSent = false
        val pfdHandled = runCatching {
            val pfd = engine.fileStore.openSharedPfd(uri) ?: return@runCatching false
            pfd.use {
                java.io.FileInputStream(it.fileDescriptor).use { input ->
                    val digest = MessageDigest.getInstance("SHA-256")
                    val buffer = ByteArray(128 * 1024)
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        digest.update(buffer, 0, n)
                    }
                    val length = input.channel.position()
                    input.channel.position(0L)
                    headersSent = true
                    writeDownloadHeaders(out, entry.name, length, digest.digest().toHexStringLower())
                    input.copyTo(out, 128 * 1024)
                    out.flush()
                    true
                }
            }
        }.getOrElse { exc ->
            if (headersSent) throw exc
            false
        }
        if (pfdHandled) return

        val digest = MessageDigest.getInstance("SHA-256")
        var length = 0L
        val first = engine.fileStore.openSharedStream(uri) ?: throw IOException("无法读取共享文件")
        first.use { input ->
            val buffer = ByteArray(128 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
                length += n
            }
        }
        val second = engine.fileStore.openSharedStream(uri) ?: throw IOException("无法读取共享文件")
        second.use { input ->
            writeDownloadHeaders(out, entry.name, length, digest.digest().toHexStringLower())
            input.copyTo(out, 128 * 1024)
            out.flush()
        }
    }

    // Read twice through one descriptor: a concurrent delete/re-import must not
    // replace the bytes between computing the digest and sending the response.
    private fun sendFile(out: OutputStream, file: java.io.File) = file.inputStream().use { input ->
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(128 * 1024)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            digest.update(buffer, 0, n)
        }
        val length = input.channel.position()
        input.channel.position(0L)
        writeDownloadHeaders(out, file.name, length, digest.digest().toHexStringLower())
        input.copyTo(out, 128 * 1024)
        out.flush()
    }

    private fun reason(code: Int): String = when (code) {
        200 -> "OK"; 204 -> "No Content"; 400 -> "Bad Request"; 401 -> "Unauthorized"
        403 -> "Forbidden"; 404 -> "Not Found"; 405 -> "Method Not Allowed"
        409 -> "Conflict"; 411 -> "Length Required"; 413 -> "Payload Too Large"
        422 -> "Unprocessable Content"; 429 -> "Too Many Requests"
        500 -> "Internal Server Error"; 507 -> "Insufficient Storage"
        else -> "Error"
    }

    private fun readLine(input: InputStream, max: Int = 16_384): String? {
        val out = ByteArrayOutputStream()
        while (out.size() <= max) {
            val b = input.read()
            if (b < 0) return null
            if (b == '\n'.code) return String(out.toByteArray(), Charsets.ISO_8859_1).removeSuffix("\r")
            out.write(b)
        }
        throw IOException("line too long")
    }

    private fun parseQuery(raw: String): Map<String, String> {
        if (raw.isEmpty()) return emptyMap()
        val map = HashMap<String, String>()
        for (pair in raw.split('&')) {
            if (pair.isEmpty()) continue
            val k = pair.substringBefore('=')
            val v = pair.substringAfter('=', "")
            map[percentDecode(k, true)] = percentDecode(v, true)
        }
        return map
    }
}

fun percentDecode(input: String, plusAsSpace: Boolean): String {
    val out = ByteArrayOutputStream()
    var i = 0
    while (i < input.length) {
        val c = input[i]
        when {
            c == '%' && i + 2 < input.length -> {
                val hi = Character.digit(input[i + 1], 16)
                val lo = Character.digit(input[i + 2], 16)
                if (hi >= 0 && lo >= 0) {
                    out.write((hi shl 4) or lo); i += 3
                } else {
                    out.write(c.toString().toByteArray(Charsets.UTF_8)); i++
                }
            }
            c == '+' && plusAsSpace -> { out.write(' '.code); i++ }
            else -> {
                val start = i
                i++
                while (i < input.length && input[i] != '%' && !(plusAsSpace && input[i] == '+')) i++
                out.write(input.substring(start, i).toByteArray(Charsets.UTF_8))
            }
        }
    }
    return String(out.toByteArray(), Charsets.UTF_8)
}
