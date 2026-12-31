package com.local.landrop

import android.content.Context
import android.content.SharedPreferences
import android.net.Uri
import android.os.SystemClock
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Proxy
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Android native implementation of LanDrop-WAN-v2:
 * - Zero-server UDP P2P direct connection via LDP2P-... tickets (STUN + IPv6 + ECDH + ECDSA)
 * - Short-code (LD-XXXX-XXXX) signaling with automatic UDP hole-punching and encrypted binary relay fallback
 * - Reliable UDP ARQ (sliding window W=64, 64-bit SACK bitmap, delayed ACK, adaptive RTO)
 * Zero new third-party dependencies.
 */
internal class WanEngine(
    private val context: Context,
    private val prefs: SharedPreferences,
    private val deviceId: String,
    private val deviceNameProvider: () -> String,
    private val secureLink: SecureLink,
    private val trustStore: TrustStore,
    private val fileStore: FileStore,
    private val onStateChanged: () -> Unit,
    private val onIncomingText: (peerId: String, peerName: String, text: String) -> Unit,
    private val onIncomingFileEvent: (item: TimelineItem) -> Unit,
    private val conflictPolicyProvider: () -> String,
) {
    companion object {
        private const val TICKET_PREFIX = "LDP2P-"
        private const val STUN_COOKIE = 0x2112A442
        private val STUN_SERVERS = listOf(
            "stun.miwifi.com" to 3478,
            "stun.l.google.com" to 19302,
            "stun1.l.google.com" to 19302,
            "stun2.l.google.com" to 19302,
            "stun.cloudflare.com" to 3478,
        )
        private val MAGIC = byteArrayOf('L'.code.toByte(), 'D'.code.toByte())
        private const val TYPE_PUNCH_SYN: Byte = 0x01
        private const val TYPE_PUNCH_ACK: Byte = 0x02
        private const val TYPE_ENC_DATA: Byte = 0x10
        private const val TYPE_ENC_ACK: Byte = 0x11
        private const val TYPE_PING: Byte = 0x12
        private const val TYPE_PONG: Byte = 0x13

        private const val KIND_CTRL_JSON = 1
        private const val KIND_FILE_SLICE = 2

        private const val UDP_SLICE_MAX = 1024
        private const val RELAY_SLICE_MAX = 256 * 1024
        const val WAN_CHUNK_SIZE = 256 * 1024

        private const val WINDOW_SIZE = 64
        private const val DELAYED_ACK_COUNT = 8
        private const val DELAYED_ACK_MS = 20L
        private const val MIN_RTO_MS = 120L
        private const val MAX_RTO_MS = 1500L
        private const val PUNCH_INTERVAL_MS = 200L
        private const val PING_INTERVAL_MS = 3000L
        private const val P2P_KEEPALIVE_TIMEOUT_MS = 30_000L
        private const val P2P_PROBE_CANDIDATES_AFTER_MS = 6_000L
        private const val MANUAL_P2P_PUNCH_TIMEOUT_MS = 120_000L
        private const val CODE_TTL_MS = 600_000L
        private const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        private const val PREF_RELAY_URL = "wan_relay_url"
        private const val PREF_RELAY_TOKEN = "wan_relay_token"
    }

    private val random = SecureRandom()
    private val lock = Any()
    private val stopFlag = AtomicBoolean(false)
    private val ioPool = Executors.newCachedThreadPool()

    @Volatile private var code: String = genCode()
    @Volatile private var codeExpiresAt: Long = System.currentTimeMillis() + CODE_TTL_MS
    @Volatile private var relayOk: Boolean = false
    @Volatile private var latencyMs: Int = 0
    @Volatile private var natType: String = "unknown"
    @Volatile private var stunOk: Boolean = false
    @Volatile private var ipv6Ok: Boolean = false
    @Volatile private var ipv6StunOk: Boolean = false
    @Volatile private var proxyTun: Boolean = false
    @Volatile private var natProbedAtMs: Long = 0L
    @Volatile private var lastPunchError: String = ""
    @Volatile private var publicEndpoints: List<String> = emptyList()
    @Volatile private var cachedEndpoints: List<String> = emptyList()
    @Volatile private var lastInviteTicket: String = ""
    @Volatile private var lastReplyTicket: String = ""

    private var sock4: DatagramSocket? = null
    private var sock6: DatagramSocket? = null
    private var port4: Int = 0
    private var port6: Int = 0
    private var tickStarted = false
    private val watcherGen = AtomicInteger(0)

    private val stunWaiters = ConcurrentHashMap<String, (Pair<String, Int>?) -> Unit>()
    private val pending = ConcurrentHashMap<String, PendingHandshake>()
    private val sessionsByPeer = ConcurrentHashMap<String, WanSession>()
    private val sessionsBySid = ConcurrentHashMap<String, WanSession>()

    private data class PendingHandshake(
        val sessionId: String,
        val sidBytes: ByteArray,
        val keyPair: KeyPair,
        val pubB64u: String,
        @Volatile var expectedFp: String = "",
        @Volatile var peerId: String = "",
        @Volatile var peerName: String = "",
        @Volatile var peerOs: String = "Unknown",
        @Volatile var peerPub: String = "",
        @Volatile var peerEndpoints: List<InetSocketAddress> = emptyList(),
        val relayRoom: String = "",
        val relayUrl: String = "",
        val relayToken: String = "",
        val p2pTimeoutMs: Long = 3500L,
        val fallbackToRelay: Boolean = false,
        val connected: AtomicBoolean = AtomicBoolean(false),
        val cancelled: AtomicBoolean = AtomicBoolean(false),
    )

    private data class InboundUpload(
        val uploadId: String,
        val relPath: String,
        val size: Long,
        val sha256: String,
        val conflict: String,
        val partFile: File,
        val metaFile: File,
        val chunkSize: Int = WAN_CHUNK_SIZE,
        val lock: Any = Any(),
        val receivedChunks: MutableSet<Int> = HashSet(),
        @Volatile var writtenBytes: Long = 0L,
    )

    private class InflightEntry(
        val packet: ByteArray,
        @Volatile var sentAtMs: Long,
        @Volatile var rtoMs: Long,
        @Volatile var retries: Int = 0,
    )

    private inner class ReliableChannel(
        private val key: ByteArray,
        private val sidBytes: ByteArray,
        private val sendRaw: (ByteArray) -> Unit,
        private val onDeliver: (Int, ByteArray) -> Unit,
    ) {
        private val chLock = Object()
        private var closed = false
        private var nextSeq = 0L
        private var sendBase = 0L
        private val inflight = HashMap<Long, InflightEntry>()
        private var rttMs = 80.0
        private var rtoMs = MIN_RTO_MS

        private var recvNext = 0L
        private val recvBuf = HashMap<Long, Pair<Int, ByteArray>>()
        private var unackedCount = 0
        private var lastAckAt = SystemClock.elapsedRealtime()
        private var needAck = false

        fun close() {
            synchronized(chLock) {
                closed = true
                chLock.notifyAll()
            }
        }

        fun send(kind: Int, body: ByteArray, timeoutMs: Long = 15_000L): Long {
            val deadline = SystemClock.elapsedRealtime() + timeoutMs
            val pkt: ByteArray
            val seq: Long
            synchronized(chLock) {
                while (!closed && (nextSeq - sendBase) >= WINDOW_SIZE) {
                    val rem = deadline - SystemClock.elapsedRealtime()
                    if (rem <= 0L) throw RuntimeException("P2P 发送窗口已满，对方响应超时")
                    chLock.wait(minOf(rem, 200L))
                }
                if (closed) throw RuntimeException("P2P 连接已关闭")
                seq = nextSeq++
                pkt = packEncData(key, sidBytes, seq.toInt(), kind, body)
                inflight[seq] = InflightEntry(pkt, SystemClock.elapsedRealtime(), rtoMs, 0)
            }
            sendRaw(pkt)
            return seq
        }

        fun onDataPacket(packet: ByteArray): Boolean {
            val parsed = unpackEncData(key, packet) ?: return false
            if (!parsed.sidBytes.contentEquals(sidBytes)) return false
            val seq = parsed.seq.toLong() and 0xFFFFFFFFL
            val toDeliver = ArrayList<Pair<Int, ByteArray>>()
            var ackPkt: ByteArray? = null
            synchronized(chLock) {
                if (closed) return false
                val gap: Boolean
                if (seq >= recvNext) {
                    if (!recvBuf.containsKey(seq) && (seq - recvNext) < WINDOW_SIZE * 2) {
                        recvBuf[seq] = parsed.kind to parsed.body
                    }
                    while (true) {
                        val next = recvBuf.remove(recvNext) ?: break
                        toDeliver.add(next)
                        recvNext++
                    }
                    gap = seq > recvNext
                } else {
                    gap = false
                }
                unackedCount++
                needAck = true
                if (gap || unackedCount >= DELAYED_ACK_COUNT) {
                    ackPkt = buildAckLocked()
                }
            }
            if (ackPkt != null) sendRaw(ackPkt!!)
            for ((k, b) in toDeliver) onDeliver(k, b)
            return true
        }

        fun onAckPacket(packet: ByteArray): Boolean {
            val parsed = unpackEncAck(key, packet) ?: return false
            if (!parsed.sidBytes.contentEquals(sidBytes)) return false
            val ackSeq = parsed.ackSeq.toLong() and 0xFFFFFFFFL
            val sackMask = parsed.sackMask
            val now = SystemClock.elapsedRealtime()
            synchronized(chLock) {
                val it = inflight.entries.iterator()
                while (it.hasNext()) {
                    val (s, entry) = it.next()
                    val bit = (s - ackSeq).toInt()
                    val acked = (s < ackSeq) || (bit in 0..63 && ((sackMask ushr bit) and 1L) == 1L)
                    if (acked) {
                        if (entry.retries == 0) {
                            val sample = maxOf(5.0, (now - entry.sentAtMs).toDouble())
                            rttMs = 0.8 * rttMs + 0.2 * sample
                            rtoMs = (rttMs * 2.0).toLong().coerceIn(MIN_RTO_MS, MAX_RTO_MS)
                        }
                        it.remove()
                    }
                }
                if (ackSeq > sendBase) sendBase = ackSeq
                chLock.notifyAll()
            }
            return true
        }

        private fun buildAckLocked(): ByteArray {
            val base = recvNext
            var mask = 0L
            for (s in recvBuf.keys) {
                val bit = (s - base).toInt()
                if (bit in 0..63) mask = mask or (1L shl bit)
            }
            unackedCount = 0
            needAck = false
            lastAckAt = SystemClock.elapsedRealtime()
            return packEncAck(key, sidBytes, base.toInt(), mask)
        }

        fun tick() {
            val now = SystemClock.elapsedRealtime()
            val toSend = ArrayList<ByteArray>()
            synchronized(chLock) {
                if (closed) return
                if (needAck && (now - lastAckAt) >= DELAYED_ACK_MS) {
                    toSend.add(buildAckLocked())
                }
                for (entry in inflight.values) {
                    if (now - entry.sentAtMs >= entry.rtoMs) {
                        entry.sentAtMs = now
                        entry.rtoMs = minOf(MAX_RTO_MS, (entry.rtoMs * 1.5).toLong())
                        entry.retries++
                        toSend.add(entry.packet)
                    }
                }
            }
            for (pkt in toSend) sendRaw(pkt)
        }

        fun waitDrained(timeoutMs: Long = 30_000L): Boolean {
            val deadline = SystemClock.elapsedRealtime() + timeoutMs
            synchronized(chLock) {
                while (inflight.isNotEmpty() && !closed) {
                    val rem = deadline - SystemClock.elapsedRealtime()
                    if (rem <= 0L) return false
                    chLock.wait(minOf(rem, 100L))
                }
                return inflight.isEmpty()
            }
        }
    }

    private inner class WanSession(
        val sessionId: String,
        val sidBytes: ByteArray,
        val key: ByteArray,
        val peerId: String,
        val peerName: String,
        val peerOs: String,
        val peerFp: String,
        @Volatile var transport: String,
        @Volatile var remoteAddr: InetSocketAddress? = null,
        val relayRoom: String = "",
        val relayUrl: String = "",
        val relayToken: String = "",
        val localPubB64u: String = "",
        initialCandidates: List<InetSocketAddress> = emptyList(),
    ) {
        val connectedAt = System.currentTimeMillis()
        @Volatile var rttMs: Int = 0
        @Volatile var lastRxAt: Long = SystemClock.elapsedRealtime()
        val closed = AtomicBoolean(false)
        private val candidateLock = Any()
        private val candidateAddrs = ArrayList<InetSocketAddress>()
        private val relaySeq = AtomicInteger(0)
        private val rpcWaiters = ConcurrentHashMap<String, Pair<CountDownLatch, Array<JSONObject?>>>()
        private val inboundUploads = ConcurrentHashMap<String, InboundUpload>()
        private val relayRxStarted = AtomicBoolean(false)

        init {
            addCandidates(initialCandidates)
        }

        fun addCandidates(addrs: List<InetSocketAddress>): List<InetSocketAddress> {
            val added = ArrayList<InetSocketAddress>()
            synchronized(candidateLock) {
                for (addr in addrs) {
                    if (addr !in candidateAddrs && candidateAddrs.size < 12) {
                        candidateAddrs.add(addr)
                        added.add(addr)
                    }
                }
            }
            return added
        }

        fun snapshotCandidates(): List<InetSocketAddress> = synchronized(candidateLock) { candidateAddrs.toList() }

        fun markRx() {
            lastRxAt = SystemClock.elapsedRealtime()
        }

        val channel = ReliableChannel(
            key = key,
            sidBytes = sidBytes,
            sendRaw = { pkt -> remoteAddr?.let { sendUdp(pkt, it) } },
            onDeliver = { kind, body -> onDeliver(kind, body) },
        )

        fun isTrusted(): Boolean = trustStore.find(peerId)?.fingerprint == peerFp

        fun toPeer(): Peer = Peer(
            deviceId = peerId,
            deviceName = peerName,
            ip = if (transport == "p2p") "P2P" + (if (rttMs > 0) " · ${rttMs}ms" else "") else "中继",
            port = 0,
            os = peerOs.ifBlank { "Unknown" },
            fingerprint = peerFp,
            source = "wan",
            lastSeen = SystemClock.elapsedRealtime(),
            wanTransport = transport,
            wanRttMs = rttMs,
        )

        fun toStatusJson(): JSONObject = JSONObject()
            .put("sessionId", sessionId)
            .put("deviceId", peerId)
            .put("deviceName", peerName)
            .put("os", peerOs)
            .put("transport", transport)
            .put("rttMs", rttMs)
            .put("trusted", isTrusted())
            .put("connectedAt", connectedAt)

        fun sendCtrl(obj: JSONObject) {
            val raw = obj.toString().toByteArray(Charsets.UTF_8)
            if (transport == "p2p") {
                channel.send(KIND_CTRL_JSON, raw)
            } else {
                sendRelayFrame(KIND_CTRL_JSON, raw)
            }
        }

        fun rpc(obj: JSONObject, timeoutMs: Long = 15_000L): JSONObject {
            val reqId = randomHex(6)
            obj.put("req_id", reqId)
            val latch = CountDownLatch(1)
            val holder = arrayOfNulls<JSONObject>(1)
            rpcWaiters[reqId] = latch to holder
            return try {
                sendCtrl(obj)
                if (!latch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
                    throw RuntimeException("等待对方确认超时（P2P 链路无响应，可能受对称 NAT、代理 TUN 或网络切换影响）")
                }
                val resp = holder[0] ?: throw RuntimeException("对方未返回有效响应")
                if (!resp.optBoolean("ok", true)) {
                    val status = resp.optInt("status", 400)
                    val err = resp.optString("error", "对方拒绝请求")
                    if (status == 401 || status == 403) throw AuthException(err)
                    throw RuntimeException(err)
                }
                resp
            } finally {
                rpcWaiters.remove(reqId)
            }
        }

        fun sendFileBytes(uploadIdHex: String, offset: Long, raw: ByteArray) {
            val step = if (transport == "p2p") UDP_SLICE_MAX else RELAY_SLICE_MAX
            var pos = 0
            while (pos < raw.size) {
                val end = minOf(raw.size, pos + step)
                val slice = raw.copyOfRange(pos, end)
                val body = packFileSlice(uploadIdHex, offset + pos, slice)
                if (transport == "p2p") {
                    channel.send(KIND_FILE_SLICE, body)
                } else {
                    sendRelayFrame(KIND_FILE_SLICE, body)
                }
                pos = end
            }
        }

        private fun sendRelayFrame(kind: Int, body: ByteArray) {
            if (relayUrl.isBlank() || relayRoom.isBlank()) throw RuntimeException("跨公网中继未就绪")
            val seq = relaySeq.getAndIncrement()
            val pkt = packEncData(key, sidBytes, seq, kind, body)
            val url = "$relayUrl/room/$relayRoom/frame?sender=${URLEncoder.encode(deviceId, "UTF-8")}"
            for (attempt in 0..3) {
                if (closed.get()) throw RuntimeException("会话已断开")
                val (status, _) = httpRequest(url, "POST", pkt, "application/octet-stream", relayToken, 15_000)
                if (status == 200) return
                if (status == 429) {
                    Thread.sleep(150L * (attempt + 1))
                    continue
                }
                if (status == 401) throw RuntimeException("中继节点鉴权失败，请检查访问令牌")
                throw RuntimeException("中继转发失败（HTTP $status）")
            }
            throw RuntimeException("中继缓冲繁忙，请稍后重试")
        }

        fun startRelayReceiver() {
            if (!relayRxStarted.compareAndSet(false, true)) return
            ioPool.execute {
                val url = "$relayUrl/room/$relayRoom/frame?receiver=${URLEncoder.encode(deviceId, "UTF-8")}&wait=10"
                while (!closed.get() && !stopFlag.get() && transport == "relay") {
                    try {
                        val (status, data) = httpRequest(url, "GET", null, null, relayToken, 14_000)
                        if (status == 204) continue
                        if (status != 200) {
                            Thread.sleep(500)
                            continue
                        }
                        var pos = 0
                        while (pos + 4 <= data.size) {
                            val flen = ByteBuffer.wrap(data, pos, 4).order(ByteOrder.BIG_ENDIAN).int
                            pos += 4
                            if (flen <= 0 || pos + flen > data.size) break
                            val frame = data.copyOfRange(pos, pos + flen)
                            pos += flen
                            val parsed = unpackEncData(key, frame)
                            if (parsed != null && parsed.sidBytes.contentEquals(sidBytes)) {
                                onDeliver(parsed.kind, parsed.body)
                            }
                        }
                    } catch (_: Exception) {
                        if (closed.get() || stopFlag.get()) break
                        runCatching { Thread.sleep(500) }
                    }
                }
            }
        }

        private fun reply(reqId: String, type: String, payload: JSONObject) {
            if (reqId.isBlank()) return
            payload.put("type", type).put("req_id", reqId)
            ioPool.execute { runCatching { sendCtrl(payload) } }
        }

        private fun onDeliver(kind: Int, body: ByteArray) {
            if (kind == KIND_CTRL_JSON) {
                val msg = runCatching { JSONObject(String(body, Charsets.UTF_8)) }.getOrNull() ?: return
                val mtype = msg.optString("type", "")
                if (mtype.endsWith("_ack")) {
                    val reqId = msg.optString("req_id", "")
                    rpcWaiters[reqId]?.let { (latch, holder) ->
                        holder[0] = msg
                        latch.countDown()
                    }
                    return
                }
                if (mtype == "bye") {
                    disconnect(peerId, notify = false)
                    return
                }
                if (mtype == "ping") {
                    return
                }
                val reqId = msg.optString("req_id", "")
                if (!isTrusted()) {
                    reply(reqId, "${mtype}_ack", JSONObject().put("ok", false).put("status", 403).put("error", "对方还未信任本机，请在对方设备核对并信任本机指纹"))
                    return
                }
                when (mtype) {
                    "auth_check" -> reply(reqId, "auth_check_ack", JSONObject().put("ok", true))
                    "text" -> {
                        val text = msg.optString("text", "")
                        if (text.isBlank()) {
                            reply(reqId, "text_ack", JSONObject().put("ok", false).put("status", 400).put("error", "消息不能为空"))
                        } else {
                            onIncomingText(peerId, peerName, text)
                            reply(reqId, "text_ack", JSONObject().put("ok", true))
                        }
                    }
                    "file_init" -> handleFileInit(reqId, msg)
                    "file_complete" -> ioPool.execute { handleFileComplete(reqId, msg) }
                    "file_cancel" -> handleFileCancel(reqId, msg)
                }
            } else if (kind == KIND_FILE_SLICE) {
                if (!isTrusted()) return
                if (body.size < 24) return
                val uidHex = body.copyOfRange(0, 16).toHexLower()
                val offset = ByteBuffer.wrap(body, 16, 8).order(ByteOrder.BIG_ENDIAN).long
                val raw = body.copyOfRange(24, body.size)
                handleFileSlice(uidHex, offset, raw)
            }
        }

        private fun partialDir(): File = File(context.filesDir, "wan_partial").apply { mkdirs() }

        private fun handleFileInit(reqId: String, msg: JSONObject) {
            try {
                val rawRel = msg.optString("rel_path", msg.optString("filename", "file.bin"))
                val rel = fileStore.safeName(rawRel.substringAfterLast('/').substringAfterLast('\\'))
                val size = msg.optLong("size", 0L)
                val sha = msg.optString("sha256", "").lowercase(Locale.US)
                val conflict = msg.optString("conflict", conflictPolicyProvider())
                if (size < 0L || sha.length != 64) throw IllegalArgumentException("无效的文件元数据")
                val uid = sha256Hex("$peerId|$sha|$size|$rel".toByteArray(Charsets.UTF_8)).take(32)
                if (conflict == "skip" && fileStore.existsInReceiveDir(rel)) {
                    onIncomingFileEvent(
                        TimelineItem(
                            id = 0, type = "file", direction = "received", peer = peerName, peerId = peerId,
                            filename = rel, total = size, bytes = size, status = "done", skipped = true,
                        )
                    )
                    reply(reqId, "file_init_ack", JSONObject()
                        .put("ok", true).put("upload_id", uid).put("chunk_size", WAN_CHUNK_SIZE)
                        .put("total_chunks", if (size == 0L) 0 else ((size + WAN_CHUNK_SIZE - 1) / WAN_CHUNK_SIZE))
                        .put("received_chunks", JSONArray()).put("received_bytes", size).put("skipped", true))
                    return
                }
                val pdir = partialDir()
                val up = inboundUploads.getOrPut(uid) {
                    val partFile = File(pdir, "$uid.part")
                    val metaFile = File(pdir, "$uid.meta")
                    val created = InboundUpload(uid, rel, size, sha, conflict, partFile, metaFile)
                    if (partFile.exists() && metaFile.exists()) {
                        runCatching {
                            val saved = JSONObject(metaFile.readText(Charsets.UTF_8))
                            if (saved.optString("sha256") == sha && saved.optLong("size", -1L) == size) {
                                val arr = saved.optJSONArray("received_chunks") ?: JSONArray()
                                for (i in 0 until arr.length()) created.receivedChunks.add(arr.getInt(i))
                                created.writtenBytes = minOf(size, created.receivedChunks.size.toLong() * WAN_CHUNK_SIZE)
                            }
                        }
                    }
                    if (!partFile.exists()) RandomAccessFile(partFile, "rw").use { it.setLength(size) }
                    created
                }
                val recArr = JSONArray()
                synchronized(up.lock) { up.receivedChunks.sorted().forEach { recArr.put(it) } }
                val totalChunks = if (size == 0L) 0 else ((size + WAN_CHUNK_SIZE - 1) / WAN_CHUNK_SIZE)
                reply(reqId, "file_init_ack", JSONObject()
                    .put("ok", true).put("upload_id", uid).put("chunk_size", WAN_CHUNK_SIZE)
                    .put("total_chunks", totalChunks).put("received_chunks", recArr)
                    .put("received_bytes", up.writtenBytes).put("skipped", false))
            } catch (e: Exception) {
                reply(reqId, "file_init_ack", JSONObject().put("ok", false).put("status", 400).put("error", e.message ?: "初始化失败"))
            }
        }

        private fun handleFileSlice(uid: String, offset: Long, raw: ByteArray) {
            val up = inboundUploads[uid] ?: return
            synchronized(up.lock) {
                if (offset < 0L || offset + raw.size > up.size) return
                RandomAccessFile(up.partFile, "rw").use { raf ->
                    raf.seek(offset)
                    raf.write(raw)
                }
                up.writtenBytes = minOf(up.size, maxOf(up.writtenBytes, offset + raw.size))
                val cidx = (offset / up.chunkSize).toInt()
                val chunkEnd = minOf(up.size, (cidx + 1).toLong() * up.chunkSize)
                if (offset + raw.size >= chunkEnd) {
                    up.receivedChunks.add(cidx)
                    runCatching {
                        val arr = JSONArray()
                        up.receivedChunks.sorted().forEach { arr.put(it) }
                        up.metaFile.writeText(
                            JSONObject().put("sha256", up.sha256).put("size", up.size)
                                .put("rel_path", up.relPath).put("received_chunks", arr).toString(),
                            Charsets.UTF_8,
                        )
                    }
                }
            }
        }

        private fun handleFileComplete(reqId: String, msg: JSONObject) {
            val uid = msg.optString("upload_id", "")
            val up = inboundUploads[uid]
            if (up == null) {
                reply(reqId, "file_complete_ack", JSONObject().put("ok", false).put("status", 404).put("error", "未找到上传会话"))
                return
            }
            try {
                val res = synchronized(up.lock) {
                    val md = MessageDigest.getInstance("SHA-256")
                    var actualSize = 0L
                    FileInputStream(up.partFile).use { fis ->
                        val buf = ByteArray(128 * 1024)
                        while (true) {
                            val n = fis.read(buf)
                            if (n < 0) break
                            md.update(buf, 0, n)
                            actualSize += n
                        }
                    }
                    val actualSha = md.digest().toHexLower()
                    if (actualSize != up.size || actualSha != up.sha256) {
                        throw IllegalStateException("文件 SHA-256 校验不一致")
                    }
                    val published = fileStore.publishStagedFile(up.partFile, up.relPath, null, up.conflict)
                    up.metaFile.delete()
                    up.partFile.delete()
                    Triple(published, actualSha, up.size)
                }
                inboundUploads.remove(uid)
                val (pub, digest, size) = res
                onIncomingFileEvent(
                    TimelineItem(
                        id = 0, type = "file", direction = "received", peer = peerName, peerId = peerId,
                        filename = pub.saved.name, total = size, bytes = size, status = "done",
                        savedUri = pub.saved.uri, savedPath = pub.saved.path, skipped = pub.skipped,
                    )
                )
                reply(reqId, "file_complete_ack", JSONObject()
                    .put("ok", true).put("sha256", digest).put("skipped", pub.skipped))
            } catch (e: Exception) {
                reply(reqId, "file_complete_ack", JSONObject().put("ok", false).put("status", 400).put("error", e.message ?: "完成合并失败"))
            }
        }

        private fun handleFileCancel(reqId: String, msg: JSONObject) {
            val uid = msg.optString("upload_id", "")
            inboundUploads.remove(uid)?.let {
                it.partFile.delete()
                it.metaFile.delete()
            }
            reply(reqId, "file_cancel_ack", JSONObject().put("ok", true))
        }

        fun close(notify: Boolean) {
            if (!closed.compareAndSet(false, true)) return
            if (notify) {
                for (attempt in 0..1) {
                    val ok = runCatching { sendCtrl(JSONObject().put("type", "bye")) }.isSuccess
                    if (!ok) break
                    if (transport == "p2p" && attempt == 0) {
                        runCatching { Thread.sleep(40L) }
                    }
                }
            }
            channel.close()
            for ((latch, holder) in rpcWaiters.values) {
                holder[0] = JSONObject().put("ok", false).put("status", 502).put("error", "会话已断开")
                latch.countDown()
            }
            rpcWaiters.clear()
        }
    }

    // ---------------- Public APIs ----------------
    fun relayUrl(): String = prefs.getString(PREF_RELAY_URL, "").orEmpty().trim().trimEnd('/')
    fun relayToken(): String = prefs.getString(PREF_RELAY_TOKEN, "").orEmpty().trim()

    fun wanPeers(): List<Peer> = sessionsByPeer.values.filter { !it.closed.get() }.map { it.toPeer() }

    fun statusJson(): JSONObject {
        if (System.currentTimeMillis() >= codeExpiresAt) {
            code = genCode()
            codeExpiresAt = System.currentTimeMillis() + CODE_TTL_MS
        }
        val sessArr = JSONArray()
        for (s in sessionsByPeer.values) {
            if (!s.closed.get()) sessArr.put(s.toStatusJson())
        }
        val pubArr = JSONArray()
        publicEndpoints.forEach { pubArr.put(it) }
        return JSONObject()
            .put("code", code)
            .put("expiresIn", maxOf(0L, (codeExpiresAt - System.currentTimeMillis()) / 1000L))
            .put("relayUrl", relayUrl())
            .put("relayTokenSet", relayToken().isNotBlank())
            .put("relayOk", relayOk)
            .put("latencyMs", latencyMs)
            .put("natType", natType)
            .put("stunOk", stunOk)
            .put("ipv6Ok", ipv6Ok)
            .put("ipv6StunOk", ipv6StunOk)
            .put("proxyTun", proxyTun)
            .put("punching", pending.values.any { !it.connected.get() && !it.cancelled.get() && it.peerEndpoints.isNotEmpty() })
            .put("lastPunchError", lastPunchError)
            .put("publicEndpoints", pubArr)
            .put("lastInviteTicket", lastInviteTicket)
            .put("lastReplyTicket", lastReplyTicket)
            .put("sessions", sessArr)
    }

    fun probeNetwork(): JSONObject {
        ensureUdp()
        val mapped4 = ArrayList<Pair<String, Int>>()
        val mapped6 = ArrayList<Pair<String, Int>>()
        val responded4 = HashSet<Pair<String, Int>>()
        val responded6 = HashSet<Pair<String, Int>>()
        val doneTxs = HashSet<String>()
        val txKeys = ArrayList<String>()
        var foundProxyTun = false
        var workersDone = 0
        val totalWorkers = STUN_SERVERS.size
        var v4DoneAt = 0L
        val waitLock = Object()
        val deadline = SystemClock.elapsedRealtime() + 2000L

        fun sendProbe(srv: Pair<String, Int>, target: InetSocketAddress, isV6: Boolean) {
            val sock = if (isV6) sock6 else sock4
            if (sock == null || stopFlag.get()) return
            val txId = ByteArray(12).also { random.nextBytes(it) }
            val txKey = txId.toHexLower()
            val req = buildStunRequest(txId)
            synchronized(waitLock) { txKeys.add(txKey) }
            stunWaiters[txKey] = { res ->
                synchronized(waitLock) {
                    doneTxs.add(txKey)
                    if (res != null) {
                        if (isV6) {
                            val parsedAddr = runCatching { InetAddress.getByName(res.first) }.getOrNull()
                            if (parsedAddr is Inet6Address && isGlobalIpv6(parsedAddr)) {
                                responded6.add(srv)
                                mapped6.add(res)
                            }
                        } else {
                            responded4.add(srv)
                            mapped4.add(res)
                            if (responded4.size >= 2 && v4DoneAt == 0L) {
                                v4DoneAt = SystemClock.elapsedRealtime()
                            }
                        }
                    }
                    waitLock.notifyAll()
                }
            }
            try {
                sock.send(DatagramPacket(req, req.size, target))
            } catch (_: Exception) {
                stunWaiters.remove(txKey)
                synchronized(waitLock) {
                    doneTxs.add(txKey)
                    waitLock.notifyAll()
                }
            }
        }

        for (srv in STUN_SERVERS) {
            ioPool.execute {
                val (host, port) = srv
                try {
                    if (!stopFlag.get()) {
                        val addrs = runCatching { InetAddress.getAllByName(host) }.getOrNull().orEmpty()
                        val v4 = addrs.firstOrNull { it is Inet4Address } as? Inet4Address
                        if (v4 != null) {
                            if (isFakeIp(v4)) {
                                synchronized(waitLock) { foundProxyTun = true }
                            }
                            sendProbe(srv, InetSocketAddress(v4, port), isV6 = false)
                        }
                        if (sock6 != null) {
                            val v6 = addrs.firstOrNull { it is Inet6Address && (isGlobalIpv6(it) || isFakeIpV6(it)) } as? Inet6Address
                            if (v6 != null) {
                                if (isFakeIpV6(v6)) {
                                    synchronized(waitLock) { foundProxyTun = true }
                                } else {
                                    sendProbe(srv, InetSocketAddress(v6, port), isV6 = true)
                                }
                            }
                        }
                    }
                } finally {
                    synchronized(waitLock) {
                        workersDone++
                        waitLock.notifyAll()
                    }
                }
            }
        }

        if (totalWorkers > 0) {
            synchronized(waitLock) {
                while (!stopFlag.get()) {
                    val now = SystemClock.elapsedRealtime()
                    val rem = deadline - now
                    if (rem <= 0L) break
                    val allDone = workersDone >= totalWorkers && doneTxs.size >= txKeys.size
                    val v4Ready = responded4.size >= 2
                    val v6Settled = responded6.isNotEmpty() || (v4DoneAt > 0L && now >= v4DoneAt + 400L)
                    if (allDone || (v4Ready && v6Settled)) break
                    var waitFor = minOf(rem, 200L)
                    if (v4Ready && v4DoneAt > 0L) {
                        waitFor = minOf(waitFor, maxOf(20L, (v4DoneAt + 400L) - now))
                    }
                    runCatching { waitLock.wait(waitFor) }
                }
            }
        }
        val cleanupKeys = synchronized(waitLock) { txKeys.toList() }
        for (txKey in cleanupKeys) stunWaiters.remove(txKey)

        val localEps = gatherLocalEndpoints(port4, port6)
        val pubV4 = mapped4.map { formatEndpoint(it.first, it.second) }.distinct()
        val pubV6 = mapped6.map { formatEndpoint(it.first, it.second) }.distinct()
        val pubEps = (pubV4 + pubV6).distinct()
        val hasV6 = pubV6.isNotEmpty() || localEps.any { it.startsWith("[") }
        val allEps = LinkedHashSet<String>()
        allEps.addAll(pubEps)
        allEps.addAll(localEps)
        publicEndpoints = pubEps
        cachedEndpoints = allEps.toList()
        stunOk = mapped4.isNotEmpty()
        ipv6Ok = hasV6
        ipv6StunOk = pubV6.isNotEmpty()
        proxyTun = foundProxyTun
        natProbedAtMs = SystemClock.elapsedRealtime()
        natType = when {
            mapped4.size >= 2 -> if (mapped4.toSet().size == 1) "cone" else "symmetric"
            hasV6 -> "ipv6"
            else -> "unknown"
        }
        onStateChanged()
        return statusJson()
    }

    fun createP2PInvite(): JSONObject {
        ensureUdp()
        lastPunchError = ""
        if (!stunOk || publicEndpoints.isEmpty() || (SystemClock.elapsedRealtime() - natProbedAtMs) > 60_000L) {
            runCatching { probeNetwork() }
        }
        val eps = if (cachedEndpoints.isNotEmpty()) cachedEndpoints else gatherLocalEndpoints(port4, port6)
        val sid = randomHex(8)
        val kp = generateEcKeyPair()
        val pubB64u = b64uEncode(kp.public.encoded)
        val hs = PendingHandshake(sid, hexToBytes(sid), kp, pubB64u)
        pending[sid] = hs
        val ticket = makeTicket(sid, pubB64u, eps)
        lastInviteTicket = ticket
        onStateChanged()
        return JSONObject().put("ok", true).put("ticket", ticket).put("sessionId", sid).put("natType", natType)
    }

    fun connectP2PTicket(ticketStr: String): JSONObject {
        val data = decodeTicket(ticketStr)
        val sid = data.getString("s").lowercase(Locale.US)
        val peerId = data.getString("id")
        if (peerId == deviceId) throw IllegalArgumentException("不能连接本机自己")
        val epsArr = data.optJSONArray("e") ?: JSONArray()
        val peerEps = ArrayList<InetSocketAddress>()
        for (i in 0 until epsArr.length()) {
            parseEndpoint(epsArr.optString(i, ""))?.let { if (it !in peerEps) peerEps.add(it) }
        }
        ensureUdp()
        lastPunchError = ""
        val expectedFp = data.getString("f").lowercase(Locale.US)
        val activeSess = sessionsBySid[sid]
        if (activeSess != null && !activeSess.closed.get() && activeSess.peerId == peerId && activeSess.peerFp == expectedFp) {
            activeSess.addCandidates(peerEps)
            if (activeSess.transport == "p2p") {
                val pingPkt = packPing(TYPE_PING, activeSess.sidBytes, System.currentTimeMillis())
                val targets = LinkedHashSet<InetSocketAddress>()
                activeSess.remoteAddr?.let { targets.add(it) }
                targets.addAll(activeSess.snapshotCandidates().take(8))
                for (addr in targets) sendUdp(pingPkt, addr)
                ioPool.execute { runCatching { activeSess.sendCtrl(JSONObject().put("type", "ping")) } }
            }
            onStateChanged()
            return JSONObject().put("ok", true).put("stage", "already_connected").put("sessionId", sid).put("replyTicket", "")
        }
        val existing = pending[sid]
        if (existing != null) {
            existing.expectedFp = data.getString("f").lowercase(Locale.US)
            existing.peerId = peerId
            existing.peerName = data.getString("n")
            existing.peerOs = data.optString("o", "Unknown")
            existing.peerPub = data.getString("k")
            existing.peerEndpoints = peerEps
            startPunchLoop(existing)
            onStateChanged()
            return JSONObject().put("ok", true).put("stage", "connecting").put("sessionId", sid).put("replyTicket", "")
        }
        if (!stunOk && !ipv6Ok) runCatching { probeNetwork() }
        val eps = if (cachedEndpoints.isNotEmpty()) cachedEndpoints else gatherLocalEndpoints(port4, port6)
        val kp = generateEcKeyPair()
        val pubB64u = b64uEncode(kp.public.encoded)
        val hs = PendingHandshake(
            sessionId = sid,
            sidBytes = hexToBytes(sid),
            keyPair = kp,
            pubB64u = pubB64u,
            expectedFp = data.getString("f").lowercase(Locale.US),
            peerId = peerId,
            peerName = data.getString("n"),
            peerOs = data.optString("o", "Unknown"),
            peerPub = data.getString("k"),
            peerEndpoints = peerEps,
        )
        pending[sid] = hs
        val replyTicket = makeTicket(sid, pubB64u, eps)
        lastReplyTicket = replyTicket
        startPunchLoop(hs)
        onStateChanged()
        return JSONObject().put("ok", true).put("stage", "reply").put("sessionId", sid).put("replyTicket", replyTicket)
    }

    fun refreshCode(): JSONObject {
        code = genCode()
        codeExpiresAt = System.currentTimeMillis() + CODE_TTL_MS
        watcherGen.incrementAndGet()
        ensureWatcher()
        onStateChanged()
        return statusJson()
    }

    fun saveRelay(urlRaw: String, tokenRaw: String?): JSONObject {
        val cleaned = urlRaw.trim().trimEnd('/')
        if (cleaned.isNotEmpty() && !(cleaned.startsWith("https://") || cleaned.startsWith("http://"))) {
            throw IllegalArgumentException("中继节点地址必须以 https:// 开头")
        }
        val edit = prefs.edit().putString(PREF_RELAY_URL, cleaned)
        if (tokenRaw != null && tokenRaw.isNotEmpty()) edit.putString(PREF_RELAY_TOKEN, tokenRaw.trim())
        edit.apply()
        if (cleaned.isEmpty()) {
            relayOk = false
            latencyMs = 0
            watcherGen.incrementAndGet()
            onStateChanged()
            return statusJson()
        }
        val t0 = SystemClock.elapsedRealtime()
        try {
            val (status, raw) = httpRequest("$cleaned/health", "GET", null, null, "", 4000)
            val ok = status == 200 && JSONObject(String(raw, Charsets.UTF_8)).optBoolean("ok", false)
            relayOk = ok
            latencyMs = if (ok) maxOf(1, (SystemClock.elapsedRealtime() - t0).toInt()) else 0
            if (ok) ensureWatcher()
        } catch (e: Exception) {
            relayOk = false
            latencyMs = 0
            if (cleaned.startsWith("http://")) {
                throw IllegalStateException("Android 默认禁止明文 HTTP，请为中继配置 HTTPS")
            }
            throw e
        } finally {
            onStateChanged()
        }
        return statusJson()
    }

    fun connectCode(rawCode: String): JSONObject {
        val norm = rawCode.trim().uppercase(Locale.US)
        if (norm.length !in 6..32) throw IllegalArgumentException("短口令格式无效（示例：LD-XXXX-XXXX）")
        val base = relayUrl()
        if (base.isBlank()) throw IllegalStateException("请先配置 HTTPS 中继节点地址，或使用零服务器 LDP2P 直连口令")
        val token = relayToken()
        val roomId = deriveRoomId(norm)
        val roomKey = deriveRoomKey(norm)
        val sigRoom = deriveSignalRoom(norm)
        val sid = roomId.take(16)
        ensureUdp()
        val eps = if (cachedEndpoints.isNotEmpty()) cachedEndpoints else gatherLocalEndpoints(port4, port6)
        val kp = generateEcKeyPair()
        val pubB64u = b64uEncode(kp.public.encoded)
        val hs = PendingHandshake(
            sessionId = sid,
            sidBytes = hexToBytes(sid),
            keyPair = kp,
            pubB64u = pubB64u,
            relayRoom = roomId,
            relayUrl = base,
            relayToken = token,
            p2pTimeoutMs = 3500L,
            fallbackToRelay = true,
        )
        pending[sid] = hs
        sendSignalHello(base, token, sigRoom, roomKey, sid, pubB64u, eps)
        ioPool.execute {
            val deadline = SystemClock.elapsedRealtime() + 12_000L
            val url = "$base/room/$sigRoom/poll?receiver=${URLEncoder.encode(deviceId, "UTF-8")}&wait=5"
            while (!stopFlag.get() && !hs.connected.get() && !hs.cancelled.get() && SystemClock.elapsedRealtime() < deadline) {
                try {
                    val (st, raw) = httpRequest(url, "GET", null, null, token, 8000)
                    if (st != 200) {
                        Thread.sleep(300)
                        continue
                    }
                    val msgs = JSONObject(String(raw, Charsets.UTF_8)).optJSONArray("messages") ?: JSONArray()
                    for (i in 0 until msgs.length()) {
                        val env = msgs.optJSONObject(i)?.optJSONObject("envelope") ?: continue
                        val msg = runCatching { decryptV1Envelope(roomKey, env) }.getOrNull() ?: continue
                        if (msg.optString("type") != "signal_hello") continue
                        val pid = msg.optString("id", "")
                        val pfp = msg.optString("f", "").lowercase(Locale.US)
                        val pcert = msg.optString("c", "")
                        val ppub = msg.optString("k", "")
                        val sig = msg.optString("sig", "")
                        if (pid.isBlank() || pid == deviceId) continue
                        if (!secureLink.verify(pcert, pfp, signTranscript(sid, ppub, pid), sig)) continue
                        hs.expectedFp = pfp
                        hs.peerId = pid
                        hs.peerName = msg.optString("n", pid)
                        hs.peerOs = msg.optString("o", "Unknown")
                        hs.peerPub = ppub
                        val ea = msg.optJSONArray("e") ?: JSONArray()
                        val list = ArrayList<InetSocketAddress>()
                        for (j in 0 until ea.length()) parseEndpoint(ea.optString(j, ""))?.let { list.add(it) }
                        hs.peerEndpoints = list
                        startPunchLoop(hs)
                        return@execute
                    }
                } catch (_: Exception) {
                    runCatching { Thread.sleep(300) }
                }
            }
        }
        onStateChanged()
        return JSONObject().put("ok", true).put("sessionId", sid)
    }

    fun authCheck(peerId: String) {
        val sess = sessionsByPeer[peerId] ?: throw RuntimeException("跨公网会话未连接或已断开")
        sess.rpc(JSONObject().put("type", "auth_check"), 6000L)
    }

    fun sendText(peerId: String, text: String) {
        val sess = sessionsByPeer[peerId] ?: throw RuntimeException("跨公网会话未连接或已断开")
        sess.rpc(JSONObject().put("type", "text").put("text", text))
    }

    fun sendFile(
        peerId: String,
        uri: Uri,
        name: String,
        total: Long,
        sha256: String,
        conflict: String,
        onProgress: (Long) -> Unit,
        isCancelled: () -> Boolean,
    ): Boolean {
        val sess = sessionsByPeer[peerId] ?: throw RuntimeException("跨公网会话未连接或已断开")
        val initResp = sess.rpc(JSONObject()
            .put("type", "file_init")
            .put("rel_path", name)
            .put("filename", name)
            .put("size", total)
            .put("sha256", sha256)
            .put("conflict", conflict))
        if (initResp.optBoolean("skipped", false)) return true
        val uid = initResp.getString("upload_id")
        val chunkSize = initResp.optInt("chunk_size", WAN_CHUNK_SIZE)
        val received = HashSet<Int>()
        val recArr = initResp.optJSONArray("received_chunks") ?: JSONArray()
        for (i in 0 until recArr.length()) received.add(recArr.getInt(i))
        val totalChunks = if (total == 0L) 0 else ((total + chunkSize - 1) / chunkSize).toInt()
        var sentBytes = received.size.toLong() * chunkSize
        if (sentBytes > total) sentBytes = total
        onProgress(sentBytes)
        val ins = context.contentResolver.openInputStream(uri) ?: throw RuntimeException("无法读取文件")
        ins.use { stream ->
            val buf = ByteArray(chunkSize)
            for (idx in 0 until totalChunks) {
                if (isCancelled()) {
                    runCatching { sess.sendCtrl(JSONObject().put("type", "file_cancel").put("upload_id", uid)) }
                    return false
                }
                val expectedLen = minOf(chunkSize.toLong(), total - idx.toLong() * chunkSize).toInt()
                var read = 0
                while (read < expectedLen) {
                    val n = stream.read(buf, read, expectedLen - read)
                    if (n < 0) break
                    read += n
                }
                if (idx in received) continue
                val chunk = if (read == buf.size) buf else buf.copyOfRange(0, read)
                sess.sendFileBytes(uid, idx.toLong() * chunkSize, chunk)
                sentBytes = minOf(total, sentBytes + read)
                onProgress(sentBytes)
            }
        }
        if (sess.transport == "p2p") sess.channel.waitDrained(30_000L)
        val done = sess.rpc(JSONObject().put("type", "file_complete").put("upload_id", uid), 60_000L)
        val remoteSha = done.optString("sha256", "")
        if (!done.optBoolean("skipped", false) && remoteSha.isNotBlank() && remoteSha != sha256) {
            throw RuntimeException("对方返回的 SHA-256 校验不一致")
        }
        return done.optBoolean("skipped", false)
    }

    fun disconnect(peerId: String, notify: Boolean = true) {
        val sess = sessionsByPeer.remove(peerId)
        if (sess != null) {
            sessionsBySid.remove(sess.sessionId)
            sess.close(notify)
        }
        pending.entries.removeIf { (sid, hs) ->
            if (hs.peerId == peerId) {
                hs.cancelled.set(true)
                true
            } else false
        }
        onStateChanged()
    }

    fun stop() {
        stopFlag.set(true)
        watcherGen.incrementAndGet()
        pending.values.forEach { it.cancelled.set(true) }
        pending.clear()
        sessionsByPeer.values.forEach { it.close(notify = false) }
        sessionsByPeer.clear()
        sessionsBySid.clear()
        runCatching { sock4?.close() }
        runCatching { sock6?.close() }
        sock4 = null
        sock6 = null
    }

    // ---------------- Internal Networking ----------------
    private fun ensureUdp() {
        synchronized(lock) {
            if (sock4 == null) {
                val s4 = DatagramSocket(0).apply { soTimeout = 250 }
                sock4 = s4
                port4 = s4.localPort
                ioPool.execute { recvLoop(s4) }
            }
            if (sock6 == null) {
                runCatching {
                    val s6 = DatagramSocket(InetSocketAddress("::", 0)).apply { soTimeout = 250 }
                    sock6 = s6
                    port6 = s6.localPort
                    ioPool.execute { recvLoop(s6) }
                }
            }
            if (!tickStarted) {
                tickStarted = true
                ioPool.execute { tickLoop() }
            }
        }
    }

    private fun tickLoop() {
        var lastPing = SystemClock.elapsedRealtime()
        while (!stopFlag.get()) {
            runCatching { Thread.sleep(25) }
            val now = SystemClock.elapsedRealtime()
            val sendPing = now - lastPing >= PING_INTERVAL_MS
            val expired = ArrayList<WanSession>()
            for (sess in sessionsByPeer.values) {
                if (sess.closed.get() || sess.transport != "p2p") continue
                if (now - sess.lastRxAt >= P2P_KEEPALIVE_TIMEOUT_MS) {
                    expired.add(sess)
                    continue
                }
                sess.channel.tick()
                if (sendPing) {
                    val pkt = packPing(TYPE_PING, sess.sidBytes, System.currentTimeMillis())
                    sess.remoteAddr?.let { sendUdp(pkt, it) }
                    if (now - sess.lastRxAt >= P2P_PROBE_CANDIDATES_AFTER_MS) {
                        for (cand in sess.snapshotCandidates().take(6)) {
                            if (cand != sess.remoteAddr) sendUdp(pkt, cand)
                        }
                    }
                }
            }
            if (expired.isNotEmpty()) {
                for (sess in expired) {
                    sessionsByPeer.remove(sess.peerId, sess)
                    sessionsBySid.remove(sess.sessionId, sess)
                    sess.close(notify = false)
                }
                onStateChanged()
            }
            if (sendPing) lastPing = now
        }
    }

    private fun sendUdp(pkt: ByteArray, addr: InetSocketAddress) {
        val isV6 = addr.address is Inet6Address
        val sock = if (isV6) sock6 else sock4
        if (sock == null) return
        runCatching { sock.send(DatagramPacket(pkt, pkt.size, addr)) }
    }

    private fun recvLoop(sock: DatagramSocket) {
        val buf = ByteArray(65535)
        while (!stopFlag.get() && !sock.isClosed) {
            try {
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                val pkt = dp.data.copyOfRange(dp.offset, dp.offset + dp.length)
                val addr = InetSocketAddress(dp.address, dp.port)
                if (pkt.size >= 20 && pkt[0] == 0x01.toByte() && pkt[1] == 0x01.toByte()) {
                    val txId = pkt.copyOfRange(8, 20)
                    val key = txId.toHexLower()
                    stunWaiters.remove(key)?.invoke(parseStunResponse(pkt, txId))
                    continue
                }
                if (pkt.size < 3 || pkt[0] != MAGIC[0] || pkt[1] != MAGIC[1]) continue
                when (pkt[2]) {
                    TYPE_PUNCH_SYN, TYPE_PUNCH_ACK -> handlePunch(pkt[2], pkt, addr)
                    TYPE_ENC_DATA, TYPE_ENC_ACK, TYPE_PING, TYPE_PONG -> {
                        if (pkt.size >= 11) handleSessionPacket(pkt.copyOfRange(3, 11).toHexLower(), pkt, addr)
                    }
                }
            } catch (_: SocketTimeoutException) {
            } catch (_: Exception) {
                if (sock.isClosed || stopFlag.get()) break
            }
        }
    }

    private fun buildPunchPacket(type: Byte, sid: String, pubB64u: String): ByteArray {
        val sig = secureLink.sign(signTranscript(sid, pubB64u, deviceId))
        val obj = JSONObject()
            .put("s", sid).put("id", deviceId).put("n", deviceNameProvider())
            .put("o", "Android").put("f", secureLink.fingerprint)
            .put("c", secureLink.certificate).put("k", pubB64u).put("sig", sig)
        val raw = obj.toString().toByteArray(Charsets.UTF_8)
        return byteArrayOf(MAGIC[0], MAGIC[1], type) + raw
    }

    fun pingActiveSessions() {
        ioPool.execute {
            val ts = System.currentTimeMillis()
            for (sess in sessionsByPeer.values) {
                if (sess.closed.get() || sess.transport != "p2p") continue
                val pkt = packPing(TYPE_PING, sess.sidBytes, ts)
                val targets = LinkedHashSet<InetSocketAddress>()
                sess.remoteAddr?.let { targets.add(it) }
                targets.addAll(sess.snapshotCandidates().take(6))
                for (addr in targets) sendUdp(pkt, addr)
                runCatching { sess.sendCtrl(JSONObject().put("type", "ping")) }
            }
        }
    }

    private fun startPunchLoop(hs: PendingHandshake) {
        ioPool.execute {
            val pkt = buildPunchPacket(TYPE_PUNCH_SYN, hs.sessionId, hs.pubB64u)
            val started = SystemClock.elapsedRealtime()
            val durationMs = if (hs.fallbackToRelay) hs.p2pTimeoutMs else MANUAL_P2P_PUNCH_TIMEOUT_MS
            val deadline = started + durationMs
            while (!stopFlag.get() && !hs.connected.get() && !hs.cancelled.get()) {
                for (addr in hs.peerEndpoints) sendUdp(pkt, addr)
                val now = SystemClock.elapsedRealtime()
                if (now >= deadline) break
                val sleepMs = if (hs.fallbackToRelay) {
                    PUNCH_INTERVAL_MS
                } else {
                    val elapsed = now - started
                    when {
                        elapsed < 15_000L -> 200L
                        elapsed < 45_000L -> 500L
                        else -> 1000L
                    }
                }
                runCatching { Thread.sleep(minOf(sleepMs, maxOf(20L, deadline - now))) }
            }
            if (!hs.connected.get() && !hs.cancelled.get() && !stopFlag.get()) {
                if (hs.fallbackToRelay &&
                    hs.relayUrl.isNotBlank() && hs.relayRoom.isNotBlank() && hs.peerPub.isNotBlank() && hs.expectedFp.isNotBlank()
                ) {
                    val key = deriveSessionKey(hs.keyPair, hs.peerPub, hs.sessionId, secureLink.fingerprint, hs.expectedFp)
                    val sess = WanSession(
                        sessionId = hs.sessionId, sidBytes = hs.sidBytes, key = key,
                        peerId = hs.peerId, peerName = hs.peerName, peerOs = hs.peerOs, peerFp = hs.expectedFp,
                        transport = "relay", relayRoom = hs.relayRoom, relayUrl = hs.relayUrl, relayToken = hs.relayToken,
                    )
                    installSession(sess)
                    hs.connected.set(true)
                    pending.remove(hs.sessionId)
                    sess.startRelayReceiver()
                    onStateChanged()
                } else {
                    pending.remove(hs.sessionId, hs)
                    lastPunchError = when {
                        proxyTun -> "P2P 打洞超时：本机检测到代理 TUN（Fake-IP），可能拦截或分流了跨网 UDP；请关闭 TUN 后重试，或配置 HTTPS 中继"
                        natType == "symmetric" -> "P2P 打洞超时：本机为对称型 NAT，跨网 UDP 直连受限，建议改用同一 Wi-Fi、双侧 IPv6 或配置 HTTPS 中继"
                        else -> "P2P 打洞超时：未收到对方 UDP 响应，请确认双方已互贴口令、网络允许 UDP 直连或改用 HTTPS 中继"
                    }
                    onStateChanged()
                }
            }
        }
    }

    private fun installSession(sess: WanSession) {
        sessionsByPeer.put(sess.peerId, sess)?.let { old ->
            if (old !== sess) {
                sessionsBySid.remove(old.sessionId)
                old.close(notify = false)
            }
        }
        sessionsBySid[sess.sessionId] = sess
    }

    private fun handlePunch(type: Byte, pkt: ByteArray, addr: InetSocketAddress) {
        val data = runCatching { JSONObject(String(pkt, 3, pkt.size - 3, Charsets.UTF_8)) }.getOrNull() ?: return
        val sid = data.optString("s", "").lowercase(Locale.US)
        val pid = data.optString("id", "")
        val pfp = data.optString("f", "").lowercase(Locale.US)
        val pcert = data.optString("c", "")
        val ppub = data.optString("k", "")
        val sig = data.optString("sig", "")
        if (sid.length != 16 || pid.isBlank() || pid == deviceId || pfp.length != 64) return
        if (!secureLink.verify(pcert, pfp, signTranscript(sid, ppub, pid), sig)) return

        val hs = pending[sid]
        val existing = sessionsByPeer[pid]
        if (hs != null) {
            if (hs.expectedFp.isNotBlank() && hs.expectedFp != pfp) return
            val key = deriveSessionKey(hs.keyPair, ppub, sid, secureLink.fingerprint, pfp)
            if (hs.connected.get() && existing != null && existing.sessionId == sid) {
                existing.remoteAddr = addr
                existing.transport = "p2p"
                existing.markRx()
                existing.addCandidates(listOf(addr) + hs.peerEndpoints)
            } else {
                val sess = WanSession(
                    sessionId = sid, sidBytes = hexToBytes(sid), key = key,
                    peerId = pid, peerName = data.optString("n", pid), peerOs = data.optString("o", "Unknown"),
                    peerFp = pfp, transport = "p2p", remoteAddr = addr,
                    relayRoom = hs.relayRoom, relayUrl = hs.relayUrl, relayToken = hs.relayToken,
                    localPubB64u = hs.pubB64u, initialCandidates = hs.peerEndpoints,
                )
                installSession(sess)
                hs.connected.set(true)
                pending.remove(sid)
                lastPunchError = ""
                onStateChanged()
            }
            if (type == TYPE_PUNCH_SYN) {
                sendUdp(buildPunchPacket(TYPE_PUNCH_ACK, sid, hs.pubB64u), addr)
            }
        } else if (existing != null && existing.sessionId == sid) {
            existing.remoteAddr = addr
            existing.transport = "p2p"
            existing.markRx()
            existing.addCandidates(listOf(addr))
            if (type == TYPE_PUNCH_SYN && existing.localPubB64u.isNotBlank()) {
                sendUdp(buildPunchPacket(TYPE_PUNCH_ACK, sid, existing.localPubB64u), addr)
            }
            onStateChanged()
        }
    }

    private fun handleSessionPacket(sid: String, pkt: ByteArray, addr: InetSocketAddress) {
        val sess = sessionsBySid[sid] ?: return
        if (sess.closed.get()) return
        when (pkt[2]) {
            TYPE_ENC_DATA -> if (sess.channel.onDataPacket(pkt)) {
                sess.remoteAddr = addr
                sess.markRx()
                sess.addCandidates(listOf(addr))
                if (sess.transport != "p2p") {
                    sess.transport = "p2p"
                    onStateChanged()
                }
            }
            TYPE_ENC_ACK -> if (sess.channel.onAckPacket(pkt)) {
                sess.remoteAddr = addr
                sess.markRx()
                if (sess.transport != "p2p") {
                    sess.transport = "p2p"
                    onStateChanged()
                }
            }
            TYPE_PING -> if (pkt.size == 19) {
                if (addr == sess.remoteAddr) sess.markRx()
                val ts = ByteBuffer.wrap(pkt, 11, 8).order(ByteOrder.BIG_ENDIAN).long
                sendUdp(packPing(TYPE_PONG, sess.sidBytes, ts), addr)
            }
            TYPE_PONG -> if (pkt.size == 19) {
                sess.markRx()
                val roamed = addr != sess.remoteAddr && addr in sess.snapshotCandidates()
                if (addr == sess.remoteAddr || roamed) {
                    sess.remoteAddr = addr
                    if (sess.transport != "p2p") sess.transport = "p2p"
                }
                val ts = ByteBuffer.wrap(pkt, 11, 8).order(ByteOrder.BIG_ENDIAN).long
                val rtt = (System.currentTimeMillis() - ts).toInt()
                if (rtt in 1..60_000) {
                    sess.rttMs = rtt
                    onStateChanged()
                }
                if (roamed) {
                    ioPool.execute { runCatching { sess.sendCtrl(JSONObject().put("type", "ping")) } }
                }
            }
        }
    }

    fun startIfConfigured() {
        if (!stopFlag.get() && relayUrl().isNotBlank() && watcherGen.get() == 0) {
            ensureWatcher()
        }
    }

    private fun ensureWatcher() {
        val base = relayUrl()
        if (base.isBlank() || stopFlag.get()) return
        val gen = watcherGen.incrementAndGet()
        ioPool.execute {
            while (!stopFlag.get() && gen == watcherGen.get()) {
                val curCode = code
                val curBase = relayUrl()
                if (curBase.isBlank()) return@execute
                val sigRoom = deriveSignalRoom(curCode)
                val roomKey = deriveRoomKey(curCode)
                val url = "$curBase/room/$sigRoom/poll?receiver=${URLEncoder.encode(deviceId, "UTF-8")}&wait=10"
                try {
                    val (st, raw) = httpRequest(url, "GET", null, null, relayToken(), 14_000)
                    if (st != 200) {
                        Thread.sleep(800)
                        continue
                    }
                    val msgs = JSONObject(String(raw, Charsets.UTF_8)).optJSONArray("messages") ?: JSONArray()
                    for (i in 0 until msgs.length()) {
                        val env = msgs.optJSONObject(i)?.optJSONObject("envelope") ?: continue
                        val msg = runCatching { decryptV1Envelope(roomKey, env) }.getOrNull() ?: continue
                        if (msg.optString("type") == "signal_hello") handleSignalHello(curCode, msg)
                    }
                } catch (_: Exception) {
                    if (stopFlag.get()) return@execute
                    runCatching { Thread.sleep(800) }
                }
            }
        }
    }

    private fun sendSignalHello(base: String, token: String, sigRoom: String, roomKey: ByteArray, sid: String, pubB64u: String, eps: List<String>) {
        val sig = secureLink.sign(signTranscript(sid, pubB64u, deviceId))
        val epArr = JSONArray().apply { eps.forEach { put(it) } }
        val payload = JSONObject()
            .put("type", "signal_hello").put("s", sid).put("id", deviceId)
            .put("n", deviceNameProvider()).put("o", "Android")
            .put("f", secureLink.fingerprint).put("c", secureLink.certificate)
            .put("k", pubB64u).put("sig", sig).put("e", epArr).put("p2p_timeout", 3.5)
        val body = JSONObject().put("sender", deviceId).put("envelope", encryptV1Envelope(roomKey, payload))
            .toString().toByteArray(Charsets.UTF_8)
        httpRequest("$base/room/$sigRoom/send", "POST", body, "application/json; charset=utf-8", token, 5000)
    }

    private fun handleSignalHello(curCode: String, msg: JSONObject) {
        val pid = msg.optString("id", "")
        val sid = msg.optString("s", "").lowercase(Locale.US)
        val pfp = msg.optString("f", "").lowercase(Locale.US)
        val pcert = msg.optString("c", "")
        val ppub = msg.optString("k", "")
        val sig = msg.optString("sig", "")
        if (pid.isBlank() || pid == deviceId || sid.length != 16 || pfp.length != 64) return
        if (!secureLink.verify(pcert, pfp, signTranscript(sid, ppub, pid), sig)) return
        ensureUdp()
        val eps = if (cachedEndpoints.isNotEmpty()) cachedEndpoints else gatherLocalEndpoints(port4, port6)
        val ea = msg.optJSONArray("e") ?: JSONArray()
        val peerEps = ArrayList<InetSocketAddress>()
        for (i in 0 until ea.length()) parseEndpoint(ea.optString(i, ""))?.let { peerEps.add(it) }
        val base = relayUrl()
        val token = relayToken()
        val roomId = deriveRoomId(curCode)
        val roomKey = deriveRoomKey(curCode)
        val sigRoom = deriveSignalRoom(curCode)
        val kp = generateEcKeyPair()
        val pubB64u = b64uEncode(kp.public.encoded)
        val hs = PendingHandshake(
            sessionId = sid, sidBytes = hexToBytes(sid), keyPair = kp, pubB64u = pubB64u,
            expectedFp = pfp, peerId = pid, peerName = msg.optString("n", pid), peerOs = msg.optString("o", "Unknown"),
            peerPub = ppub, peerEndpoints = peerEps, relayRoom = roomId, relayUrl = base, relayToken = token,
            p2pTimeoutMs = 3500L, fallbackToRelay = true,
        )
        pending[sid] = hs
        runCatching { sendSignalHello(base, token, sigRoom, roomKey, sid, pubB64u, eps) }
        startPunchLoop(hs)
    }

    // ---------------- Codec & Crypto Helpers ----------------
    private fun makeTicket(sid: String, pubB64u: String, eps: List<String>): String {
        val obj = JSONObject()
            .put("v", 2).put("s", sid).put("id", deviceId).put("n", deviceNameProvider())
            .put("o", "Android").put("f", secureLink.fingerprint).put("k", pubB64u)
            .put("e", JSONArray().apply { eps.forEach { put(it) } }).put("nat", natType)
        val raw = obj.toString().toByteArray(Charsets.UTF_8)
        val deflater = Deflater(6)
        deflater.setInput(raw)
        deflater.finish()
        val out = ByteArrayOutputStream()
        val buf = ByteArray(1024)
        while (!deflater.finished()) out.write(buf, 0, deflater.deflate(buf))
        deflater.end()
        return TICKET_PREFIX + b64uEncode(out.toByteArray())
    }

    private fun decodeTicket(ticket: String): JSONObject {
        val clean = ticket.filterNot { it.isWhitespace() }
        if (!clean.startsWith(TICKET_PREFIX)) throw IllegalArgumentException("直连口令格式无效（应以 LDP2P- 开头）")
        val compressed = b64uDecode(clean.removePrefix(TICKET_PREFIX))
        val inflater = Inflater()
        inflater.setInput(compressed)
        val out = ByteArrayOutputStream()
        val buf = ByteArray(1024)
        while (!inflater.finished() && out.size() < 32768) {
            val n = inflater.inflate(buf)
            if (n == 0 && inflater.needsInput()) break
            out.write(buf, 0, n)
        }
        inflater.end()
        val obj = JSONObject(String(out.toByteArray(), Charsets.UTF_8))
        if (obj.optInt("v") != 2) throw IllegalArgumentException("不支持的直连口令版本")
        return obj
    }

    private fun generateEcKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun signTranscript(sid: String, pubB64u: String, devId: String): String =
        "LanDrop-WAN-v2|$sid|$pubB64u|$devId"

    private fun deriveSessionKey(kp: KeyPair, peerPubB64u: String, sid: String, fpA: String, fpB: String): ByteArray {
        val peerPub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(b64uDecode(peerPubB64u)))
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(kp.private)
        ka.doPhase(peerPub, true)
        val shared = ka.generateSecret()
        val fps = listOf(fpA.lowercase(Locale.US), fpB.lowercase(Locale.US)).sorted()
        val prefix = "LanDrop-WAN-v2-Key|$sid|${fps[0]}|${fps[1]}|".toByteArray(Charsets.US_ASCII)
        return MessageDigest.getInstance("SHA-256").digest(prefix + shared)
    }

    private data class DecryptedData(val sidBytes: ByteArray, val seq: Int, val kind: Int, val body: ByteArray)
    private data class DecryptedAck(val sidBytes: ByteArray, val ackSeq: Int, val sackMask: Long)

    private fun packEncData(key: ByteArray, sidBytes: ByteArray, seq: Int, kind: Int, body: ByteArray): ByteArray {
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val pt = ByteBuffer.allocate(5 + body.size).order(ByteOrder.BIG_ENDIAN).putInt(seq).put(kind.toByte()).put(body).array()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD("LDW2".toByteArray(Charsets.US_ASCII) + sidBytes)
        val ct = cipher.doFinal(pt)
        return byteArrayOf(MAGIC[0], MAGIC[1], TYPE_ENC_DATA) + sidBytes + nonce + ct
    }

    private fun unpackEncData(key: ByteArray, pkt: ByteArray): DecryptedData? {
        if (pkt.size < 3 + 8 + 12 + 16 + 5 || pkt[0] != MAGIC[0] || pkt[1] != MAGIC[1] || pkt[2] != TYPE_ENC_DATA) return null
        return runCatching {
            val sidBytes = pkt.copyOfRange(3, 11)
            val nonce = pkt.copyOfRange(11, 23)
            val ct = pkt.copyOfRange(23, pkt.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD("LDW2".toByteArray(Charsets.US_ASCII) + sidBytes)
            val pt = cipher.doFinal(ct)
            val bb = ByteBuffer.wrap(pt).order(ByteOrder.BIG_ENDIAN)
            DecryptedData(sidBytes, bb.int, bb.get().toInt() and 0xFF, pt.copyOfRange(5, pt.size))
        }.getOrNull()
    }

    private fun packEncAck(key: ByteArray, sidBytes: ByteArray, ackSeq: Int, sackMask: Long): ByteArray {
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val pt = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).putInt(ackSeq).putLong(sackMask).array()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD("LDW2A".toByteArray(Charsets.US_ASCII) + sidBytes)
        val ct = cipher.doFinal(pt)
        return byteArrayOf(MAGIC[0], MAGIC[1], TYPE_ENC_ACK) + sidBytes + nonce + ct
    }

    private fun unpackEncAck(key: ByteArray, pkt: ByteArray): DecryptedAck? {
        if (pkt.size < 3 + 8 + 12 + 16 + 12 || pkt[0] != MAGIC[0] || pkt[1] != MAGIC[1] || pkt[2] != TYPE_ENC_ACK) return null
        return runCatching {
            val sidBytes = pkt.copyOfRange(3, 11)
            val nonce = pkt.copyOfRange(11, 23)
            val ct = pkt.copyOfRange(23, pkt.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD("LDW2A".toByteArray(Charsets.US_ASCII) + sidBytes)
            val pt = cipher.doFinal(ct)
            val bb = ByteBuffer.wrap(pt).order(ByteOrder.BIG_ENDIAN)
            DecryptedAck(sidBytes, bb.int, bb.long)
        }.getOrNull()
    }

    private fun packPing(type: Byte, sidBytes: ByteArray, tsMs: Long): ByteArray =
        ByteBuffer.allocate(19).order(ByteOrder.BIG_ENDIAN).put(MAGIC[0]).put(MAGIC[1]).put(type).put(sidBytes).putLong(tsMs).array()

    private fun packFileSlice(uidHex: String, offset: Long, raw: ByteArray): ByteArray =
        ByteBuffer.allocate(24 + raw.size).order(ByteOrder.BIG_ENDIAN).put(hexToBytes(uidHex)).putLong(offset).put(raw).array()

    private fun encryptV1Envelope(key: ByteArray, obj: JSONObject): JSONObject {
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD("LanDrop-WAN-v1".toByteArray(Charsets.US_ASCII))
        val ct = cipher.doFinal(obj.toString().toByteArray(Charsets.UTF_8))
        return JSONObject()
            .put("nonce", Base64.encodeToString(nonce, Base64.NO_WRAP))
            .put("ciphertext", Base64.encodeToString(ct, Base64.NO_WRAP))
    }

    private fun decryptV1Envelope(key: ByteArray, env: JSONObject): JSONObject {
        val nonce = Base64.decode(env.getString("nonce"), Base64.DEFAULT)
        val ct = Base64.decode(env.getString("ciphertext"), Base64.DEFAULT)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD("LanDrop-WAN-v1".toByteArray(Charsets.US_ASCII))
        return JSONObject(String(cipher.doFinal(ct), Charsets.UTF_8))
    }

    private fun buildStunRequest(txId: ByteArray): ByteArray =
        ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN).putShort(0x0001).putShort(0).putInt(STUN_COOKIE).put(txId).array()

    private fun parseStunResponse(pkt: ByteArray, txId: ByteArray): Pair<String, Int>? {
        if (pkt.size < 20) return null
        val bb = ByteBuffer.wrap(pkt).order(ByteOrder.BIG_ENDIAN)
        val mtype = bb.short.toInt() and 0xFFFF
        val mlen = bb.short.toInt() and 0xFFFF
        val cookie = bb.int
        val rxTx = pkt.copyOfRange(8, 20)
        if (mtype != 0x0101 || cookie != STUN_COOKIE || !rxTx.contentEquals(txId)) return null
        val end = minOf(pkt.size, 20 + mlen)
        var pos = 20
        var fallback: Pair<String, Int>? = null
        while (pos + 4 <= end) {
            val at = ((pkt[pos].toInt() and 0xFF) shl 8) or (pkt[pos + 1].toInt() and 0xFF)
            val al = ((pkt[pos + 2].toInt() and 0xFF) shl 8) or (pkt[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + al > end) break
            if (at == 0x0020 && al >= 8) {
                val fam = pkt[pos + 1].toInt() and 0xFF
                val xport = ((pkt[pos + 2].toInt() and 0xFF) shl 8) or (pkt[pos + 3].toInt() and 0xFF)
                val port = xport xor (STUN_COOKIE ushr 16)
                if (fam == 0x01) {
                    val xip = ByteBuffer.wrap(pkt, pos + 4, 4).order(ByteOrder.BIG_ENDIAN).int xor STUN_COOKIE
                    val ipBytes = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(xip).array()
                    return InetAddress.getByAddress(ipBytes).hostAddress!! to port
                } else if (fam == 0x02 && al >= 20) {
                    val mask = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN).putInt(STUN_COOKIE).put(txId).array()
                    val ipBytes = ByteArray(16) { i -> (pkt[pos + 4 + i].toInt() xor mask[i].toInt()).toByte() }
                    val host = InetAddress.getByAddress(ipBytes).hostAddress?.substringBefore('%') ?: return null
                    return host to port
                }
            } else if (at == 0x0001 && al >= 8 && fallback == null) {
                val fam = pkt[pos + 1].toInt() and 0xFF
                val port = ((pkt[pos + 2].toInt() and 0xFF) shl 8) or (pkt[pos + 3].toInt() and 0xFF)
                if (fam == 0x01) {
                    fallback = InetAddress.getByAddress(pkt.copyOfRange(pos + 4, pos + 8)).hostAddress!! to port
                }
            }
            pos += (al + 3) and 3.inv()
        }
        return fallback
    }

    private fun isFakeIp(addr: InetAddress): Boolean {
        if (addr !is Inet4Address) return false
        val b = addr.address
        val b0 = b[0].toInt() and 0xFF
        val b1 = b[1].toInt() and 0xFF
        return b0 == 198 && (b1 == 18 || b1 == 19)
    }

    private fun isFakeIpV6(addr: Inet6Address): Boolean {
        val b = addr.address
        if (b.size != 16) return false
        for (i in 0 until 10) if (b[i].toInt() != 0) return false
        if ((b[10].toInt() and 0xFF) != 0xFF || (b[11].toInt() and 0xFF) != 0xFF) return false
        val b12 = b[12].toInt() and 0xFF
        val b13 = b[13].toInt() and 0xFF
        return b12 == 198 && (b13 == 18 || b13 == 19)
    }

    private fun isGlobalIpv6(addr: Inet6Address): Boolean {
        if (addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isMulticastAddress ||
            addr.isAnyLocalAddress || addr.isSiteLocalAddress
        ) return false
        val b = addr.address
        if (b.size != 16) return false
        val b0 = b[0].toInt() and 0xFF
        if ((b0 and 0xFE) == 0xFC) return false // skip ULA fc00::/7
        var isV4Mapped = true
        for (i in 0 until 10) if (b[i].toInt() != 0) isV4Mapped = false
        if (isV4Mapped && (b[10].toInt() and 0xFF) == 0xFF && (b[11].toInt() and 0xFF) == 0xFF) return false
        return true
    }

    private fun gatherLocalEndpoints(p4: Int, p6: Int): List<String> {
        val out = LinkedHashSet<String>()
        runCatching {
            for (nif in NetworkInterface.getNetworkInterfaces()) {
                if (!nif.isUp || nif.isLoopback) continue
                val nname = nif.name.orEmpty().lowercase(Locale.US)
                if (nname.startsWith("tun") || nname.startsWith("utun") || nname.startsWith("ppp") || nname.startsWith("dummy")) continue
                for (addr in nif.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress && !addr.isAnyLocalAddress && !addr.isMulticastAddress && !isFakeIp(addr) && p4 > 0) {
                        addr.hostAddress?.let { out.add(formatEndpoint(it, p4)) }
                    } else if (addr is Inet6Address && isGlobalIpv6(addr) && p6 > 0) {
                        addr.hostAddress?.substringBefore('%')?.let { out.add(formatEndpoint(it, p6)) }
                    }
                }
            }
        }
        return out.toList()
    }

    private fun httpRequest(urlStr: String, method: String, body: ByteArray?, contentType: String?, token: String, timeoutMs: Int): Pair<Int, ByteArray> {
        val conn = URL(urlStr).openConnection(Proxy.NO_PROXY) as HttpURLConnection
        return try {
            conn.requestMethod = method
            conn.connectTimeout = 5000
            conn.readTimeout = timeoutMs
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            if (token.isNotBlank()) conn.setRequestProperty("X-Relay-Token", token)
            if (body != null) {
                conn.doOutput = true
                if (!contentType.isNullOrBlank()) conn.setRequestProperty("Content-Type", contentType)
                conn.outputStream.use { it.write(body) }
            }
            val code = conn.responseCode
            val stream: InputStream? = if (code in 200..299) conn.inputStream else conn.errorStream
            val data = stream?.use { it.readBytes() } ?: ByteArray(0)
            code to data
        } finally {
            runCatching { conn.disconnect() }
        }
    }

    private fun formatEndpoint(host: String, port: Int): String = if (':' in host) "[$host]:$port" else "$host:$port"
    private fun parseEndpoint(ep: String): InetSocketAddress? {
        val s = ep.trim()
        return runCatching {
            val (host, portStr) = if (s.startsWith("[")) {
                val rb = s.indexOf(']')
                if (rb < 0 || rb + 2 >= s.length) return null
                s.substring(1, rb) to s.substring(rb + 2)
            } else {
                val idx = s.lastIndexOf(':')
                if (idx <= 0) return null
                s.substring(0, idx) to s.substring(idx + 1)
            }
            val p = portStr.toInt()
            if (p !in 1..65535) return null
            InetSocketAddress(InetAddress.getByName(host), p)
        }.getOrNull()
    }

    private fun genCode(): String {
        val a = (0 until 4).map { ALPHABET[random.nextInt(ALPHABET.length)] }.joinToString("")
        val b = (0 until 4).map { ALPHABET[random.nextInt(ALPHABET.length)] }.joinToString("")
        return "LD-$a-$b"
    }

    private fun deriveRoomId(c: String): String = sha256Hex("landrop-wan-room:${c.trim().uppercase(Locale.US)}".toByteArray(Charsets.UTF_8)).take(32)
    private fun deriveRoomKey(c: String): ByteArray = MessageDigest.getInstance("SHA-256").digest("landrop-wan-e2e-key:${c.trim().uppercase(Locale.US)}".toByteArray(Charsets.UTF_8))
    private fun deriveSignalRoom(c: String): String = sha256Hex("landrop-wan-sig:${c.trim().uppercase(Locale.US)}".toByteArray(Charsets.UTF_8)).take(32)
    private fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHexLower()
    private fun b64uEncode(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    private fun b64uDecode(s: String): ByteArray = Base64.decode(s.trim(), Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    private fun randomHex(nBytes: Int): String = ByteArray(nBytes).also { random.nextBytes(it) }.toHexLower()
    private fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }
    private fun hexToBytes(hex: String): ByteArray = ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
}
