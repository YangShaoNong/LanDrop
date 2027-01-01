package com.local.landrop

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.net.Proxy
import java.security.MessageDigest
import java.security.DigestInputStream
import java.io.EOFException
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import javax.net.ssl.HttpsURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.net.UnknownHostException
import java.util.Collections
import java.util.LinkedHashSet
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class AuthException(message: String) : IOException(message)

/**
 * The always-on brain of the Android client. It is independent of the Mac /
 * Windows app: it runs its own HTTPS transfer server and LAN beacon/listener,
 * discovers nearby desktops, opens received files itself and serves files from
 * its own shared box.
 */
class LanDropEngine private constructor(private val app: Context) {
    companion object {
        const val MAGIC = "LANDROP_DISCOVER_V1"
        const val DISCOVERY_PORT = 8766
        const val DEFAULT_HTTP_PORT = 8765
        const val PREFS = "landrop_native"
        const val PEER_TTL = 30_000L
        const val MAX_HISTORY = 200
        const val VERSION = "2.3.0"
        const val DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024
        const val CONCURRENT_CHUNKS = 3
        const val MIN_CHUNK_SIZE = 64 * 1024
        const val MAX_CHUNK_SIZE = 8 * 1024 * 1024
        private const val MAX_RESUMABLE_SESSIONS = 64
        private const val RESUMABLE_TTL_MS = 24L * 3600L * 1000L
        private const val SPACE_MARGIN_BYTES = 16L * 1024L * 1024L
        private const val PREF_CONFLICT_POLICY = "conflict_policy"
        private const val MAX_HISTORY_BYTES = 4 * 1024 * 1024
        private const val MAX_PEERS = 256
        private val uploadIdPattern = Regex("[0-9a-f]{32}")
        private val validConflictPolicies = setOf("rename", "overwrite", "skip")

        @Volatile
        private var instance: LanDropEngine? = null

        fun get(context: Context): LanDropEngine =
            instance ?: synchronized(this) {
                instance ?: LanDropEngine(context.applicationContext).also { instance = it }
            }
    }

    private val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    internal val secureLink = SecureLink(app)
    internal val trustStore = TrustStore(prefs)
    private val resolver = app.contentResolver
    val fileStore = FileStore(app)
    internal lateinit var wan: WanEngine
        private set
    internal lateinit var tunnel: TunnelClient
        private set
    private val executor = Executors.newFixedThreadPool(4)
    private val lock = Any()
    private val timeline = ArrayList<TimelineItem>()
    private var nextId: Long = 1

    /** Changes whenever UI-visible state changes. UI still polls progress while active. */
    val version = AtomicLong(0)

    private val peers = java.util.concurrent.ConcurrentHashMap<String, Peer>()
    private val manualPeers: MutableSet<String> = Collections.synchronizedSet(
        LinkedHashSet(prefs.getStringSet("manual_peers", emptySet()) ?: emptySet())
    )
    private val unpinnedPeers: MutableSet<String> = Collections.synchronizedSet(
        LinkedHashSet(prefs.getStringSet("unpinned_peers", emptySet()) ?: emptySet())
    )
    @Volatile var appInForeground: Boolean = false

    @Volatile private var selectedId: String = prefs.getString("selected_peer", "") ?: ""
    @Volatile private var selectedUrl = prefs.getString("selected_url", "").orEmpty()
    @Volatile private var selectedFingerprint = prefs.getString("selected_fingerprint", "").orEmpty()
    @Volatile private var sharedCache: List<SharedFile> = emptyList()
    @Volatile private var httpPort: Int = 0
    @Volatile private var server: LanHttpServer? = null
    @Volatile private var started = false
    @Volatile private var nameCache: String = ""
    @Volatile private var ipCache: List<String> = emptyList()
    @Volatile private var ipCacheAt: Long = 0

    val deviceId: String
    val deviceName: String get() = nameCache
    val fingerprint: String get() = secureLink.fingerprint
    val port: Int get() = httpPort

    private val connectivity = app.getSystemService(ConnectivityManager::class.java)
    private data class Wifi(val network: Network, val links: LinkProperties, val gateway: String?)
    @Volatile private var wifi: Wifi? = null
    @Volatile private var receiver: DatagramSocket? = null
    @Volatile private var generation = 0L
    private val probePool = Executors.newFixedThreadPool(3)
    private val outbound = ConcurrentHashMap.newKeySet<HttpsURLConnection>()
    private val probing = ConcurrentHashMap.newKeySet<String>()
    private val discovery = Executors.newSingleThreadScheduledExecutor()
    private var periodic: java.util.concurrent.ScheduledFuture<*>? = null

    private class SpeedTracker(initialBytes: Long = 0L) {
        private var startAt = SystemClock.elapsedRealtime()
        private var lastAt = startAt
        private var startBytes = initialBytes
        private var lastBytes = initialBytes
        private var emaBps = 0.0

        @Synchronized
        fun reset(currentBytes: Long) {
            val now = SystemClock.elapsedRealtime()
            startAt = now
            lastAt = now
            startBytes = currentBytes
            lastBytes = currentBytes
            emaBps = 0.0
        }

        @Synchronized
        fun update(currentBytes: Long, totalBytes: Long): Pair<Long, Long> {
            val now = SystemClock.elapsedRealtime()
            val dt = now - lastAt
            if (dt >= 250L) {
                val delta = (currentBytes - lastBytes).coerceAtLeast(0L)
                val instant = (delta.toDouble() * 1000.0) / dt.toDouble()
                emaBps = if (emaBps <= 0.0) instant else emaBps * 0.65 + instant * 0.35
                lastAt = now
                lastBytes = currentBytes
            } else if (emaBps <= 0.0) {
                val totalDt = now - startAt
                val totalDelta = (currentBytes - startBytes).coerceAtLeast(0L)
                if (totalDt >= 150L && totalDelta > 0L) {
                    emaBps = (totalDelta.toDouble() * 1000.0) / totalDt.toDouble()
                }
            }
            val bps = emaBps.toLong().coerceAtLeast(0L)
            val remaining = (totalBytes - currentBytes).coerceAtLeast(0L)
            val eta = if (bps > 0L && totalBytes > 0L) (remaining + bps - 1L) / bps else -1L
            return Pair(bps, eta)
        }
    }

    private class TransferControl {
        val paused = AtomicBoolean(false)
        val cancelled = AtomicBoolean(false)
        val pauseLock = Object()
        val uploadId = AtomicReference<String?>(null)
        val activeConn = AtomicReference<HttpsURLConnection?>(null)
        val activeConns: MutableSet<HttpsURLConnection> =
            java.util.Collections.newSetFromMap(ConcurrentHashMap<HttpsURLConnection, Boolean>())
    }

    private data class UploadSession(
        val uploadId: String,
        val senderDeviceId: String,
        val senderName: String,
        val relPath: String,
        val filename: String,
        val mime: String?,
        val size: Long,
        val sha256: String,
        val chunkSize: Int,
        val totalChunks: Int,
        var conflict: String,
        val receivedChunks: MutableSet<Int>,
        var createdAt: Long,
        var updatedAt: Long,
        var timelineId: Long = 0L,
    )

    private val activeTransfers = ConcurrentHashMap<Long, TransferControl>()
    private val resumableLock = Any()
    private val sessionLocks = ConcurrentHashMap<String, Any>()
    private val receiveSpeedTrackers = ConcurrentHashMap<String, SpeedTracker>()
    private val resumableTimelineIds = ConcurrentHashMap<String, Long>()
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = rescanNow()
        override fun onAvailable(network: Network) = rescanNow()
        override fun onLost(network: Network) = rescanNow()
    }

    init {
        nameCache = prefs.getString("device_name", null)?.takeIf { it.isNotBlank() }
            ?: defaultDeviceName()
        if (prefs.contains("pin")) prefs.edit().remove("pin").apply()
        if (prefs.getString("device_id", null).isNullOrBlank()) {
            deviceId = UUID.randomUUID().toString().replace("-", "").take(12)
            prefs.edit().putString("device_id", deviceId).apply()
        } else {
            deviceId = prefs.getString("device_id", "")!!
        }
        loadHistory()
        refreshSharedCache(notify = false)
        wan = WanEngine(
            context = app,
            prefs = prefs,
            deviceId = deviceId,
            deviceNameProvider = { nameCache },
            secureLink = secureLink,
            trustStore = trustStore,
            fileStore = fileStore,
            onStateChanged = { bump() },
            onIncomingText = { peerId, peerName, text ->
                addItem(
                    TimelineItem(
                        id = 0,
                        type = "text",
                        direction = "received",
                        peer = peerName,
                        peerId = peerId,
                        text = text,
                        status = "done",
                    )
                )
                if (!appInForeground) {
                    LanDropService.notifyReceived(app, "LanDrop · $peerName", text)
                }
            },
            onIncomingFileEvent = { item ->
                addItem(item)
                if (!appInForeground && item.status == "done" && !item.skipped) {
                    LanDropService.notifyReceived(app, "LanDrop · ${item.peer}", "已接收文件：${item.filename}")
                }
            },
            conflictPolicyProvider = { conflictPolicy() },
        )
        tunnel = TunnelClient(
            context = app,
            deviceId = deviceId,
            deviceNameProvider = { nameCache },
            secureLink = secureLink,
            trustStore = trustStore,
            fileStore = fileStore,
            onStateChanged = { bump() },
            onIncomingText = { peerId, peerName, text ->
                addItem(
                    TimelineItem(
                        id = 0,
                        type = "text",
                        direction = "received",
                        peer = peerName,
                        peerId = peerId,
                        text = text,
                        status = "done",
                    )
                )
                if (!appInForeground) {
                    LanDropService.notifyReceived(app, "LanDrop · $peerName", text)
                }
            },
            onIncomingFileEvent = { item ->
                addItem(item)
                if (!appInForeground && item.status == "done" && !item.skipped) {
                    LanDropService.notifyReceived(app, "LanDrop · ${item.peer}", "已接收文件：${item.filename}")
                }
            },
        )
        executor.execute { runCatching { cleanupExpiredResumableSessions() } }
        resumeNetworking()
    }

    private fun defaultDeviceName(): String {
        val model = Build.MODEL?.trim().orEmpty()
        return if (model.isNotEmpty()) "Android · $model" else "Android 设备"
    }

    private fun bump() {
        version.incrementAndGet()
    }

    private fun startServer() {
        val candidate = LanHttpServer(this, DEFAULT_HTTP_PORT)
        if (candidate.start()) {
            server = candidate
            httpPort = DEFAULT_HTTP_PORT
        }
    }

    // ---------------- public device settings ----------------
    fun setDeviceName(raw: String) {
        val name = raw.trim().take(40).ifBlank { defaultDeviceName() }
        nameCache = name
        prefs.edit().putString("device_name", name).apply()
        bump()
        executor.execute { sendBeaconOnce() }
    }

    fun conflictPolicy(): String {
        val saved = prefs.getString(PREF_CONFLICT_POLICY, "rename") ?: "rename"
        return if (saved in validConflictPolicies) saved else "rename"
    }

    fun setConflictPolicy(policy: String) {
        val clean = if (policy in validConflictPolicies) policy else "rename"
        prefs.edit().putString(PREF_CONFLICT_POLICY, clean).apply()
        bump()
    }

    fun pauseTransfer(itemId: Long) {
        val ctrl = activeTransfers[itemId] ?: return
        if (ctrl.cancelled.get()) return
        ctrl.paused.set(true)
        updateItem(itemId) {
            if (it.status == "active") it.copy(status = "paused", speedBps = 0L, etaSec = -1L) else it
        }
    }

    fun resumeTransfer(itemId: Long) {
        val ctrl = activeTransfers[itemId] ?: return
        if (ctrl.cancelled.get()) return
        ctrl.paused.set(false)
        synchronized(ctrl.pauseLock) { ctrl.pauseLock.notifyAll() }
        updateItem(itemId) {
            if (it.status == "paused") it.copy(status = "active") else it
        }
    }

    fun cancelTransfer(itemId: Long) {
        val ctrl = activeTransfers[itemId] ?: return
        ctrl.cancelled.set(true)
        ctrl.paused.set(false)
        synchronized(ctrl.pauseLock) { ctrl.pauseLock.notifyAll() }
        val conn = ctrl.activeConn.getAndSet(null)
        val snapshot = ctrl.activeConns.toList()
        ctrl.activeConns.clear()
        if (conn != null || snapshot.isNotEmpty()) {
            Thread({
                if (conn != null) runCatching { conn.disconnect() }
                for (c in snapshot) runCatching { c.disconnect() }
            }, "landrop-cancel-http").start()
        }
        updateItem(itemId, persist = true) {
            if (it.status == "active" || it.status == "paused") {
                it.copy(status = "cancelled", error = "已取消", speedBps = 0L, etaSec = -1L)
            } else it
        }
    }

    fun isTrusted(peer: Peer): Boolean = trustStore.find(peer.deviceId)?.fingerprint == peer.fingerprint

    private fun Peer.matchesTarget(other: Peer): Boolean =
        deviceId == other.deviceId && url == other.url && fingerprint == other.fingerprint

    @Synchronized fun trustPeer(peer: Peer): Boolean {
        val current = livePeers().firstOrNull { it.matchesTarget(peer) } ?: return false
        if (current.deviceName != peer.deviceName || !trustStore.add(current)) return false
        bump()
        return true
    }

    fun unpinnedPeersList(): List<String> = synchronized(unpinnedPeers) { unpinnedPeers.toList() }

    @Synchronized fun setPeerPinned(deviceId: String, pinned: Boolean) {
        if (deviceId.isBlank()) return
        synchronized(unpinnedPeers) {
            if (pinned) unpinnedPeers.remove(deviceId) else unpinnedPeers.add(deviceId)
            prefs.edit().putStringSet("unpinned_peers", HashSet(unpinnedPeers)).apply()
        }
        bump()
    }

    @Synchronized fun revokeTrust(deviceId: String) {
        trustStore.revoke(deviceId)
        synchronized(unpinnedPeers) {
            unpinnedPeers.remove(deviceId)
            prefs.edit().putStringSet("unpinned_peers", HashSet(unpinnedPeers)).apply()
        }
        bump()
    }

    // ---------------- discovery ----------------
    @Synchronized fun resumeNetworking() {
        if (started) return
        startServer()
        started = true
        val epoch = ++generation
        Thread({ udpReceiveLoop(epoch) }, "landrop-udp-rx").apply { isDaemon = true; start() }
        runCatching {
            val request = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
            connectivity?.registerNetworkCallback(request, networkCallback)
        }
        var tick = 0
        periodic = discovery.scheduleWithFixedDelay({
            if (epoch == generation) {
                runCatching { sendBeaconOnce() }
                if (tick++ % 4 == 0) runCatching { refreshNetwork() }
            }
        }, 0, 2, java.util.concurrent.TimeUnit.SECONDS)
        if (::wan.isInitialized) wan.startIfConfigured()
    }

    @Synchronized fun pauseNetworking() {
        started = false
        generation++
        periodic?.cancel(false)
        runCatching { connectivity?.unregisterNetworkCallback(networkCallback) }
        receiver?.close()
        val pending = outbound.toList()
        if (pending.isNotEmpty()) Thread({
            pending.forEach { runCatching { it.disconnect() } }
        }, "landrop-stop-http").start()
        server?.stop()
        server = null
        httpPort = 0
        peers.clear()
        wifi = null
        bump()
    }

    private fun sleepQuietly(ms: Long) {
        try { Thread.sleep(ms) } catch (_: InterruptedException) {}
    }

    private fun udpReceiveLoop(epoch: Long) {
        var socket: DatagramSocket? = null
        while (epoch == generation && socket == null) {
            try {
                val s = DatagramSocket(null)
                s.reuseAddress = true
                s.broadcast = true
                s.bind(InetSocketAddress(DISCOVERY_PORT))
                s.soTimeout = 1000
                socket = s
            } catch (_: Throwable) {
                sleepQuietly(2000)
            }
        }
        val s = socket ?: return
        synchronized(this) {
            if (epoch != generation) { s.close(); return }
            receiver = s
        }
        val buf = ByteArray(8192)
        while (epoch == generation) {
            try {
                val packet = DatagramPacket(buf, buf.size)
                s.receive(packet)
                val obj = JSONObject(String(packet.data, packet.offset, packet.length, Charsets.UTF_8))
                if (obj.optString("magic") != MAGIC) continue
                val p = parsePeer(obj, packet.address?.hostAddress ?: "", "udp", null)
                // Beacons are hints, not identities: obtain the certificate over TLS first.
                if (p.deviceId == deviceId || packet.address !is Inet4Address || epoch != generation) continue
                val old = peers[p.deviceId]
                if (old != null && old.matchesTarget(p) &&
                    SystemClock.elapsedRealtime() - old.lastSeen < 8_000L) continue
                probe("${p.ip}:${p.port}", "udp", wifi)
            } catch (_: SocketTimeoutException) {
                // idle, keep listening
            } catch (_: Throwable) {
                // ignore malformed datagrams
            }
        }
    }

    private fun beaconAddresses(): Set<String> {
        val out = LinkedHashSet<String>()
        out += "255.255.255.255"
        runCatching {
            NetworkInterface.getNetworkInterfaces()?.toList()?.forEach { nif ->
                if (nif.isUp && !nif.isLoopback) {
                    nif.interfaceAddresses?.forEach { ia ->
                        ia.broadcast?.hostAddress?.let { out += it }
                    }
                }
            }
        }
        return out
    }

    private fun sendBeaconOnce() {
        val port = httpPort
        if (port == 0) return
        val obj = infoJson().put("magic", MAGIC)
        val bytes = obj.toString().toByteArray(Charsets.UTF_8)
        val socket = DatagramSocket()
        try {
            socket.broadcast = true
            for (addr in beaconAddresses()) {
                try {
                    socket.send(DatagramPacket(bytes, bytes.size, InetAddress.getByName(addr), DISCOVERY_PORT))
                } catch (_: Throwable) {}
            }
        } finally {
            runCatching { socket.close() }
        }
    }

    // A hotspot without Internet may not be the default network. Never probe a
    // cellular or VPN gateway, a guessed subnet, or ports other than LanDrop's.
    @Suppress("DEPRECATION")
    private fun currentWifi(): Wifi? {
        val cm = connectivity ?: return null
        val active = cm.activeNetwork
        for (network in cm.allNetworks.sortedByDescending { it == active }) {
            val caps = cm.getNetworkCapabilities(network) ?: continue
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            val links = cm.getLinkProperties(network) ?: continue
            val gateway = links.routes.firstOrNull {
                it.isDefaultRoute && it.gateway is Inet4Address && it.gateway?.isSiteLocalAddress == true
            }?.gateway?.hostAddress
            return Wifi(network, links, gateway)
        }
        return null
    }

    private fun Wifi.onLink(host: String): Boolean {
        if (!host.matches(Regex("""(\d{1,3}\.){3}\d{1,3}"""))) return false
        val address = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return false
        // RouteInfo.hasGateway() was only made public in API 29.
        if (address.isSiteLocalAddress && links.routes.any {
            !it.isDefaultRoute && it.gateway?.isAnyLocalAddress != false && it.matches(address)
        }) return true
        val target = address.address
        if (!address.isSiteLocalAddress || target.size != 4) return false
        return links.linkAddresses.any { la ->
            val local = la.address
            val prefix = la.prefixLength
            if (local !is Inet4Address || prefix !in 1..30) return@any false
            val lb = local.address
            val full = prefix / 8
            val rem = prefix % 8
            for (i in 0 until full) if (lb[i] != target[i]) return@any false
            if (rem > 0) {
                val mask = (0xFF shl (8 - rem)) and 0xFF
                if ((lb[full].toInt() and mask) != (target[full].toInt() and mask)) return@any false
            }
            true
        }
    }

    private fun refreshNetwork() {
        val current = currentWifi()
        synchronized(this) {
            if (!started) return
            val old = wifi
            if (old?.network != current?.network || old?.gateway != current?.gateway ||
                old?.links?.linkAddresses != current?.links?.linkAddresses) {
                peers.clear()
                ipCacheAt = 0
                bump()
            }
            wifi = current
        }
        val now = SystemClock.elapsedRealtime()
        peers.forEach { (id, peer) -> if (now - peer.lastSeen > PEER_TTL) peers.remove(id, peer) }
        current?.gateway?.let { probe("$it:$DEFAULT_HTTP_PORT", "gateway", current) }
        for (key in synchronized(manualPeers) { manualPeers.toList() }) probe(key, "manual", current)
        // Only addresses the user explicitly selected are eligible for reconnection.
        if (current != null) for (key in prefs.getStringSet("recent_peers", emptySet()).orEmpty()) {
            if (current.onLink(key.substringBefore(':'))) probe(key, "recent", current)
        }
    }

    private fun probe(key: String, source: String, current: Wifi?) {
        val epoch = generation
        val tag = "$epoch:${current?.network}:$key"
        if (probing.size >= 48 || !probing.add(tag)) return
        probePool.execute {
            try {
                if (!started || epoch != generation || current?.network != wifi?.network) return@execute
                val uri = URI("https://$key")
                val info = fetchInfo("https://$key/api/info", if (source == "manual") 5000 else 1800, current)
                val peer = parsePeer(info, uri.host ?: return@execute, source, uri.port)
                synchronized(this) {
                    if (epoch == generation && current?.network == wifi?.network &&
                        current?.gateway == wifi?.gateway) recordPeer(peer)
                }
            } catch (_: Exception) {
                // A normal router will not run LanDrop.
            } finally { probing.remove(tag) }
        }
    }

    private fun parsePeer(obj: JSONObject, fallbackIp: String, source: String, forcedPort: Int?): Peer {
        fun label(key: String) = (obj.opt(key) as? String).orEmpty().take(128)
            .trimEnd { it.isHighSurrogate() }
            .filterNot { it.isISOControl() || it in '\u202a'..'\u202e' || it in '\u2066'..'\u2069' }.trim()
        val name = label("device_name")
        val id = obj.opt("device_id") as? String ?: throw IOException("无效的设备 ID")
        val ip = fallbackIp // Never let a beacon or info response redirect traffic.
        val port = forcedPort ?: obj.optInt("http_port", 0)
        val fingerprint = obj.opt("fingerprint") as? String ?: throw IOException("设备未提供指纹")
        if (!id.matches(deviceIdPattern) || port !in 1..65535 || !fingerprint.matches(digestPattern) ||
            name.isBlank() || obj.opt("secure") != true ||
            obj.optInt("http_port") !in 1..65535) throw IOException("不是有效的 LanDrop 设备")
        return Peer(
            deviceId = id,
            deviceName = name,
            ip = ip,
            port = port,
            os = label("os"),
            fingerprint = fingerprint,
            source = source,
        )
    }

    @Synchronized private fun recordPeer(raw: Peer) {
        if (!started || raw.deviceId == deviceId || raw.ip.isBlank()) return
        val now = SystemClock.elapsedRealtime()
        val old = peers[raw.deviceId]
        if (old == null && peers.size >= MAX_PEERS) return
        if (old != null && old.url != raw.url && old.url == selectedUrl &&
            now - old.lastSeen <= PEER_TTL) return
        val updated = raw.copy(lastSeen = now)
        peers[raw.deviceId] = updated
        if (old?.copy(lastSeen = now, source = updated.source) != updated) bump()
    }

    private fun livePeers(): List<Peer> {
        val now = SystemClock.elapsedRealtime()
        val byId = LinkedHashMap<String, Peer>()
        for (p in peers.values) {
            if (now - p.lastSeen <= PEER_TTL) byId[p.deviceId] = p
        }
        if (::tunnel.isInitialized) {
            for (tp in tunnel.tunnelPeers()) {
                if (!byId.containsKey(tp.deviceId)) byId[tp.deviceId] = tp
            }
        }
        if (::wan.isInitialized) {
            for (wp in wan.wanPeers()) {
                if (!byId.containsKey(wp.deviceId)) byId[wp.deviceId] = wp
            }
        }
        return byId.values
            .sortedWith(compareBy<Peer> { it.deviceName.lowercase(Locale.ROOT) }.thenBy { it.deviceId })
    }

    private fun chooseSelected(live: List<Peer>): Peer? {
        live.firstOrNull { it.deviceId == selectedId && it.url == selectedUrl && it.fingerprint == selectedFingerprint }
            ?.let { return it }
        return live.firstOrNull { it.deviceId == selectedId && it.fingerprint == selectedFingerprint }
            ?.also { selectedUrl = it.url }
    }

    fun selectedPeer(): Peer? = synchronized(lock) { chooseSelected(livePeers()) }

    fun selectPeer(peer: Peer): Boolean = synchronized(lock) {
        if (livePeers().none { it.matchesTarget(peer) }) return false
        selectedId = peer.deviceId
        selectedUrl = peer.url
        selectedFingerprint = peer.fingerprint
        val recent = prefs.getStringSet("recent_peers", emptySet()).orEmpty().toMutableList()
        val key = peer.url.removePrefix("http://")
        recent.remove(key)
        recent.add(key)
        prefs.edit().putString("selected_peer", selectedId).putString("selected_url", selectedUrl)
            .putString("selected_fingerprint", selectedFingerprint)
            .putStringSet("recent_peers", recent.takeLast(8).toSet()).apply()
        bump()
        true
    }

    fun selectPeerById(deviceId: String): Boolean {
        val online = livePeers().firstOrNull { it.deviceId == deviceId }
        if (online != null) return selectPeer(online)
        val trusted = trustStore.list().firstOrNull { it.deviceId == deviceId } ?: return false
        synchronized(lock) {
            selectedId = trusted.deviceId
            selectedUrl = ""
            selectedFingerprint = trusted.fingerprint
            prefs.edit().putString("selected_peer", selectedId).putString("selected_url", "")
                .putString("selected_fingerprint", selectedFingerprint).apply()
        }
        bump()
        return true
    }

    fun rescanNow() {
        discovery.execute {
            if (started) {
                runCatching { refreshNetwork() }
                runCatching { sendBeaconOnce() }
                bump()
            }
        }
    }

    fun addManualPeer(raw: String, callback: (Result<Peer>) -> Unit) {
        val key = normalizeAuthority(raw)
        if (key == null) {
            callback(Result.failure(IllegalArgumentException("请输入“IP:端口”，例如 192.168.1.20:8765")))
            return
        }
        executor.execute {
            try {
                val info = fetchInfo("https://$key/api/info", 6000)
                val uri = URI("https://$key")
                val host = uri.host ?: ""
                val p = uri.port.takeIf { it > 0 } ?: DEFAULT_HTTP_PORT
                val peer = parsePeer(info, host, "manual", p)
                if (peer.deviceId == deviceId) throw IOException("这是本机的地址，请输入另一台设备的地址")
                manualPeers.add(key)
                prefs.edit().putStringSet("manual_peers", HashSet(manualPeers)).apply()
                recordPeer(peer.copy(source = "manual"))
                bump()
                callback(Result.success(peer))
            } catch (e: Exception) {
                callback(Result.failure(e))
            }
        }
    }

    fun manualPeersList(): List<String> = synchronized(manualPeers) { manualPeers.toList() }

    fun removeManualPeer(raw: String) {
        val norm = normalizeAuthority(raw) ?: raw.trim()
        val removed = synchronized(manualPeers) {
            val r1 = manualPeers.remove(raw.trim())
            val r2 = manualPeers.remove(norm)
            r1 || r2
        }
        if (removed) {
            prefs.edit().putStringSet("manual_peers", HashSet(manualPeers)).apply()
            bump()
        }
    }

    private fun isVirtualLanHost(ip: String): Boolean {
        val parts = ip.split('.')
        if (parts.size != 4) return false
        val b0 = parts[0].toIntOrNull() ?: return false
        val b1 = parts[1].toIntOrNull() ?: return false
        return b0 == 100 && b1 in 64..127
    }

    fun virtualLanIps(): List<String> {
        val out = LinkedHashSet<String>()
        runCatching {
            NetworkInterface.getNetworkInterfaces()?.toList()?.forEach { nif ->
                if (!nif.isUp || nif.isLoopback) return@forEach
                val name = nif.name.lowercase(Locale.ROOT)
                val isVirtualIf = name.startsWith("tun") || name.startsWith("utun") ||
                    name.startsWith("tailscale") || name.startsWith("zt") ||
                    name.startsWith("et") || name.startsWith("wg")
                for (ia in nif.interfaceAddresses) {
                    val addr = ia.address
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        val b = addr.address
                        val b0 = b[0].toInt() and 0xFF
                        val b1 = b[1].toInt() and 0xFF
                        if (b0 == 198 && (b1 == 18 || b1 == 19)) continue
                        val inCgnat = b0 == 100 && b1 in 64..127
                        val inVlanPrivate = isVirtualIf && addr.isSiteLocalAddress && ia.networkPrefixLength in 1..28
                        if (inCgnat || inVlanPrivate) {
                            addr.hostAddress?.let { out.add(it) }
                        }
                    }
                }
            }
        }
        return out.toList()
    }

    private fun normalizeAuthority(raw: String): String? {
        var s = raw.trim()
        if (s.isEmpty()) return null
        if (!s.contains("://")) s = "https://$s"
        return try {
            val uri = URI(s)
            if (uri.scheme != "http" && uri.scheme != "https") return null
            val host = uri.host?.trim('[', ']')?.takeIf { it.isNotBlank() } ?: return null
            val port = uri.port.takeIf { it in 1..65535 } ?: DEFAULT_HTTP_PORT
            if (host.contains(':')) "[$host]:$port" else "$host:$port"
        } catch (_: Throwable) {
            null
        }
    }

    private fun localIps(): List<String> {
        val now = System.currentTimeMillis()
        if (now - ipCacheAt < 4000 && ipCache.isNotEmpty()) return ipCache
        val found = ArrayList<Pair<Int, String>>()
        runCatching {
            NetworkInterface.getNetworkInterfaces()?.toList()?.forEach { nif ->
                if (!nif.isUp || nif.isLoopback) return@forEach
                val n = nif.name.lowercase(Locale.ROOT)
                val score = when {
                    n.startsWith("wlan") || n.startsWith("wifi") -> 0
                    n.startsWith("eth") || n.startsWith("ap") -> 1
                    n.startsWith("tun") || n.startsWith("ppp") || n.startsWith("rmnet") -> 9
                    else -> 3
                }
                for (addr in nif.inetAddresses.toList()) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress &&
                        addr.isSiteLocalAddress
                    ) {
                        val ip = addr.hostAddress ?: continue
                        if (ip.startsWith("198.18.") || ip.startsWith("198.19.")) continue
                        found += Pair(score, ip)
                    }
                }
            }
        }
        val result = found.distinctBy { it.second }.sortedBy { it.first }.map { it.second }
        ipCache = result
        ipCacheAt = now
        return result
    }

    // ---------------- shared snapshot ----------------
    private fun refreshSharedCache(notify: Boolean = true) {
        sharedCache = runCatching { fileStore.listShared() }.getOrDefault(emptyList())
        if (notify) bump()
    }

    fun refreshShared() = refreshSharedCache()

    fun refreshSharedAsync() {
        executor.execute { refreshSharedCache() }
    }

    fun importToShared(uris: List<Uri>, allowManagedFs: Boolean = false, callback: (Int, String?) -> Unit) {
        executor.execute {
            var ok = 0
            var lastError: String? = null
            for (uri in uris) {
                try {
                    fileStore.importToShared(uri, allowManagedFs = allowManagedFs)
                    ok++
                } catch (e: Exception) {
                    lastError = e.message ?: "导入失败"
                }
            }
            refreshSharedCache()
            callback(ok, lastError)
        }
    }

    fun deleteShared(relPath: String): Boolean {
        val ok = fileStore.deleteShared(relPath)
        if (ok) refreshSharedCache()
        return ok
    }

    fun uiState(): UiState {
        val currentPeers = livePeers()
        val trustedList = trustStore.list()
        val selected = synchronized(lock) {
            chooseSelected(currentPeers)?.deviceId
                ?: selectedId.takeIf { id -> id.isNotBlank() && trustedList.any { it.deviceId == id } }
        }
        val selfIps = localIps()
        val copy: List<TimelineItem>
        synchronized(lock) { copy = timeline.toList() }
        return UiState(
            deviceId = deviceId,
            deviceName = nameCache,
            ip = selfIps.firstOrNull() ?: "0.0.0.0",
            port = httpPort,
            discoveryPort = DISCOVERY_PORT,
            fingerprint = fingerprint,
            trusted = trustedList,
            peers = currentPeers,
            selectedPeerId = selected,
            timeline = copy,
            shared = sharedCache.toList(),
            unpinnedPeers = unpinnedPeersList(),
        )
    }

    fun clearPeerHistory(peerId: String) {
        if (peerId.isBlank()) return
        synchronized(lock) {
            timeline.removeAll { it.peerId == peerId && it.status != "active" && it.status != "paused" }
            persistHistoryLocked()
        }
        bump()
    }

    // ---------------- timeline persistence ----------------
    private fun historyFile() = File(app.filesDir, "history.json")

    private fun loadHistory() {
        try {
            val bytes = AtomicFile(historyFile()).openRead().use { input ->
                if (input.channel.size() > 2 * MAX_HISTORY_BYTES) return
                input.readBytes()
            }
            val arr = JSONObject(String(bytes, Charsets.UTF_8)).optJSONArray("items") ?: JSONArray()
            var maxId = 0L
            for (i in maxOf(0, arr.length() - MAX_HISTORY) until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                var status = o.optString("status", "done")
                var error = o.optString("error", "")
                if (status == "active" || status == "paused") {
                    status = "error"
                    error = "上次传输被中断"
                }
                val item = TimelineItem(
                    id = o.optLong("id", 0),
                    type = o.optString("type", "file"),
                    direction = o.optString("direction", "received"),
                    peer = o.optString("peer", ""),
                    text = o.optString("text", ""),
                    filename = o.optString("filename", ""),
                    total = o.optLong("total", 0),
                    bytes = o.optLong("bytes", 0),
                    status = status,
                    error = error,
                    timestamp = o.optLong("timestamp", System.currentTimeMillis()),
                    savedUri = o.optString("savedUri", ""),
                    savedPath = o.optString("savedPath", ""),
                    skipped = o.optBoolean("skipped", false),
                    peerId = o.optString("peerId", ""),
                    sourceUri = o.optString("sourceUri", ""),
                )
                if (item.id > maxId) maxId = item.id
                timeline.add(item)
            }
            while (timeline.size > MAX_HISTORY) timeline.removeAt(0)
            nextId = maxOf(maxId + 1, timeline.size.toLong() + 1)
        } catch (_: Throwable) {
            // A corrupt history file must not stop the transfer service.
        }
    }

    private fun itemJson(it: TimelineItem): JSONObject = JSONObject()
        .put("id", it.id).put("type", it.type).put("direction", it.direction)
        .put("peer", it.peer).put("text", it.text).put("filename", it.filename)
        .put("total", it.total).put("bytes", it.bytes).put("status", it.status)
        .put("error", it.error).put("timestamp", it.timestamp)
        .put("savedUri", it.savedUri).put("savedPath", it.savedPath)
        .put("skipped", it.skipped).put("peerId", it.peerId)
        .put("sourceUri", it.sourceUri)

    // Bound serialized history even for large clipboard messages. Keep the newest
    // records and replace the file only after every byte was written successfully.
    private fun boundedHistory(): List<ByteArray> {
        var remaining = MAX_HISTORY_BYTES - 12 // {"items":[]}
        val records = ArrayList<ByteArray>()
        for (item in timeline.asReversed()) {
            val bytes = itemJson(item).toString().toByteArray(Charsets.UTF_8)
            if (bytes.size + 1 > remaining) break
            records.add(bytes)
            remaining -= bytes.size + 1
        }
        while (timeline.size > records.size) timeline.removeAt(0)
        return records.asReversed()
    }

    private fun persistHistoryLocked() {
        val file = AtomicFile(historyFile())
        try {
            val records = boundedHistory()
            val out = file.startWrite()
            try {
                out.write("{\"items\":[".toByteArray())
                records.forEachIndexed { i, record ->
                    if (i > 0) out.write(','.code)
                    out.write(record)
                }
                out.write("]}".toByteArray())
                file.finishWrite(out)
            } catch (e: Exception) {
                file.failWrite(out)
            }
        } catch (_: Exception) {
            // History failure must not abort an otherwise successful transfer.
        }
    }

    private fun addItem(item: TimelineItem): TimelineItem {
        val withId: TimelineItem
        synchronized(lock) {
            withId = item.copy(id = nextId++)
            timeline.add(withId)
            while (timeline.size > MAX_HISTORY) timeline.removeAt(0)
            persistHistoryLocked()
        }
        bump()
        return withId
    }

    private fun updateItem(id: Long, persist: Boolean = false, transform: (TimelineItem) -> TimelineItem) {
        synchronized(lock) {
            val idx = timeline.indexOfFirst { it.id == id }
            if (idx < 0) return
            val old = timeline[idx]
            val next = transform(old)
            timeline[idx] = next
            if (persist || (next.status != "active" && next.status != "paused")) persistHistoryLocked()
        }
        bump()
    }

    private fun failItem(id: Long, message: String) {
        updateItem(id, persist = true) { it.copy(status = "error", error = message, bytes = 0) }
    }

    // ---------------- HTTPS helpers ----------------
    private fun connection(raw: String, expected: String?, route: Wifi?): HttpsURLConnection {
        if (!started) throw IOException("后台传输已暂停，请重新打开 LanDrop")
        val url = URL(raw)
        require(url.protocol == "https" && (expected != null || url.file == "/api/info"))
        val network = route?.takeIf { url.host == it.gateway || it.onLink(url.host) }?.network
        val conn = network?.openConnection(url, Proxy.NO_PROXY) ?: url.openConnection(Proxy.NO_PROXY)
        return (conn as HttpsURLConnection).apply {
            secureLink.configure(this, expected)
            instanceFollowRedirects = false
            useCaches = false
            setRequestProperty("Accept-Encoding", "identity")
            setRequestProperty("Connection", "close")
            synchronized(this@LanDropEngine) {
                if (!started) throw IOException("后台传输已暂停")
                outbound.add(this)
            }
        }
    }

    private fun release(conn: HttpsURLConnection, forceClose: Boolean = true) {
        outbound.remove(conn)
        // SecureLink.configure() uses a fresh SSLContext per request, so sockets cannot
        // be reused across calls; always disconnect to avoid holding peer worker slots.
        if (forceClose) {
            runCatching { conn.disconnect() }
        }
    }

    private fun readStreamText(stream: InputStream?, limit: Int = 2_000_000): String {
        if (stream == null) return ""
        return stream.bufferedReader(Charsets.UTF_8).use { reader ->
            val text = StringBuilder()
            val buf = CharArray(4096)
            while (true) {
                val n = reader.read(buf)
                if (n < 0) break
                if (text.length + n > limit) throw IOException("设备响应过大")
                text.append(buf, 0, n)
            }
            text.toString()
        }
    }

    private fun authenticatedWithMeta(peer: Peer, method: String, path: String): Pair<HttpsURLConnection, Boolean> {
        if (peer.source == "tunnel") {
            val expected = trustStore.find(peer.deviceId)?.fingerprint
            if (expected == null || expected != peer.fingerprint) throw AuthException("请先核对指纹并信任此设备")
            val (nonce, fromCache) = tunnel.takeOrFetchNonce(peer.deviceId, peer.tunnelBaseUrl, expected)
            val signature = secureLink.sign(signedRequest(expected, deviceId, nonce, method, path))
            if (!isTrusted(peer)) throw AuthException("设备信任状态已变化，请重新选择")
            val conn = tunnel.openTunnelConnection(peer.endpoint + path).apply {
                requestMethod = method
                setRequestProperty("X-LD-Id", deviceId)
                setRequestProperty("X-LD-Cert", secureLink.certificate)
                setRequestProperty("X-LD-Nonce", nonce)
                setRequestProperty("X-LD-Signature", signature)
            }
            return conn to fromCache
        }
        val route = wifi
        val expected = trustStore.find(peer.deviceId)?.fingerprint
        if (expected == null || expected != peer.fingerprint) throw AuthException("请先核对指纹并信任此设备")
        val challenge = connection("${peer.endpoint}/api/challenge", expected, route)
        val challengeTimeout = if (peer.source == "manual" || isVirtualLanHost(peer.ip)) 6000 else 3500
        val nonce = try {
            challenge.connectTimeout = challengeTimeout
            challenge.readTimeout = challengeTimeout
            challenge.requestMethod = "GET"
            if (challenge.responseCode != 200) throw AuthException("无法获取设备验证请求")
            JSONObject(readStreamText(challenge.inputStream, 4096)).getString("nonce")
        } finally {
            release(challenge)
        }
        if (!nonce.matches(digestPattern)) throw AuthException("无效的设备验证请求")
        val signature = secureLink.sign(signedRequest(expected, deviceId, nonce, method, path))
        if (!isTrusted(peer) || wifi?.network != route?.network) throw AuthException("设备或网络已变化，请重新选择")
        val conn = connection(peer.endpoint + path, expected, route).apply {
            requestMethod = method
            setRequestProperty("X-LD-Id", deviceId)
            setRequestProperty("X-LD-Cert", secureLink.certificate)
            setRequestProperty("X-LD-Nonce", nonce)
            setRequestProperty("X-LD-Signature", signature)
        }
        return conn to false
    }

    private fun authenticated(peer: Peer, method: String, path: String): HttpsURLConnection =
        authenticatedWithMeta(peer, method, path).first

    private fun errorFromResponse(body: String, fallback: String): String {
        if (body.isBlank()) return fallback
        return runCatching {
            val o = JSONObject(body)
            val e = o.optString("error", "").ifBlank { o.optString("message", "") }
            e.take(512).trimEnd { it.isHighSurrogate() }.ifBlank { fallback }
        }.getOrDefault(fallback)
    }

    private fun friendly(e: Throwable): String = when (e) {
        is javax.net.ssl.SSLException -> "安全连接失败，请重新核对设备指纹"
        is SocketTimeoutException -> "连接超时，对方可能已离开"
        is ConnectException -> "无法连接，对方可能已离开"
        is UnknownHostException -> "找不到对方设备地址"
        else -> e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
    }

    private fun fetchInfo(url: String, timeoutMs: Int, route: Wifi? = wifi): JSONObject {
        val conn = connection(url, null, route)
        conn.connectTimeout = minOf(timeoutMs, 6000)
        conn.readTimeout = timeoutMs
        conn.requestMethod = "GET"
        conn.setRequestProperty("X-LD-Discover", deviceId)
        conn.setRequestProperty("Accept", "application/json")
        try {
            val code = conn.responseCode
            if (code != 200) throw IOException("设备信息请求失败：$code")
            val cert = conn.serverCertificates.first().encoded
            val actual = MessageDigest.getInstance("SHA-256").digest(cert).toHexStringLower()
            val info = JSONObject(readStreamText(conn.inputStream, 65536))
            if (info.opt("fingerprint") != actual || actual == fingerprint) {
                throw AuthException("设备证书指纹不匹配或地址指向本机")
            }
            return info
        } finally {
            release(conn)
        }
    }

    private fun postJson(peer: Peer, path: String, body: JSONObject): JSONObject {
        val isTunnel = peer.source == "tunnel"
        val payload = body.toString().toByteArray(Charsets.UTF_8)
        for (attempt in 0 until 2) {
            val (conn, fromCache) = authenticatedWithMeta(peer, "POST", path)
            conn.connectTimeout = if (isTunnel) 15_000 else 5000
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.readTimeout = if (isTunnel) 25_000 else 15_000
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            conn.setFixedLengthStreamingMode(payload.size)
            var failed = false
            try {
                conn.outputStream.use { it.write(payload) }
                val code = conn.responseCode
                val text = readStreamText(if (code in 200..299) conn.inputStream else conn.errorStream)
                if (code == 401 && isTunnel && fromCache && attempt == 0) {
                    tunnel.clearCachedNonces(peer.deviceId)
                    continue
                }
                if (code == 401 || code == 403) {
                    if (isTunnel) tunnel.clearRemoteVerified(peer.deviceId)
                    throw AuthException(errorFromResponse(text, "请在对方设备核对指纹并信任本机"))
                }
                if (code !in 200..299) {
                    failed = true
                    throw IOException(errorFromResponse(text, "服务器返回 $code"))
                }
                val parsed = JSONObject(text)
                if (isTunnel) tunnel.recordResponseMeta(peer.deviceId, conn, parsed, markTrusted = true)
                if (parsed.opt("ok") != true) throw IOException("对方未确认接收")
                return parsed
            } catch (e: Exception) {
                failed = true
                throw e
            } finally {
                release(conn, forceClose = if (isTunnel) failed else true)
            }
        }
        throw AuthException("请在对方设备核对指纹并信任本机")
    }

    fun probeTrust(peer: Peer, callback: (Result<Unit>) -> Unit) {
        if (peer.source == "wan") {
            executor.execute {
                callback(runCatching {
                    if (!isTrusted(peer)) throw AuthException("请在对方设备核对指纹并信任本机")
                    wan.authCheck(peer.deviceId)
                })
            }
            return
        }
        val isTunnel = peer.source == "tunnel"
        if (isTunnel && isTrusted(peer) && tunnel.isRecentlyVerifiedByHost(peer.deviceId)) {
            callback(Result.success(Unit))
            return
        }
        executor.execute {
            callback(runCatching {
                for (attempt in 0 until 2) {
                    val (conn, fromCache) = authenticatedWithMeta(peer, "GET", "/api/auth-check")
                    var failed = false
                    try {
                        val lanTimeout = if (peer.source == "manual" || isVirtualLanHost(peer.ip)) 6000 else 3500
                        conn.connectTimeout = if (isTunnel) 15_000 else lanTimeout
                        conn.readTimeout = if (isTunnel) 15_000 else lanTimeout
                        val code = conn.responseCode
                        runCatching {
                            readStreamText(if (code in 200..299) conn.inputStream else conn.errorStream, 4096)
                        }
                        if (code == 401 && isTunnel && fromCache && attempt == 0) {
                            tunnel.clearCachedNonces(peer.deviceId)
                            continue
                        }
                        when (code) {
                            200 -> {
                                if (isTunnel) tunnel.recordResponseMeta(peer.deviceId, conn, markTrusted = true)
                                return@runCatching Unit
                            }
                            401, 403 -> {
                                if (isTunnel) tunnel.clearRemoteVerified(peer.deviceId)
                                throw AuthException("请在对方设备核对指纹并信任本机")
                            }
                            else -> {
                                failed = true
                                throw IOException("服务器返回 $code")
                            }
                        }
                    } catch (e: Exception) {
                        failed = true
                        throw e
                    } finally {
                        release(conn, forceClose = if (isTunnel) failed else true)
                    }
                }
                throw AuthException("请在对方设备核对指纹并信任本机")
            })
        }
    }

    private fun checkDigest(expected: String?, actual: String) {
        if (expected != actual) throw IOException("文件 SHA-256 校验失败")
    }

    // ---------------- outgoing text/files ----------------
    fun sendText(peer: Peer, text: String): Boolean {
        val clean = text.trim()
        if (clean.isEmpty() || clean.length > MAX_JSON_BODY) return false
        val body = JSONObject().put("text", clean).put("sender", nameCache).put("direction", "received")
        if (body.toString().toByteArray().size > MAX_JSON_BODY) return false
        val item = addItem(
            TimelineItem(
                id = 0, type = "text", direction = "sent", peer = peer.deviceName,
                peerId = peer.deviceId, text = clean, status = "active",
            )
        )
        executor.execute {
            try {
                if (peer.source == "wan") {
                    wan.sendText(peer.deviceId, clean)
                } else {
                    postJson(peer, "/api/clipboard", body)
                }
                updateItem(item.id, persist = true) { it.copy(status = "done") }
            } catch (e: Exception) {
                updateItem(item.id, persist = true) {
                    it.copy(status = "error", error = "发送失败：${friendly(e)}")
                }
            }
        }
        return true
    }

    private fun postJsonRaw(
        peer: Peer,
        path: String,
        body: JSONObject,
        ctrl: TransferControl? = null,
        readTimeoutMs: Int = 15_000,
    ): Pair<Int, String> {
        val isTunnel = peer.source == "tunnel"
        val payload = body.toString().toByteArray(Charsets.UTF_8)
        for (attempt in 0 until 2) {
            val (conn, fromCache) = authenticatedWithMeta(peer, "POST", path)
            ctrl?.activeConn?.set(conn)
            conn.connectTimeout = if (isTunnel) 15_000 else 5000
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.readTimeout = if (isTunnel) maxOf(readTimeoutMs, 25_000) else readTimeoutMs
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            conn.setFixedLengthStreamingMode(payload.size)
            var failed = false
            try {
                conn.outputStream.use { it.write(payload) }
                val code = conn.responseCode
                val text = readStreamText(if (code in 200..299) conn.inputStream else conn.errorStream)
                if (code == 401 && isTunnel && fromCache && attempt == 0) {
                    tunnel.clearCachedNonces(peer.deviceId)
                    continue
                }
                if (code in 200..299 && isTunnel) {
                    tunnel.recordResponseMeta(peer.deviceId, conn, markTrusted = true)
                } else if (code == 401 || code == 403) {
                    if (isTunnel) tunnel.clearRemoteVerified(peer.deviceId)
                } else if (code >= 500) {
                    failed = true
                }
                return Pair(code, text)
            } catch (e: Exception) {
                failed = true
                throw e
            } finally {
                ctrl?.activeConn?.compareAndSet(conn, null)
                release(conn, forceClose = if (isTunnel) failed else true)
            }
        }
        return Pair(401, "")
    }

    private fun readChunkBytes(uri: Uri, temp: File?, offset: Long, length: Int): ByteArray {
        if (length == 0) return ByteArray(0)
        val buf = ByteArray(length)
        if (temp != null) {
            RandomAccessFile(temp, "r").use { raf ->
                raf.seek(offset)
                raf.readFully(buf)
            }
            return buf
        }
        if (uri.scheme == "file" && !uri.path.isNullOrBlank()) {
            RandomAccessFile(fileStore.resolveManagedPath(uri.path!!), "r").use { raf ->
                raf.seek(offset)
                raf.readFully(buf)
            }
            return buf
        }
        val viaPfd = runCatching {
            resolver.openFileDescriptor(uri, "r")?.use { pfd ->
                FileInputStream(pfd.fileDescriptor).use { fis ->
                    val ch = fis.channel
                    ch.position(offset)
                    var readTotal = 0
                    while (readTotal < length) {
                        val n = fis.read(buf, readTotal, length - readTotal)
                        if (n < 0) throw EOFException("文件读取不完整")
                        readTotal += n
                    }
                }
                true
            } ?: false
        }.getOrDefault(false)
        if (viaPfd) return buf

        val ins = resolver.openInputStream(uri) ?: throw IOException("无法读取文件")
        ins.use { stream ->
            var skipped = 0L
            val skipBuf = ByteArray(64 * 1024)
            while (skipped < offset) {
                val s = stream.skip(offset - skipped)
                if (s > 0) {
                    skipped += s
                } else {
                    val want = minOf(skipBuf.size.toLong(), offset - skipped).toInt()
                    val n = stream.read(skipBuf, 0, want)
                    if (n < 0) throw EOFException("文件读取不完整")
                    skipped += n
                }
            }
            var readTotal = 0
            while (readTotal < length) {
                val n = stream.read(buf, readTotal, length - readTotal)
                if (n < 0) throw EOFException("文件读取不完整")
                readTotal += n
            }
        }
        return buf
    }

    private fun sendCancelRemote(peer: Peer, uploadId: String?) {
        if (uploadId.isNullOrBlank()) return
        runCatching {
            postJsonRaw(peer, "/api/upload/cancel", JSONObject().put("upload_id", uploadId), readTimeoutMs = 5000)
        }
    }

    private fun sendFileResumable(
        peer: Peer,
        uri: Uri,
        temp: File?,
        name: String,
        relPath: String,
        total: Long,
        expectedSha: String,
        itemId: Long,
        ctrl: TransferControl,
        epoch: Long,
    ): Boolean {
        val initBody = JSONObject()
            .put("rel_path", relPath.ifBlank { name })
            .put("filename", name)
            .put("size", total)
            .put("sha256", expectedSha)
            .put("chunk_size", DEFAULT_CHUNK_SIZE)
            .put("conflict", conflictPolicy())
        val (initCode, initText) = postJsonRaw(peer, "/api/upload/init", initBody, ctrl, readTimeoutMs = 15_000)
        if (initCode == 404) return false
        if (initCode == 401 || initCode == 403) {
            throw AuthException(errorFromResponse(initText, "请在对方设备核对指纹并信任本机"))
        }
        if (initCode == 507) {
            throw IOException(errorFromResponse(initText, "接收端磁盘空间不足"))
        }
        if (initCode !in 200..299) {
            throw IOException(errorFromResponse(initText, "服务器返回 $initCode"))
        }
        val initResp = JSONObject(initText)
        if (!initResp.optBoolean("ok", false)) {
            throw IOException(errorFromResponse(initText, "对方拒绝初始化上传"))
        }
        if (initResp.optBoolean("skipped", false)) {
            updateItem(itemId, persist = true) {
                it.copy(status = "done", bytes = total, total = total, speedBps = 0L, etaSec = 0L, skipped = true, error = "")
            }
            return true
        }

        val uploadId = initResp.optString("upload_id", "")
        if (uploadId.isBlank()) throw IOException("对方未返回有效的 upload_id")
        ctrl.uploadId.set(uploadId)

        val chunkSize = initResp.optInt("chunk_size", DEFAULT_CHUNK_SIZE).coerceIn(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE)
        val totalChunks = initResp.optInt(
            "total_chunks",
            if (total == 0L) 0 else ((total + chunkSize.toLong() - 1L) / chunkSize.toLong()).toInt(),
        )
        val receivedSet = HashSet<Int>()
        val recArr = initResp.optJSONArray("received_chunks")
        if (recArr != null) {
            for (i in 0 until recArr.length()) {
                val idx = recArr.optInt(i, -1)
                if (idx >= 0) receivedSet.add(idx)
            }
        }
        val receivedBytesAtomic = java.util.concurrent.atomic.AtomicLong(
            initResp.optLong("received_bytes", 0L).coerceIn(0L, total),
        )
        updateItem(itemId) { it.copy(resumable = true, bytes = receivedBytesAtomic.get()) }
        val speedTracker = SpeedTracker(receivedBytesAtomic.get())
        val speedLock = Any()

        val pendingChunks = ArrayList<Int>()
        for (idx in 0 until totalChunks) {
            if (idx !in receivedSet) pendingChunks.add(idx)
        }
        val nextPos = java.util.concurrent.atomic.AtomicInteger(0)
        val fatalErr = AtomicReference<Exception?>(null)

        val workerCount = minOf(CONCURRENT_CHUNKS, pendingChunks.size)
        if (workerCount > 0) {
            val workerThreads = ArrayList<Thread>(workerCount)
            for (w in 0 until workerCount) {
                val t = Thread({
                    while (fatalErr.get() == null) {
                        if (ctrl.cancelled.get() || generation != epoch) return@Thread
                        if (ctrl.paused.get()) {
                            updateItem(itemId) { it.copy(status = "paused", speedBps = 0L, etaSec = -1L) }
                            synchronized(ctrl.pauseLock) {
                                while (ctrl.paused.get() && !ctrl.cancelled.get() && generation == epoch) {
                                    try { ctrl.pauseLock.wait(250) } catch (_: InterruptedException) {}
                                }
                            }
                            if (ctrl.cancelled.get() || generation != epoch) return@Thread
                            synchronized(speedLock) { speedTracker.reset(receivedBytesAtomic.get()) }
                            updateItem(itemId) { it.copy(status = "active") }
                            continue
                        }

                        val pos = nextPos.getAndIncrement()
                        if (pos >= pendingChunks.size) return@Thread
                        val chunkIndex = pendingChunks[pos]

                        while (fatalErr.get() == null) {
                            if (ctrl.cancelled.get() || generation != epoch) return@Thread
                            if (ctrl.paused.get()) break

                            val offset = chunkIndex.toLong() * chunkSize.toLong()
                            val expectedLen = minOf(chunkSize.toLong(), total - offset).toInt()
                            val chunkBytes = try {
                                readChunkBytes(uri, temp, offset, expectedLen)
                            } catch (e: Exception) {
                                fatalErr.compareAndSet(null, e)
                                return@Thread
                            }
                            val chunkSha = MessageDigest.getInstance("SHA-256").digest(chunkBytes).toHexStringLower()

                            var chunkDone = false
                            var lastErr: Exception? = null
                            for (attempt in 0 until 3) {
                                if (fatalErr.get() != null || ctrl.cancelled.get() || ctrl.paused.get() || generation != epoch) break
                                var chunkConn: HttpsURLConnection? = null
                                var connFailed = false
                                try {
                                    val isTunnel = peer.source == "tunnel"
                                    val (openedChunkConn, chunkFromCache) = authenticatedWithMeta(peer, "POST", "/api/upload/chunk")
                                    chunkConn = openedChunkConn.apply {
                                        connectTimeout = if (isTunnel) 15_000 else 6000
                                        readTimeout = 60_000
                                        requestMethod = "POST"
                                        doOutput = true
                                        setRequestProperty("Content-Type", "application/octet-stream")
                                        setRequestProperty("X-Upload-Id", uploadId)
                                        setRequestProperty("X-Chunk-Index", chunkIndex.toString())
                                        setRequestProperty("X-Chunk-SHA256", chunkSha)
                                        setFixedLengthStreamingMode(chunkBytes.size)
                                    }
                                    ctrl.activeConns.add(chunkConn)
                                    chunkConn.outputStream.use { out ->
                                        out.write(chunkBytes)
                                        out.flush()
                                    }
                                    val code = chunkConn.responseCode
                                    val resp = readStreamText(if (code in 200..299) chunkConn.inputStream else chunkConn.errorStream)
                                    if (code == 401 && isTunnel && chunkFromCache && attempt < 2) {
                                        tunnel.clearCachedNonces(peer.deviceId)
                                        lastErr = IOException("验证令牌已刷新，正在重试分块")
                                        continue
                                    }
                                    if (code == 401 || code == 403) {
                                        if (isTunnel) tunnel.clearRemoteVerified(peer.deviceId)
                                        connFailed = true
                                        throw AuthException(errorFromResponse(resp, "请在对方设备核对指纹并信任本机"))
                                    }
                                    if (code in 200..299) {
                                        if (isTunnel) tunnel.recordResponseMeta(peer.deviceId, chunkConn, markTrusted = true)
                                        val obj = JSONObject(resp)
                                        if (!obj.optBoolean("ok", true)) {
                                            throw IOException(errorFromResponse(resp, "分块上传未被确认"))
                                        }
                                        val rb = receivedBytesAtomic.addAndGet(expectedLen.toLong()).coerceAtMost(total)
                                        val (bps, eta) = synchronized(speedLock) { speedTracker.update(rb, total) }
                                        updateItem(itemId) { it.copy(bytes = rb, speedBps = bps, etaSec = eta) }
                                        chunkDone = true
                                        break
                                    }
                                    connFailed = true
                                    lastErr = IOException(errorFromResponse(resp, "分块上传失败：$code"))
                                } catch (e: AuthException) {
                                    connFailed = true
                                    fatalErr.compareAndSet(null, e)
                                    return@Thread
                                } catch (e: Exception) {
                                    connFailed = true
                                    lastErr = e
                                } finally {
                                    chunkConn?.let {
                                        ctrl.activeConns.remove(it)
                                        release(it, forceClose = connFailed || ctrl.cancelled.get())
                                    }
                                }
                                if (!chunkDone && attempt < 2 && fatalErr.get() == null && !ctrl.cancelled.get() && !ctrl.paused.get() && generation == epoch) {
                                    sleepQuietly(500L shl attempt)
                                }
                            }
                            if (chunkDone) break
                            if (ctrl.cancelled.get() || generation != epoch) return@Thread
                            if (ctrl.paused.get()) {
                                // Re-queue paused chunk by waiting and retrying this same chunkIndex
                                updateItem(itemId) { it.copy(status = "paused", speedBps = 0L, etaSec = -1L) }
                                synchronized(ctrl.pauseLock) {
                                    while (ctrl.paused.get() && !ctrl.cancelled.get() && generation == epoch) {
                                        try { ctrl.pauseLock.wait(250) } catch (_: InterruptedException) {}
                                    }
                                }
                                if (ctrl.cancelled.get() || generation != epoch) return@Thread
                                synchronized(speedLock) { speedTracker.reset(receivedBytesAtomic.get()) }
                                updateItem(itemId) { it.copy(status = "active") }
                                continue
                            }
                            fatalErr.compareAndSet(null, lastErr ?: IOException("分块上传失败"))
                            return@Thread
                        }
                    }
                }, "landrop-chunk-$w")
                workerThreads.add(t)
                t.start()
            }
            for (t in workerThreads) {
                try { t.join() } catch (_: InterruptedException) {}
            }
        }
        fatalErr.get()?.let { throw it }

        if (ctrl.cancelled.get()) {
            sendCancelRemote(peer, uploadId)
            updateItem(itemId, persist = true) {
                it.copy(status = "cancelled", error = "已取消", speedBps = 0L, etaSec = -1L)
            }
            return true
        }
        if (generation != epoch) throw IOException("后台传输已暂停")

        val (compCode, compText) = postJsonRaw(
            peer,
            "/api/upload/complete",
            JSONObject().put("upload_id", uploadId),
            ctrl,
            readTimeoutMs = 120_000,
        )
        if (compCode == 401 || compCode == 403) {
            throw AuthException(errorFromResponse(compText, "请在对方设备核对指纹并信任本机"))
        }
        if (compCode !in 200..299) {
            throw IOException(errorFromResponse(compText, "完成上传失败：$compCode"))
        }
        val receipt = JSONObject(compText)
        if (!receipt.optBoolean("ok", false)) {
            throw IOException(errorFromResponse(compText, "对方未确认接收"))
        }
        val skipped = receipt.optBoolean("skipped", false)
        if (!skipped) {
            checkDigest(expectedSha, receipt.optString("sha256", ""))
        }
        updateItem(itemId, persist = true) {
            it.copy(
                status = "done", bytes = total, total = total,
                speedBps = 0L, etaSec = 0L, skipped = skipped, error = "",
            )
        }
        return true
    }

    private fun sendFileLegacy(
        peer: Peer,
        uri: Uri,
        temp: File?,
        name: String,
        relPath: String,
        total: Long,
        expected: String,
        itemId: Long,
        ctrl: TransferControl,
        epoch: Long,
    ) {
        var conn: HttpsURLConnection? = null
        try {
            val isTunnel = peer.source == "tunnel"
            val hash = MessageDigest.getInstance("SHA-256")
            conn = authenticated(peer, "POST", "/api/upload").apply {
                setRequestProperty("X-Content-SHA256", expected)
                connectTimeout = if (isTunnel) 15_000 else 6000
                readTimeout = 60_000
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", fileStore.mimeOfUri(uri, name))
                setRequestProperty("X-Filename", Uri.encode(name))
                setRequestProperty("X-Relative-Path", Uri.encode(relPath.ifBlank { name }))
                setRequestProperty("X-Sender", Uri.encode(nameCache))
                setFixedLengthStreamingMode(total)
            }
            ctrl.activeConn.set(conn)
            val input = if (temp != null) temp.inputStream()
            else fileStore.openInputStream(uri)
            var sent = 0L
            val speedTracker = SpeedTracker(0L)
            DigestInputStream(input, hash).use { ins ->
                conn.outputStream.use { out ->
                    val buf = ByteArray(128 * 1024)
                    while (true) {
                        if (ctrl.cancelled.get()) throw IOException("已取消")
                        if (generation != epoch) throw IOException("后台传输已暂停")
                        val n = ins.read(buf)
                        if (n < 0) break
                        if (n == 0) continue
                        out.write(buf, 0, n)
                        sent += n
                        val s = sent
                        val (bps, eta) = speedTracker.update(s, total)
                        updateItem(itemId) { it.copy(bytes = s, speedBps = bps, etaSec = eta) }
                    }
                    out.flush()
                }
            }
            if (sent != total) throw IOException("文件读取不完整（已读取 ${formatSize(sent)}）")
            val code = conn.responseCode
            val resp = readStreamText(if (code in 200..299) conn.inputStream else conn.errorStream)
            if (code == 401 || code == 403) {
                throw AuthException(errorFromResponse(resp, "请在对方设备核对指纹并信任本机"))
            }
            if (code !in 200..299) throw IOException(errorFromResponse(resp, "服务器返回 $code"))
            if (isTunnel) tunnel.recordResponseMeta(peer.deviceId, conn, markTrusted = true)
            checkDigest(expected, hash.digest().toHexStringLower())
            val receipt = JSONObject(resp)
            if (!receipt.optBoolean("ok", true)) throw IOException("对方未确认接收")
            checkDigest(expected, receipt.optString("sha256", ""))
            updateItem(itemId, persist = true) {
                it.copy(status = "done", bytes = total, total = total, speedBps = 0L, etaSec = 0L, error = "")
            }
        } finally {
            conn?.let {
                ctrl.activeConn.compareAndSet(it, null)
                release(it)
            }
        }
    }

    fun sendFiles(peer: Peer, uris: List<Uri>) {
        sendFilesWithRelPaths(peer, uris.map { it to "" }, allowInternalShared = false)
    }

    fun sendSharedFilesToPeer(peer: Peer, relPaths: List<String>): Int {
        val entries = ArrayList<Pair<Uri, String>>()
        for (rel in relPaths) {
            val entry = fileStore.findSharedEntry(rel) ?: continue
            val uri = entry.uri ?: entry.file?.let {
                runCatching {
                    androidx.core.content.FileProvider.getUriForFile(app, "${app.packageName}.files", it)
                }.getOrNull()
            } ?: continue
            entries.add(uri to rel)
        }
        if (entries.isNotEmpty()) {
            sendFilesWithRelPaths(peer, entries, allowInternalShared = true)
        }
        return entries.size
    }

    fun sendFilesWithRelPaths(
        peer: Peer,
        entries: List<Pair<Uri, String>>,
        allowInternalShared: Boolean = false,
        allowManagedFs: Boolean = false,
    ) {
        if (entries.isEmpty()) return
        val epoch = generation
        executor.execute {
            for ((uri, relHint) in entries) {
                if (epoch != generation) break
                var item: TimelineItem? = null
                var name = "文件"
                var temp: File? = null
                val ctrl = TransferControl()
                try {
                    fileStore.requireReadableUri(uri, allowManagedFs = allowManagedFs, allowInternalShared = allowInternalShared)
                    val cleanHint = relHint.replace('\\', '/').trimStart('/')
                    name = if (cleanHint.contains('/')) {
                        fileStore.safeName(cleanHint.substringAfterLast('/'))
                    } else {
                        fileStore.safeName(cleanHint.ifBlank { fileStore.displayName(uri) })
                    }
                    val finalRel = cleanHint.ifBlank { name }
                    val hash = MessageDigest.getInstance("SHA-256")
                    var total = fileStore.sizeOf(uri)
                    item = addItem(
                        TimelineItem(
                            id = 0, type = "file", direction = "sent", peer = peer.deviceName,
                            peerId = peer.deviceId, filename = name, total = total.coerceAtLeast(0), bytes = 0,
                            status = "active", sourceUri = uri.toString(),
                        )
                    )
                    activeTransfers[item.id] = ctrl
                    if (total < 0) temp = File(app.cacheDir, "upload_${UUID.randomUUID()}")
                    val inp = fileStore.openInputStream(uri)
                    var measured = 0L
                    DigestInputStream(inp, hash).use { stream ->
                        temp?.outputStream().use { cache ->
                            val buf = ByteArray(128 * 1024)
                            while (true) {
                                if (ctrl.cancelled.get()) break
                                if (generation != epoch) throw IOException("后台传输已暂停")
                                val n = stream.read(buf)
                                if (n < 0) break
                                cache?.write(buf, 0, n)
                                measured += n
                            }
                        }
                    }
                    if (ctrl.cancelled.get()) {
                        updateItem(item.id, persist = true) {
                            it.copy(status = "cancelled", error = "已取消", speedBps = 0L, etaSec = -1L)
                        }
                        continue
                    }
                    if (total >= 0 && total != measured) throw IOException("文件长度已变化，请重新选择")
                    total = measured
                    updateItem(item.id) { it.copy(total = measured) }
                    val expected = hash.digest().toHexStringLower()
                    if (generation != epoch) throw IOException("后台传输已暂停")

                    if (peer.source == "wan") {
                        val tracker = SpeedTracker(0L)
                        val skipped = wan.sendFile(
                            peerId = peer.deviceId,
                            uri = uri,
                            name = name,
                            total = total,
                            sha256 = expected,
                            conflict = conflictPolicy(),
                            onProgress = { sentBytes ->
                                val (bps, eta) = tracker.update(sentBytes, total)
                                updateItem(item.id) {
                                    it.copy(bytes = sentBytes, total = total, speedBps = bps, etaSec = eta, resumable = true)
                                }
                            },
                            isCancelled = { ctrl.cancelled.get() },
                        )
                        if (ctrl.cancelled.get()) {
                            updateItem(item.id, persist = true) {
                                it.copy(status = "cancelled", error = "已取消", speedBps = 0L, etaSec = -1L)
                            }
                        } else {
                            updateItem(item.id, persist = true) {
                                it.copy(
                                    bytes = total,
                                    total = total,
                                    status = "done",
                                    skipped = skipped,
                                    speedBps = 0L,
                                    etaSec = -1L,
                                    resumable = true,
                                )
                            }
                        }
                    } else {
                        val usedResumable = sendFileResumable(
                            peer = peer, uri = uri, temp = temp, name = name, relPath = finalRel,
                            total = total, expectedSha = expected, itemId = item.id,
                            ctrl = ctrl, epoch = epoch,
                        )
                        if (!usedResumable) {
                            sendFileLegacy(
                                peer = peer, uri = uri, temp = temp, name = name, relPath = finalRel,
                                total = total, expected = expected, itemId = item.id,
                                ctrl = ctrl, epoch = epoch,
                            )
                        }
                    }
                } catch (e: Exception) {
                    val existing = item
                    if (ctrl.cancelled.get()) {
                        if (peer.source != "wan") sendCancelRemote(peer, ctrl.uploadId.get())
                        if (existing != null) {
                            updateItem(existing.id, persist = true) {
                                it.copy(status = "cancelled", error = "已取消", speedBps = 0L, etaSec = -1L)
                            }
                        }
                    } else {
                        val msg = if (e is AuthException) "发送失败：${e.message ?: "请在对方设备核对指纹并信任本机"}" else "发送失败：${friendly(e)}"
                        if (existing != null) {
                            updateItem(existing.id, persist = true) {
                                it.copy(status = "error", error = msg, speedBps = 0L, etaSec = -1L)
                            }
                        } else {
                            addItem(
                                TimelineItem(
                                    id = 0, type = "file", direction = "sent", peer = peer.deviceName,
                                    peerId = peer.deviceId, filename = name,
                                    status = "error", error = msg,
                                )
                            )
                        }
                    }
                } finally {
                    item?.let { activeTransfers.remove(it.id) }
                    runCatching { temp?.delete() }
                }
            }
        }
    }

    // ---------------- outgoing shared-box downloads ----------------
    fun fetchRemoteShared(peer: Peer, callback: (Result<List<SharedFile>>) -> Unit) {
        val isTunnel = peer.source == "tunnel"
        executor.execute {
            try {
                for (attempt in 0 until 2) {
                    val (conn, fromCache) = authenticatedWithMeta(peer, "GET", "/api/shared")
                    conn.connectTimeout = if (isTunnel) 15_000 else 5000
                    conn.readTimeout = if (isTunnel) 25_000 else 7000
                    conn.requestMethod = "GET"
                    conn.setRequestProperty("Accept", "application/json")
                    var failed = false
                    try {
                        val code = conn.responseCode
                        val body = readStreamText(if (code in 200..299) conn.inputStream else conn.errorStream)
                        if (code == 401 && isTunnel && fromCache && attempt == 0) {
                            tunnel.clearCachedNonces(peer.deviceId)
                            continue
                        }
                        if (code == 401 || code == 403) {
                            if (isTunnel) tunnel.clearRemoteVerified(peer.deviceId)
                            throw AuthException(errorFromResponse(body, "请在对方设备核对指纹并信任本机"))
                        }
                        if (code !in 200..299) {
                            failed = true
                            throw IOException(errorFromResponse(body, "服务器返回 $code"))
                        }
                        if (isTunnel) tunnel.recordResponseMeta(peer.deviceId, conn, markTrusted = true)
                        val arr = JSONObject(body).optJSONArray("files") ?: JSONArray()
                        val out = ArrayList<SharedFile>()
                        for (i in 0 until minOf(arr.length(), 500)) {
                            val o = arr.optJSONObject(i) ?: continue
                            val rel = o.optString("rel_path", "").ifBlank { o.optString("name", "") }
                            if (rel.isBlank() || rel.length > 4096 || rel.any { it.isISOControl() }) continue
                            val size = o.optLong("size", -1)
                            if (size < 0) continue
                            out += SharedFile(
                                name = fileStore.safeName(rel),
                                relPath = rel,
                                size = size,
                                mtime = o.optLong("mtime", 0),
                            )
                        }
                        callback(Result.success(out))
                        return@execute
                    } catch (e: Exception) {
                        failed = true
                        throw e
                    } finally {
                        release(conn, forceClose = if (isTunnel) failed else true)
                    }
                }
                callback(Result.failure(AuthException("请在对方设备核对指纹并信任本机")))
            } catch (e: Exception) {
                callback(Result.failure(e))
            }
        }
    }

    fun downloadShared(peer: Peer, file: SharedFile) {
        val item = addItem(
            TimelineItem(
                id = 0, type = "file", direction = "received", peer = peer.deviceName,
                peerId = peer.deviceId, filename = file.name, total = file.size, bytes = 0, status = "active",
            )
        )
        executor.execute {
            var target: FileStore.IncomingTarget? = null
            var conn: HttpsURLConnection? = null
            val isTunnel = peer.source == "tunnel"
            var failed = false
            try {
                val path = "/api/shared/download?path=" + Uri.encode(file.relPath, "/")
                conn = authenticated(peer, "GET", path).apply {
                    connectTimeout = if (isTunnel) 15_000 else 6000
                    readTimeout = 30_000
                    requestMethod = "GET"
                    setRequestProperty("Accept-Encoding", "identity")
                }
                val code = conn.responseCode
                if (code == 401 || code == 403) {
                    if (isTunnel) tunnel.clearRemoteVerified(peer.deviceId)
                    val msg = readStreamText(conn.errorStream)
                    throw AuthException(errorFromResponse(msg, "请在对方设备核对指纹并信任本机"))
                }
                if (code !in 200..299) {
                    failed = true
                    throw IOException(errorFromResponse(readStreamText(conn.errorStream), "服务器返回 $code"))
                }
                if (isTunnel) tunnel.recordResponseMeta(peer.deviceId, conn, markTrusted = true)
                val expected = conn.getHeaderField("X-Content-SHA256")
                if (expected == null || !expected.matches(digestPattern)) throw IOException("缺少有效的 SHA-256 校验值")
                val hash = MessageDigest.getInstance("SHA-256")
                val total = conn.contentLengthLong
                if (total < 0 || total != file.size) throw IOException("文件大小已变化，请刷新共享箱后重试")
                val t = fileStore.createIncoming(file.relPath, null)
                target = t
                updateItem(item.id) { it.copy(total = total, filename = t.displayName) }
                var got = 0L
                val speedTracker = SpeedTracker(0L)
                DigestInputStream(conn.inputStream, hash).use { ins ->
                    t.open().use { out ->
                        val buf = ByteArray(128 * 1024)
                        while (true) {
                            val n = ins.read(buf)
                            if (n < 0) break
                            if (n == 0) continue
                            if (n > total - got) throw IOException("下载文件长度不符")
                            out.write(buf, 0, n)
                            got += n
                            val g = got
                            val (bps, eta) = speedTracker.update(g, total)
                            updateItem(item.id) { it.copy(bytes = g, speedBps = bps, etaSec = eta) }
                        }
                    }
                }
                if (total >= 0 && got != total) throw EOFException("下载文件长度不符")
                checkDigest(expected, hash.digest().toHexStringLower())
                t.finish()
                updateItem(item.id, persist = true) {
                    it.copy(
                        status = "done", bytes = got, total = if (total > 0) total else got,
                        filename = t.displayName, savedUri = t.savedUri, savedPath = t.savedPath,
                        speedBps = 0L, etaSec = 0L, error = "",
                    )
                }
            } catch (e: Exception) {
                failed = true
                runCatching { target?.abort() }
                val msg = if (e is AuthException) "下载失败：${e.message ?: "请在对方设备核对指纹并信任本机"}" else "下载失败：${friendly(e)}"
                updateItem(item.id, persist = true) { it.copy(status = "error", error = msg) }
            } finally {
                conn?.let { release(it, forceClose = if (isTunnel) failed else true) }
            }
        }
    }

    // ---------------- HTTPS endpoints used by other devices ----------------
    fun infoJson(): JSONObject = JSONObject()
        .put("device_id", deviceId)
        .put("device_name", nameCache)
        .put("http_port", httpPort)
        .put("discovery_port", DISCOVERY_PORT)
        .put("secure", true)
        .put("fingerprint", fingerprint)
        .put("version", VERSION)
        .put("os", "Android ${Build.VERSION.RELEASE}")
        .put("upload_sha256", true)
        .put("resumable_upload", true)
        .put("chunk_size", DEFAULT_CHUNK_SIZE)
        .put("conflict_policies", JSONArray().put("rename").put("overwrite").put("skip"))
        .put("client", "landrop-android-native")

    fun peersJson(): JSONObject {
        val arr = JSONArray()
        for (p in livePeers()) {
            arr.put(
                JSONObject().put("id", p.deviceId).put("device_id", p.deviceId)
                    .put("name", p.deviceName).put("device_name", p.deviceName)
                    .put("ip", p.ip).put("port", p.port)
                    .put("os", p.os).put("fingerprint", p.fingerprint).put("source", p.source)
            )
        }
        return JSONObject().put("peers", arr)
    }

    fun sharedJson(): JSONObject {
        val arr = JSONArray()
        for (f in fileStore.listShared()) {
            arr.put(
                JSONObject().put("name", f.name).put("rel_path", f.relPath)
                    .put("size", f.size).put("size_text", f.sizeText).put("mtime", f.mtime)
            )
        }
        return JSONObject().put("shared_dir", fileStore.sharedDirLabel()).put("files", arr)
    }

    fun historyJson(): JSONObject {
        val arr = JSONArray()
        synchronized(lock) {
            for (it in timeline.takeLast(80)) {
                arr.put(
                    itemJson(it).put("filename", it.filename).put("rel_path", it.filename)
                        .put("size", it.total).put("size_text", formatSize(it.total))
                        .put("peer", it.peer).put("speed_mbps", 0).put("sha256", "")
                )
            }
        }
        return JSONObject().put("entries", arr).put("items", arr)
    }

    fun receiveClipboard(text: String, sender: String, senderId: String = ""): Boolean {
        val clean = text.trim()
        if (clean.isEmpty()) return false
        val who = sender.trim().ifBlank { "未知设备" }
        addItem(
            TimelineItem(
                id = 0, type = "text", direction = "received", peer = who,
                peerId = senderId, text = clean, status = "done",
            )
        )
        if (!appInForeground) {
            LanDropService.notifyReceived(app, "LanDrop · $who", clean)
        }
        return true
    }

    internal fun handleUpload(headers: Map<String, String>, input: InputStream, length: Long, sender: String, senderId: String = ""): Pair<Int, JSONObject> {
        if (length < 0) return Pair(411, errorJson("缺少 Content-Length"))
        val expected = headers["x-content-sha256"]
        if (expected == null || !expected.matches(digestPattern)) {
            return Pair(400, errorJson("SHA-256 格式无效"))
        }
        val hash = MessageDigest.getInstance("SHA-256")
        val rawName = percentDecode(headers["x-filename"] ?: "", plusAsSpace = false).ifBlank { "file" }
        val rel = percentDecode(headers["x-relative-path"] ?: "", plusAsSpace = false).ifBlank { rawName }
        if (rawName.length > 255 || rel.length > 4096) return Pair(400, errorJson("文件名或路径过长"))
        val target = try {
            fileStore.createIncoming(rel, headers["content-type"])
        } catch (e: Exception) {
            return Pair(500, errorJson("无法创建接收文件"))
        }
        val item = addItem(
            TimelineItem(
                id = 0, type = "file", direction = "received", peer = sender,
                peerId = senderId, filename = target.displayName, total = length, bytes = 0, status = "active",
            )
        )
        try {
            var remaining = length
            var got = 0L
            val speedTracker = SpeedTracker(0L)
            target.open().use { out ->
                val buf = ByteArray(128 * 1024)
                while (remaining > 0) {
                    val want = minOf(buf.size.toLong(), remaining).toInt()
                    val n = input.read(buf, 0, want)
                    if (n < 0) throw EOFException("上传中断：还需要 ${formatSize(remaining)}")
                    if (n == 0) continue
                    out.write(buf, 0, n)
                    hash.update(buf, 0, n)
                    remaining -= n
                    got += n
                    val g = got
                    val (bps, eta) = speedTracker.update(g, length)
                    updateItem(item.id) { it.copy(bytes = g, speedBps = bps, etaSec = eta) }
                }
                out.flush()
            }
            val digest = hash.digest().toHexStringLower()
            if (expected != digest) {
                runCatching { target.abort() }
                failItem(item.id, "文件 SHA-256 校验失败")
                return Pair(422, errorJson("文件 SHA-256 校验失败"))
            }
            target.finish()
            updateItem(item.id, persist = true) {
                it.copy(
                    status = "done", bytes = length, total = length,
                    filename = target.displayName, savedUri = target.savedUri, savedPath = target.savedPath,
                    speedBps = 0L, etaSec = 0L, error = "",
                )
            }
            if (!appInForeground) {
                LanDropService.notifyReceived(app, "LanDrop · $sender", "已接收文件：${target.displayName}")
            }
            val entry = JSONObject()
                .put("id", item.id).put("direction", "received").put("filename", target.displayName)
                .put("rel_path", rel).put("size", length).put("size_text", formatSize(length))
                .put("peer", sender).put("speed_mbps", 0).put("sha256", digest)
                .put("status", "done")
            return Pair(200, JSONObject().put("ok", true).put("sha256", digest).put("entry", entry))
        } catch (e: Exception) {
            runCatching { target.abort() }
            val message = e.message ?: "接收失败"
            updateItem(item.id, persist = true) { it.copy(status = "error", error = message, speedBps = 0L, etaSec = -1L) }
            return Pair(500, errorJson("接收失败，请检查接收端的保存位置和剩余空间"))
        }
    }

    // ---------------- resumable upload server (2.3.0) ----------------
    private fun resumableDir(): File = File(app.cacheDir, "resumable").apply { if (!exists()) mkdirs() }
    private fun partFileFor(uploadId: String): File = File(resumableDir(), "$uploadId.part")
    private fun metaFileFor(uploadId: String): File = File(resumableDir(), "$uploadId.meta.json")

    private fun computeUploadId(senderDeviceId: String, sanitizedRel: String, size: Long, sha256: String): String {
        val raw = "$senderDeviceId:$sanitizedRel:$size:$sha256"
        return MessageDigest.getInstance("SHA-256")
            .digest(raw.toByteArray(Charsets.UTF_8))
            .toHexStringLower()
            .take(32)
    }

    private fun expectedChunkLength(session: UploadSession, chunkIndex: Int): Long {
        if (session.totalChunks <= 0 || chunkIndex !in 0 until session.totalChunks) return -1L
        return if (chunkIndex < session.totalChunks - 1) {
            session.chunkSize.toLong()
        } else {
            session.size - chunkIndex.toLong() * session.chunkSize.toLong()
        }
    }

    private fun computeReceivedBytes(session: UploadSession): Long {
        var total = 0L
        for (idx in session.receivedChunks) {
            val len = expectedChunkLength(session, idx)
            if (len > 0) total += len
        }
        return total.coerceAtMost(session.size)
    }

    private fun loadSessionLocked(uploadId: String): UploadSession? {
        if (!uploadId.matches(uploadIdPattern)) return null
        val metaFile = metaFileFor(uploadId)
        if (!metaFile.isFile) return null
        return try {
            val obj = JSONObject(metaFile.readText(Charsets.UTF_8))
            val recSet = LinkedHashSet<Int>()
            val arr = obj.optJSONArray("received_chunks")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val idx = arr.optInt(i, -1)
                    if (idx >= 0) recSet.add(idx)
                }
            }
            UploadSession(
                uploadId = obj.getString("upload_id"),
                senderDeviceId = obj.getString("sender_device_id"),
                senderName = obj.optString("sender_name", ""),
                relPath = obj.getString("rel_path"),
                filename = obj.getString("filename"),
                mime = obj.optString("mime", "").takeIf { it.isNotBlank() },
                size = obj.getLong("size"),
                sha256 = obj.getString("sha256"),
                chunkSize = obj.getInt("chunk_size"),
                totalChunks = obj.getInt("total_chunks"),
                conflict = obj.optString("conflict", "rename"),
                receivedChunks = recSet,
                createdAt = obj.optLong("created_at", System.currentTimeMillis()),
                updatedAt = obj.optLong("updated_at", System.currentTimeMillis()),
                timelineId = resumableTimelineIds[uploadId] ?: 0L,
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun saveSessionLocked(session: UploadSession) {
        val sorted = session.receivedChunks.sorted()
        val arr = JSONArray()
        for (idx in sorted) arr.put(idx)
        val obj = JSONObject()
            .put("upload_id", session.uploadId)
            .put("sender_device_id", session.senderDeviceId)
            .put("sender_name", session.senderName)
            .put("rel_path", session.relPath)
            .put("filename", session.filename)
            .put("mime", session.mime ?: "")
            .put("size", session.size)
            .put("sha256", session.sha256)
            .put("chunk_size", session.chunkSize)
            .put("total_chunks", session.totalChunks)
            .put("conflict", session.conflict)
            .put("received_chunks", arr)
            .put("created_at", session.createdAt)
            .put("updated_at", session.updatedAt)
        val metaFile = metaFileFor(session.uploadId)
        val tmpFile = File(resumableDir(), "${session.uploadId}.meta.tmp")
        tmpFile.writeText(obj.toString(), Charsets.UTF_8)
        if (!tmpFile.renameTo(metaFile)) {
            metaFile.writeText(obj.toString(), Charsets.UTF_8)
            tmpFile.delete()
        }
    }

    private fun deleteSessionFilesLocked(uploadId: String) {
        runCatching { partFileFor(uploadId).delete() }
        runCatching { metaFileFor(uploadId).delete() }
        runCatching { File(resumableDir(), "$uploadId.meta.tmp").delete() }
        sessionLocks.remove(uploadId)
        receiveSpeedTrackers.remove(uploadId)
        resumableTimelineIds.remove(uploadId)
    }

    private fun cleanupExpiredResumableSessions() {
        val now = System.currentTimeMillis()
        synchronized(resumableLock) {
            val dir = resumableDir()
            val files = dir.listFiles() ?: return
            val validIds = HashSet<String>()
            for (f in files) {
                if (f.name.endsWith(".meta.json")) {
                    val id = f.name.removeSuffix(".meta.json")
                    val s = loadSessionLocked(id)
                    if (s == null || now - s.updatedAt > RESUMABLE_TTL_MS) {
                        deleteSessionFilesLocked(id)
                    } else {
                        validIds.add(id)
                    }
                }
            }
            for (f in files) {
                if (f.name.endsWith(".part")) {
                    val id = f.name.removeSuffix(".part")
                    if (id !in validIds && now - f.lastModified() > RESUMABLE_TTL_MS) {
                        runCatching { f.delete() }
                    }
                } else if (f.name.endsWith(".meta.tmp") && now - f.lastModified() > 60_000L) {
                    runCatching { f.delete() }
                }
            }
        }
    }

    private fun activeSessionCountLocked(): Int {
        val files = resumableDir().listFiles() ?: return 0
        return files.count { it.name.endsWith(".meta.json") }
    }

    internal fun handleUploadInit(obj: JSONObject, sender: TrustedPeer): Pair<Int, JSONObject> {
        cleanupExpiredResumableSessions()
        val rawName = (obj.opt("filename") as? String)?.trim().orEmpty()
        val rawRel = (obj.opt("rel_path") as? String)?.trim().orEmpty().ifBlank { rawName }
        val effectiveName = rawName.ifBlank { rawRel.substringAfterLast('/') }.ifBlank { "file" }
        val effectiveRel = rawRel.ifBlank { effectiveName }
        if (effectiveName.length > 255 || effectiveRel.length > 4096) {
            return Pair(400, errorJson("文件名或路径过长"))
        }
        if (!obj.has("size")) return Pair(400, errorJson("缺少文件大小 size"))
        val size = obj.optLong("size", -1L)
        if (size < 0L) return Pair(400, errorJson("无效的文件大小"))
        val sha256 = (obj.opt("sha256") as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
        if (!sha256.matches(digestPattern)) {
            return Pair(400, errorJson("SHA-256 格式无效"))
        }
        val reqChunkSize = obj.optInt("chunk_size", DEFAULT_CHUNK_SIZE)
        val chunkSize = if (reqChunkSize <= 0) DEFAULT_CHUNK_SIZE else reqChunkSize.coerceIn(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE)
        val rawConflict = (obj.opt("conflict") as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val conflict = when {
            rawConflict.isEmpty() -> "rename"
            rawConflict in validConflictPolicies -> rawConflict
            else -> return Pair(400, errorJson("不支持的冲突策略：$rawConflict"))
        }
        val mime = (obj.opt("mime") as? String)?.trim()?.takeIf { it.isNotBlank() }
        val sanitizedRel = fileStore.safeRelativePath(effectiveRel, effectiveName)
        val safeFilename = sanitizedRel.substringAfterLast('/')
        val uploadId = computeUploadId(sender.deviceId, sanitizedRel, size, sha256)

        if (conflict == "skip" && fileStore.existsInReceiveDir(sanitizedRel)) {
            val totalChunks = if (size == 0L) 0 else ((size + chunkSize.toLong() - 1L) / chunkSize.toLong()).toInt()
            return Pair(
                200,
                JSONObject()
                    .put("ok", true)
                    .put("upload_id", uploadId)
                    .put("chunk_size", chunkSize)
                    .put("total_chunks", totalChunks)
                    .put("received_chunks", JSONArray())
                    .put("received_bytes", size)
                    .put("skipped", true),
            )
        }

        val session: UploadSession
        val receivedBytes: Long
        synchronized(resumableLock) {
            val existing = loadSessionLocked(uploadId)
            val partFile = partFileFor(uploadId)
            if (existing != null &&
                existing.senderDeviceId == sender.deviceId &&
                existing.size == size &&
                existing.sha256 == sha256 &&
                existing.relPath == sanitizedRel
            ) {
                if (!partFile.isFile) {
                    existing.receivedChunks.clear()
                    partFile.createNewFile()
                }
                existing.conflict = conflict
                existing.updatedAt = System.currentTimeMillis()
                val recBytes = computeReceivedBytes(existing)
                val needed = (size - recBytes).coerceAtLeast(0L) + SPACE_MARGIN_BYTES
                if (fileStore.availableReceiveSpaceBytes() < needed) {
                    return Pair(507, errorJson("接收端磁盘空间不足", "no_space"))
                }
                saveSessionLocked(existing)
                session = existing
                receivedBytes = recBytes
            } else {
                if (activeSessionCountLocked() >= MAX_RESUMABLE_SESSIONS) {
                    return Pair(429, errorJson("并发上传会话过多，请稍后重试", "too_many_sessions"))
                }
                val needed = size + SPACE_MARGIN_BYTES
                if (fileStore.availableReceiveSpaceBytes() < needed) {
                    return Pair(507, errorJson("接收端磁盘空间不足", "no_space"))
                }
                val totalChunks = if (size == 0L) 0 else ((size + chunkSize.toLong() - 1L) / chunkSize.toLong()).toInt()
                val now = System.currentTimeMillis()
                if (partFile.exists()) partFile.delete()
                partFile.createNewFile()
                session = UploadSession(
                    uploadId = uploadId,
                    senderDeviceId = sender.deviceId,
                    senderName = sender.deviceName,
                    relPath = sanitizedRel,
                    filename = safeFilename,
                    mime = mime,
                    size = size,
                    sha256 = sha256,
                    chunkSize = chunkSize,
                    totalChunks = totalChunks,
                    conflict = conflict,
                    receivedChunks = LinkedHashSet(),
                    createdAt = now,
                    updatedAt = now,
                )
                saveSessionLocked(session)
                receivedBytes = 0L
            }
        }

        val existingTid = resumableTimelineIds[uploadId]
        if (existingTid == null) {
            val item = addItem(
                TimelineItem(
                    id = 0, type = "file", direction = "received", peer = sender.deviceName,
                    peerId = sender.deviceId, filename = safeFilename, total = size, bytes = receivedBytes, status = "active",
                    resumable = true,
                )
            )
            resumableTimelineIds[uploadId] = item.id
        } else {
            updateItem(existingTid) { it.copy(status = "active", bytes = receivedBytes, total = size, error = "") }
        }
        receiveSpeedTrackers[uploadId] = SpeedTracker(receivedBytes)

        val chunksArr = JSONArray()
        for (idx in session.receivedChunks.sorted()) chunksArr.put(idx)
        return Pair(
            200,
            JSONObject()
                .put("ok", true)
                .put("upload_id", uploadId)
                .put("chunk_size", session.chunkSize)
                .put("total_chunks", session.totalChunks)
                .put("received_chunks", chunksArr)
                .put("received_bytes", receivedBytes)
                .put("skipped", false),
        )
    }

    internal fun handleUploadChunk(
        headers: Map<String, String>,
        input: InputStream,
        length: Long,
        sender: TrustedPeer,
    ): Pair<Int, JSONObject> {
        if (length < 0L) return Pair(411, errorJson("缺少 Content-Length"))
        val uploadId = headers["x-upload-id"]?.trim().orEmpty()
        if (!uploadId.matches(uploadIdPattern)) return Pair(400, errorJson("无效的 X-Upload-Id"))
        val chunkIndex = headers["x-chunk-index"]?.trim()?.toIntOrNull()
            ?: return Pair(400, errorJson("无效的 X-Chunk-Index"))
        val expectedChunkSha = headers["x-chunk-sha256"]?.trim()?.lowercase(Locale.ROOT).orEmpty()
        if (!expectedChunkSha.matches(digestPattern)) {
            return Pair(400, errorJson("无效的 X-Chunk-SHA256"))
        }

        val sessionSnapshot = synchronized(resumableLock) { loadSessionLocked(uploadId) }
            ?: return Pair(404, errorJson("上传会话不存在或已过期", "session_not_found"))
        if (sessionSnapshot.senderDeviceId != sender.deviceId) {
            return Pair(403, errorJson("无权操作其他设备的上传会话"))
        }
        val expectedLen = expectedChunkLength(sessionSnapshot, chunkIndex)
        if (expectedLen <= 0L) {
            return Pair(400, errorJson("分块索引超出范围"))
        }
        if (length != expectedLen) {
            return Pair(400, errorJson("分块长度不匹配，期望 $expectedLen 字节"))
        }

        val chunkBytes = ByteArray(expectedLen.toInt())
        val hash = MessageDigest.getInstance("SHA-256")
        var offset = 0
        try {
            while (offset < chunkBytes.size) {
                val n = input.read(chunkBytes, offset, chunkBytes.size - offset)
                if (n < 0) throw EOFException("分块数据读取不完整")
                if (n == 0) continue
                hash.update(chunkBytes, offset, n)
                offset += n
            }
        } catch (e: Exception) {
            return Pair(400, errorJson(e.message ?: "分块读取中断"))
        }

        val actualSha = hash.digest().toHexStringLower()
        if (actualSha != expectedChunkSha) {
            return Pair(400, errorJson("分块校验失败", "chunk_mismatch"))
        }

        val sLock = sessionLocks.getOrPut(uploadId) { Any() }
        val receivedBytes: Long
        val receivedCount: Int
        synchronized(sLock) {
            val partFile = partFileFor(uploadId)
            if (!partFile.exists()) {
                return Pair(404, errorJson("上传临时文件已不存在", "session_not_found"))
            }
            try {
                RandomAccessFile(partFile, "rw").use { raf ->
                    raf.seek(chunkIndex.toLong() * sessionSnapshot.chunkSize.toLong())
                    raf.write(chunkBytes)
                }
            } catch (e: Exception) {
                return Pair(500, errorJson("写入分块失败，请检查存储空间"))
            }
            synchronized(resumableLock) {
                val latest = loadSessionLocked(uploadId)
                    ?: return Pair(404, errorJson("上传会话已失效", "session_not_found"))
                latest.receivedChunks.add(chunkIndex)
                latest.updatedAt = System.currentTimeMillis()
                saveSessionLocked(latest)
                receivedBytes = computeReceivedBytes(latest)
                receivedCount = latest.receivedChunks.size
            }
        }

        val tid = resumableTimelineIds[uploadId]
        if (tid != null) {
            val tracker = receiveSpeedTrackers.getOrPut(uploadId) { SpeedTracker(receivedBytes) }
            val (bps, eta) = tracker.update(receivedBytes, sessionSnapshot.size)
            updateItem(tid) { it.copy(bytes = receivedBytes, speedBps = bps, etaSec = eta) }
        }

        return Pair(
            200,
            JSONObject()
                .put("ok", true)
                .put("chunk_index", chunkIndex)
                .put("received_bytes", receivedBytes)
                .put("received_count", receivedCount),
        )
    }

    internal fun handleUploadComplete(obj: JSONObject, sender: TrustedPeer): Pair<Int, JSONObject> {
        val uploadId = (obj.opt("upload_id") as? String)?.trim().orEmpty()
        if (!uploadId.matches(uploadIdPattern)) return Pair(400, errorJson("无效的 upload_id"))

        val sLock = sessionLocks.getOrPut(uploadId) { Any() }
        synchronized(sLock) {
            val session = synchronized(resumableLock) { loadSessionLocked(uploadId) }
                ?: return Pair(404, errorJson("上传会话不存在或已过期", "session_not_found"))
            if (session.senderDeviceId != sender.deviceId) {
                return Pair(403, errorJson("无权操作其他设备的上传会话"))
            }
            if (session.receivedChunks.size != session.totalChunks) {
                return Pair(400, errorJson("分块尚未全部上传（已收到 ${session.receivedChunks.size}/${session.totalChunks}）", "incomplete"))
            }
            for (i in 0 until session.totalChunks) {
                if (i !in session.receivedChunks) {
                    return Pair(400, errorJson("缺少分块 #$i", "incomplete"))
                }
            }
            val partFile = partFileFor(uploadId)
            if (!partFile.isFile || partFile.length() != session.size) {
                return Pair(422, errorJson("临时文件大小不匹配", "size_mismatch"))
            }

            val digest = try {
                val hash = MessageDigest.getInstance("SHA-256")
                partFile.inputStream().use { ins ->
                    val buf = ByteArray(128 * 1024)
                    while (true) {
                        val n = ins.read(buf)
                        if (n < 0) break
                        hash.update(buf, 0, n)
                    }
                }
                hash.digest().toHexStringLower()
            } catch (e: Exception) {
                return Pair(500, errorJson("校验文件失败"))
            }

            if (digest != session.sha256) {
                resumableTimelineIds[uploadId]?.let { failItem(it, "文件 SHA-256 校验失败") }
                synchronized(resumableLock) { deleteSessionFilesLocked(uploadId) }
                return Pair(422, errorJson("文件 SHA-256 校验失败", "sha256_mismatch"))
            }

            val published = try {
                fileStore.publishStagedFile(partFile, session.relPath, session.mime, session.conflict)
            } catch (e: Exception) {
                val msg = e.message ?: "无法保存接收文件"
                resumableTimelineIds[uploadId]?.let { failItem(it, msg) }
                return Pair(500, errorJson(msg))
            }

            val tid = resumableTimelineIds[uploadId]
            val finalId: Long
            if (tid != null) {
                finalId = tid
                updateItem(tid, persist = true) {
                    it.copy(
                        status = "done",
                        bytes = session.size,
                        total = session.size,
                        filename = published.saved.name,
                        savedUri = published.saved.uri,
                        savedPath = published.saved.path,
                        speedBps = 0L,
                        etaSec = 0L,
                        skipped = published.skipped,
                        error = "",
                    )
                }
            } else {
                val added = addItem(
                    TimelineItem(
                        id = 0, type = "file", direction = "received", peer = sender.deviceName,
                        peerId = sender.deviceId, filename = published.saved.name, total = session.size, bytes = session.size,
                        status = "done", savedUri = published.saved.uri, savedPath = published.saved.path,
                        skipped = published.skipped,
                    )
                )
                finalId = added.id
            }

            if (!appInForeground && !published.skipped) {
                LanDropService.notifyReceived(app, "LanDrop · ${sender.deviceName}", "已接收文件：${published.saved.name}")
            }

            synchronized(resumableLock) { deleteSessionFilesLocked(uploadId) }

            val entry = JSONObject()
                .put("id", finalId)
                .put("direction", "received")
                .put("filename", published.saved.name)
                .put("rel_path", session.relPath)
                .put("size", session.size)
                .put("size_text", formatSize(session.size))
                .put("peer", sender.deviceName)
                .put("speed_mbps", 0)
                .put("sha256", digest)
                .put("skipped", published.skipped)
                .put("status", "done")
            return Pair(
                200,
                JSONObject()
                    .put("ok", true)
                    .put("sha256", digest)
                    .put("skipped", published.skipped)
                    .put("entry", entry),
            )
        }
    }

    internal fun handleUploadCancel(obj: JSONObject, sender: TrustedPeer): Pair<Int, JSONObject> {
        val uploadId = (obj.opt("upload_id") as? String)?.trim().orEmpty()
        if (!uploadId.matches(uploadIdPattern)) return Pair(400, errorJson("无效的 upload_id"))

        val sLock = sessionLocks[uploadId] ?: resumableLock
        synchronized(sLock) {
            synchronized(resumableLock) {
                val session = loadSessionLocked(uploadId)
                if (session != null && session.senderDeviceId != sender.deviceId) {
                    return Pair(403, errorJson("无权取消其他设备的上传会话"))
                }
                val tid = resumableTimelineIds[uploadId]
                if (tid != null) {
                    updateItem(tid, persist = true) {
                        it.copy(status = "cancelled", error = "对方已取消发送", speedBps = 0L, etaSec = -1L)
                    }
                }
                deleteSessionFilesLocked(uploadId)
            }
        }
        return Pair(200, JSONObject().put("ok", true))
    }

    private fun errorJson(message: String, code: String? = null): JSONObject =
        JSONObject().put("ok", false).put("error", message).apply {
            if (!code.isNullOrBlank()) put("code", code)
        }
}
