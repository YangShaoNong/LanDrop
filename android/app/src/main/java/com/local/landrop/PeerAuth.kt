package com.local.landrop

import android.content.SharedPreferences
import android.os.SystemClock
import org.json.JSONObject
import java.security.SecureRandom

internal val digestPattern = Regex("[0-9a-f]{64}")
internal val deviceIdPattern = Regex("[A-Za-z0-9_-]{1,128}")

internal fun signedRequest(serverFingerprint: String, clientId: String, nonce: String, method: String, path: String) =
    "LanDrop/2.2\n$serverFingerprint\n$clientId\n$nonce\n${method.uppercase()}\n${path.substringBefore('?')}"

/** Only user confirmation can insert an entry. Discovery never updates trust. */
internal class TrustStore(private val prefs: SharedPreferences) {
    private val prefix = "trusted_v22_"
    private val entries = mutableMapOf<String, TrustedPeer>()

    init {
        for ((key, value) in prefs.all) {
            if (!key.startsWith(prefix) || value !is String) continue
            val id = key.removePrefix(prefix)
            val obj = runCatching { JSONObject(value) }.getOrNull() ?: continue
            val fingerprint = obj.optString("fingerprint")
            if (id.matches(deviceIdPattern) && fingerprint.matches(digestPattern)) {
                entries[id] = TrustedPeer(id, obj.optString("name", id), fingerprint)
            }
        }
    }

    @Synchronized fun list() = entries.values.toList()
    @Synchronized fun find(id: String) = entries[id]

    @Synchronized fun add(peer: Peer): Boolean {
        val old = entries[peer.deviceId]
        if (old != null) return old.fingerprint == peer.fingerprint
        val record = JSONObject().put("name", peer.deviceName).put("fingerprint", peer.fingerprint)
        prefs.edit().putString(prefix + peer.deviceId, record.toString()).apply()
        entries[peer.deviceId] = TrustedPeer(peer.deviceId, peer.deviceName, peer.fingerprint)
        return true
    }

    @Synchronized fun revoke(id: String) {
        entries.remove(id)
        prefs.edit().remove(prefix + id).apply()
    }
}

/** Challenges belong to one listener lifetime. Removal and expiry checks are atomic. */
internal class Challenges {
    private val random = SecureRandom()
    private val issued = LinkedHashMap<String, Long>()

    @Synchronized fun issue(): String {
        val now = SystemClock.elapsedRealtime()
        while (issued.isNotEmpty()) {
            val first = issued.entries.first()
            if (issued.size < 512 && first.value > now) break
            issued.remove(first.key)
        }
        val nonce = ByteArray(32).also(random::nextBytes).toHexStringLower()
        issued[nonce] = now + 60_000L
        return nonce
    }

    @Synchronized fun consume(nonce: String): Boolean {
        val expires = issued.remove(nonce) ?: return false
        return SystemClock.elapsedRealtime() < expires
    }
}
