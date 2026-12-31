package com.local.landrop

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.net.Socket
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Date
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager
import javax.security.auth.x500.X500Principal

class SecureLink(context: Context) {
    private val alias = "${context.packageName}.identity.v1"
    private val identity = loadIdentity(alias)
    private val leaf = identity.certificate as X509Certificate
    val fingerprint: String = digest(leaf.encoded)
    val certificate: String = Base64.encodeToString(leaf.encoded, Base64.NO_WRAP)

    // Give Conscrypt the actual Keystore key handle, never a copy or a default alias.
    private inner class ServerKeys : X509ExtendedKeyManager() {
        override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?) =
            if (keyType == "EC") arrayOf(alias) else null

        override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?) =
            getServerAliases(keyType, issuers)?.firstOrNull()

        override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?) =
            getServerAliases(keyType, issuers)?.firstOrNull()

        override fun getPrivateKey(name: String?): PrivateKey? = if (name == alias) identity.privateKey else null
        override fun getCertificateChain(name: String?) = if (name == alias) arrayOf(leaf) else null
        override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null
        override fun chooseClientAlias(types: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?): String? = null
    }

    fun serverSocket(): SSLServerSocket {
        val tls = SSLContext.getInstance(TLS)
        tls.init(arrayOf(ServerKeys()), null, null)
        return (tls.serverSocketFactory.createServerSocket() as SSLServerSocket).apply {
            enabledProtocols = arrayOf(TLS)
            needClientAuth = false
            wantClientAuth = false
        }
    }

    /** A null pin is for anonymous discovery/info only. Never send credentials in that mode. */
    fun configure(conn: HttpsURLConnection, expected: String?) {
        val trust = object : X509TrustManager {
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) {
                throw CertificateException("Unexpected client certificate")
            }
            override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
                val peer = chain.firstOrNull() ?: throw CertificateException("Missing peer certificate")
                if (expected != null && digest(peer.encoded) != expected) {
                    throw CertificateException("Peer fingerprint mismatch")
                }
            }
        }
        // A fresh context and factory isolate connections and resumed sessions between pins.
        val tls = SSLContext.getInstance(TLS)
        tls.init(emptyArray(), arrayOf(trust), null)
        conn.instanceFollowRedirects = false
        conn.useCaches = false
        conn.sslSocketFactory = tls.socketFactory
        // LAN addresses can change. Authenticate the session by leaf, not by DNS name.
        conn.setHostnameVerifier { _, session ->
            session.protocol == TLS && session.peerCertificates.firstOrNull()?.let {
                expected == null || digest(it.encoded) == expected
            } == true
        }
    }

    fun sign(challenge: String): String {
        val signer = Signature.getInstance(SIGNATURE)
        signer.initSign(identity.privateKey)
        signer.update(ascii(challenge))
        return Base64.encodeToString(signer.sign(), Base64.NO_WRAP)
    }

    fun verify(certificate: String, expectedFingerprint: String, challenge: String, signature: String): Boolean {
        return try {
            val der = Base64.decode(certificate, Base64.NO_WRAP)
            if (digest(der) != expectedFingerprint) return false
            val peer = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
            if (!peer.encoded.contentEquals(der)) return false
            val key = peer.publicKey as? ECPublicKey ?: return false
            val p256 = (leaf.publicKey as ECPublicKey).params
            if (key.params.curve != p256.curve || key.params.generator != p256.generator ||
                key.params.order != p256.order || key.params.cofactor != p256.cofactor) return false
            val verifier = Signature.getInstance(SIGNATURE)
            verifier.initVerify(key)
            verifier.update(ascii(challenge))
            verifier.verify(Base64.decode(signature, Base64.NO_WRAP))
        } catch (_: Exception) {
            false
        }
    }

    private companion object {
        const val TLS = "TLSv1.3"
        const val SIGNATURE = "SHA256withECDSA"
        const val STORE = "AndroidKeyStore"

        fun digest(der: ByteArray) = MessageDigest.getInstance("SHA-256").digest(der).toHexStringLower()

        fun ascii(challenge: String): ByteArray {
            require(challenge.all { it.code < 128 })
            return challenge.toByteArray(Charsets.US_ASCII)
        }

        @Synchronized
        fun loadIdentity(alias: String): KeyStore.PrivateKeyEntry {
            val store = KeyStore.getInstance(STORE).apply { load(null) }
            if (!store.containsAlias(alias)) {
                val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    // Conscrypt may sign an already-hashed TLS transcript with NONEwithECDSA.
                    .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_NONE)
                    .setCertificateSubject(X500Principal("CN=LanDrop"))
                    .setCertificateNotBefore(Date(0))
                    .setCertificateNotAfter(Date(4_102_444_800_000L))
                    .build()
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).apply {
                    initialize(spec)
                    generateKeyPair()
                }
            }
            return store.getEntry(alias, null) as KeyStore.PrivateKeyEntry
        }
    }
}
