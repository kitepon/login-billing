package dev.kitepon.loginbilling.core

import kotlinx.serialization.Serializable
import java.math.BigInteger
import java.net.URI
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import java.util.Locale

/** Contract 1.47 (docs/keyholes.md): the header of a signed request. */
const val KEYHOLE_HEADER = "Login-Billing-Key"

/**
 * The add statement a parent signs for a new device's key, as sent in `keys/accept` ([s]: the signer's signature of the add text, b64u r||s).
 * Keys and signatures are never printed.
 */
@Serializable
data class Add(val key: String, val role: String, val issued: Long, val signer: String, val s: String) {
    override fun toString() = "Add($role)"
}

/** What the keyholes routes answer for a key: the entry it is in and its role. */
@Serializable
data class KeyholeEntry(val entry: String, val role: String)

/** The device's own key: [pub] is the 65-byte uncompressed P-256 point (b64u); [sign] answers the b64u r||s of ECDSA P-256 with SHA-256 over the UTF-8 text. */
interface DeviceKey {
    fun pub(): String
    fun sign(text: String): String
}

/** A [DeviceKey] over a JCA private key (software, or one that never leaves the Android Keystore). */
class JcaDeviceKey(private val priv: PrivateKey, private val point: String) : DeviceKey {
    override fun pub() = point
    override fun sign(text: String) = Keyholes.sign(priv, text)
    override fun toString() = "DeviceKey"
}

/** The texts, encodings and ECDSA of docs/keyholes.md. Nothing here logs; a key, a signature and a nonce never go into an error. */
object Keyholes {
    private const val TAG = "lbk1"
    private const val MAX_APP_ID = 128

    // 1.48: the order of P-256 and its half; a signature is one text, so only s <= n/2 is made and taken.
    private val ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val HALF_ORDER = ORDER.shiftRight(1)

    internal val curve: ECParameterSpec by lazy {
        AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
    }

    fun b64u(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** Strict: only the canonical unpadded form decodes, anything else is null. */
    fun unb64u(text: String): ByteArray? =
        try { Base64.getUrlDecoder().decode(text).takeIf { b64u(it) == text } } catch (_: IllegalArgumentException) { null }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)

    /** The account of a key: lowercase hex SHA-256 of "provider:subject". */
    fun account(provider: String, subject: String): String = sha256("$provider:$subject".toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

    /** 1.48 K2: the QR's h: the token alone for a hello with no k, else the token, k and r joined by "|". */
    fun helloHash(t: String, k: String?, r: String?): String = b64u(sha256((if (k == null) t else "$t|$k|$r").toByteArray(Charsets.UTF_8)))

    /** 1.48 K1: the nonce of the pt in a reply that carries an add, naming the request and the signer's point; null when [signer] is not a canonical 65-byte point. */
    fun addNonce(id: String, signer: String): String? {
        val point = unb64u(signer)?.takeIf { it.size == 65 && it[0] == 4.toByte() } ?: return null
        return b64u(sha256("lbp2|$id|${b64u(sha256(point))}".toByteArray(Charsets.UTF_8)))
    }

    /** The app id is a string the product configures: 1 to 128 UTF-16 code units (String.length counts them), no newline. */
    fun checkAppId(appId: String) {
        if (appId.isEmpty() || appId.length > MAX_APP_ID || '\n' in appId) throw LoginBillingException("bad_request")
    }

    /** scheme://host[:port], lower case, no default port, no trailing slash; null for a URL that is not http(s) with a host. */
    fun origin(url: String): String? {
        val u = try { URI(url) } catch (_: java.net.URISyntaxException) { return null }
        val scheme = u.scheme?.lowercase(Locale.ROOT)?.takeIf { it == "https" || it == "http" } ?: return null
        val host = u.host?.lowercase(Locale.ROOT) ?: return null
        val port = u.port.takeIf { it != -1 && !(it == 443 && scheme == "https") && !(it == 80 && scheme == "http") }
        return if (port == null) "$scheme://$host" else "$scheme://$host:$port"
    }

    /** The path with its query exactly as sent, starting with "/"; null when [url] cannot be parsed. */
    fun pathOf(url: String): String? {
        val u = try { URI(url) } catch (_: java.net.URISyntaxException) { return null }
        return (u.rawPath?.takeIf { it.isNotEmpty() } ?: "/") + (u.rawQuery?.let { "?$it" } ?: "")
    }

    fun reqText(appId: String, pub: String, method: String, path: String, body: ByteArray, origin: String, t: Long, nonce: String): String {
        checkAppId(appId)
        return listOf(TAG, "req", appId, pub, method.uppercase(Locale.ROOT), path, b64u(sha256(body)), origin, t.toString(), nonce).joinToString("\n")
    }

    fun addText(appId: String, key: String, role: String, issued: Long, signer: String): String {
        checkAppId(appId)
        return listOf(TAG, "add", appId, key, role, issued.toString(), signer).joinToString("\n")
    }

    /** The header value: "v1 k=<pub> t=<ms> n=<nonce> s=<sig>". */
    fun headerValue(pub: String, t: Long, nonce: String, sig: String) = "v1 k=$pub t=$t n=$nonce s=$sig"

    /** A parent's signed add of [newKeyPub] with [role] ("parent" or "child"), issued by the parent's clock at [issuedMs]. */
    fun signAdd(appId: String, signerKey: DeviceKey, newKeyPub: String, role: String, issuedMs: Long): Add {
        if (role != "parent" && role != "child") throw LoginBillingException("bad_request")
        if (!isPoint(newKeyPub)) throw LoginBillingException("bad_request")
        val signer = signerKey.pub()
        return Add(newKeyPub, role, issuedMs, signer, signerKey.sign(addText(appId, newKeyPub, role, issuedMs, signer)))
    }

    /** True when [add]'s signature verifies under its own signer for its own fields. */
    fun verifyAdd(appId: String, add: Add): Boolean =
        (add.role == "parent" || add.role == "child") && verify(add.signer, addText(appId, add.key, add.role, add.issued, add.signer), add.s)

    /** A 65-byte uncompressed point that lies on P-256 (the same check the apple part's CryptoKit makes). */
    internal fun isPoint(pub: String): Boolean {
        val b = unb64u(pub)?.takeIf { it.size == 65 && it[0] == 4.toByte() } ?: return false
        val f = curve.curve.field as java.security.spec.ECFieldFp
        val p = f.p
        val x = BigInteger(1, b.copyOfRange(1, 33)); val y = BigInteger(1, b.copyOfRange(33, 65))
        if (x >= p || y >= p) return false
        return y.modPow(BigInteger.TWO, p) == x.modPow(BigInteger.valueOf(3), p).add(curve.curve.a.multiply(x)).add(curve.curve.b).mod(p)
    }

    /** True when [sig] (b64u r||s, 64 bytes, canonical text, low s) is [pub]'s ECDSA P-256 / SHA-256 signature of [text]. Any malformed input is false. */
    fun verify(pub: String, text: String, sig: String): Boolean {
        val point = unb64u(pub)?.takeIf { it.size == 65 && it[0] == 4.toByte() } ?: return false
        val rs = unb64u(sig)?.takeIf { it.size == 64 } ?: return false
        if (BigInteger(1, rs.copyOfRange(32, 64)) > HALF_ORDER) return false // 1.48: the high-s twin is no signature of ours
        return try {
            val w = ECPoint(BigInteger(1, point.copyOfRange(1, 33)), BigInteger(1, point.copyOfRange(33, 65)))
            val key = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(w, curve))
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(key)
                update(text.toByteArray(Charsets.UTF_8))
                verify(rsToDer(rs))
            }
        } catch (_: GeneralSecurityException) {
            false
        }
    }

    /** b64u r||s of [priv]'s signature of [text]. */
    fun sign(priv: PrivateKey, text: String): String = try {
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(priv)
            update(text.toByteArray(Charsets.UTF_8))
            sign()
        }
        b64u(derToRs(der))
    } catch (_: GeneralSecurityException) {
        throw LoginBillingException("key_store_unavailable")
    }

    /** The 65-byte uncompressed point of a public key, b64u. */
    fun pointOf(key: ECPublicKey): String = b64u(byteArrayOf(4) + fixed(key.w.affineX) + fixed(key.w.affineY))

    /** A new software P-256 key: its private part and its point. */
    fun newSoftwareKey(): Pair<PrivateKey, String> {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        return pair.private to pointOf(pair.public as ECPublicKey)
    }

    internal fun fixed(v: BigInteger): ByteArray {
        val raw = v.toByteArray()
        val out = ByteArray(32)
        val n = minOf(raw.size, 32)
        System.arraycopy(raw, raw.size - n, out, 32 - n, n)
        return out
    }

    private fun derInt(bytes32: ByteArray): ByteArray {
        var i = 0
        while (i < 31 && bytes32[i] == 0.toByte()) i++
        var v = bytes32.copyOfRange(i, 32)
        if (v[0] < 0) v = byteArrayOf(0) + v
        return byteArrayOf(2, v.size.toByte()) + v
    }

    internal fun rsToDer(rs: ByteArray): ByteArray {
        val r = derInt(rs.copyOfRange(0, 32))
        val s = derInt(rs.copyOfRange(32, 64))
        return byteArrayOf(0x30, (r.size + s.size).toByte()) + r + s
    }

    internal fun derToRs(der: ByteArray): ByteArray {
        var i = 0
        fun len(): Int {
            val b = der[i++].toInt() and 0xff
            if (b < 0x80) return b
            require(b == 0x81)
            return der[i++].toInt() and 0xff
        }
        require(der[i++] == 0x30.toByte())
        len()
        val out = ByteArray(64)
        for (part in 0..1) {
            require(der[i++] == 2.toByte())
            val n = len()
            var from = i
            var m = n
            while (m > 32 && der[from] == 0.toByte()) { from++; m-- }
            require(m <= 32)
            System.arraycopy(der, from, out, part * 32 + 32 - m, m)
            i += n
        }
        // 1.48: the one place a signature becomes r||s: a high s is replaced by n - s (a value that is no scalar, s >= n, is left as it is).
        val s = BigInteger(1, out.copyOfRange(32, 64))
        if (s > HALF_ORDER && s < ORDER) System.arraycopy(fixed(ORDER.subtract(s)), 0, out, 32, 32)
        return out
    }
}
