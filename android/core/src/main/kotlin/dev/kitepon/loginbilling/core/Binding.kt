package dev.kitepon.loginbilling.core

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Handoff payload check (contract 1.17; docs/wire-v1.md "Handoff payloads"): HMAC-SHA-256 end to end between the two devices.
 * The secret never goes to the server and never into a message, toString or log.
 */
internal object Binding {
    const val MAX_PAYLOAD = 1024
    const val SECRET_BYTES = 10
    const val SECRET_CHARS = 16
    const val CHECKED_WAIT_NS = 5L * 60 * 1_000_000_000

    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private val random = SecureRandom()
    private val prefix = "lbh1".toByteArray(Charsets.US_ASCII)
    private val b64uText = Regex("[A-Za-z0-9_-]*")

    fun newSecret() = ByteArray(SECRET_BYTES).also(random::nextBytes)

    /** 10 bytes as 16 Crockford base32 characters (big-endian, 5 bits each). */
    fun crockford(secret: ByteArray): String {
        val out = StringBuilder()
        var buf = 0
        var bits = 0
        for (b in secret) {
            buf = (buf shl 8) or (b.toInt() and 0xff)
            bits += 8
            while (bits >= 5) { out.append(ALPHABET[(buf shr (bits - 5)) and 31]); bits -= 5 }
            buf = buf and ((1 shl bits) - 1)
        }
        return out.toString()
    }

    /** The 16 normalized Crockford characters back to 10 bytes; anything else is bad_request. */
    fun decodeCrockford(text: String): ByteArray {
        if (text.length != SECRET_CHARS) throw LoginBillingException("bad_request")
        val out = ByteArray(SECRET_BYTES)
        var buf = 0
        var bits = 0
        var n = 0
        for (c in text) {
            val v = ALPHABET.indexOf(c)
            if (v < 0) throw LoginBillingException("bad_request")
            buf = (buf shl 5) or v
            bits += 5
            if (bits >= 8) { out[n++] = ((buf shr (bits - 8)) and 0xff).toByte(); bits -= 8; buf = buf and ((1 shl bits) - 1) }
        }
        return out
    }

    /** The typed form: the server's code, a space, the secret in 4 groups of 4. */
    fun typedForm(serverCode: String, secret: ByteArray) = serverCode + " " + crockford(secret).chunked(4).joinToString("-")

    fun b64u(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** Null for anything that is not base64url text. */
    fun fromB64u(text: String?): ByteArray? {
        if (text == null || !b64uText.matches(text)) return null
        return try { Base64.getUrlDecoder().decode(text) } catch (_: IllegalArgumentException) { null }
    }

    /** "lbh1" || 0x01 || payloadS (no slot id: the starter learns it only from the start answer). */
    fun starterInput(payloadS: ByteArray) = prefix + byteArrayOf(1) + payloadS

    /** "lbh1" || 0x02 || u8(len slotId) || slotId || u16be(len payloadS) || payloadS || payloadA. A slot id that cannot be counted in one byte fails the binding. */
    fun approverInput(slotId: String, payloadS: ByteArray, payloadA: ByteArray): ByteArray {
        val slot = slotId.toByteArray(Charsets.UTF_8)
        if (slot.size > 255 || payloadS.size > MAX_PAYLOAD) throw LoginBillingException("binding_failed")
        return prefix + byteArrayOf(2, slot.size.toByte()) + slot + byteArrayOf((payloadS.size shr 8).toByte(), (payloadS.size and 255).toByte()) + payloadS + payloadA
    }

    fun tag(secret: ByteArray, input: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(secret, "HmacSHA256")) }.doFinal(input)

    /** Constant time. A missing or malformed tag is false. */
    fun verify(secret: ByteArray, input: ByteArray, tagText: String?): Boolean {
        val given = fromB64u(tagText)?.takeIf { it.size == 32 } ?: return false
        return MessageDigest.isEqual(tag(secret, input), given)
    }

    /** The starter's payload when its tag checks, else null. */
    fun starterPayload(secret: ByteArray, payload: String?, tag: String?): ByteArray? {
        val p = fromB64u(payload)?.takeIf { it.size <= MAX_PAYLOAD } ?: return null
        return p.takeIf { verify(secret, starterInput(it), tag) }
    }

    /** The approver's payload when its tag checks (computed with the slot id and the starter's payload this part knows), else null. */
    fun approverPayload(secret: ByteArray, slotId: String, payloadS: ByteArray, payload: String?, tag: String?): ByteArray? {
        val p = fromB64u(payload) ?: return null
        return p.takeIf { verify(secret, approverInput(slotId, payloadS, it), tag) }
    }
}
