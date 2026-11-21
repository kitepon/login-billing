package dev.kitepon.loginbilling.core

/** [secret] is the 16 Crockford characters of a checked handoff (contract 1.17); never printed. */
sealed interface HandoffTarget { val secret: String? }
data class SlotId(val id: String, override val secret: String? = null) : HandoffTarget {
    override fun toString() = "SlotId($id)"
}
data class ShortCode(val code: String, override val secret: String? = null) : HandoffTarget {
    override fun toString() = "ShortCode($code)"
}

object Handoff {
    // The product may wrap the payload in its own link, so the payload is searched for, not matched whole.
    private val qr = Regex("lbq1:([A-Za-z0-9_-]{22})(?![A-Za-z0-9_-])")
    private val checkedQr = Regex("lbq2:([A-Za-z0-9_-]{22})\\.([0-9A-HJKMNP-TV-Z]{16})(?![A-Za-z0-9_-])")
    private val code = Regex("[0-9A-HJKMNP-TV-Z]{8}") // Crockford base32: no I, L, O, U
    private val typed = Regex("[0-9A-HJKMNP-TV-Z]{24}") // the 8-character code and the 16-character secret

    /** Upper case, no "-" or spaces, and the look-alikes read as Crockford does (I, L as 1; O as 0). */
    fun normalizeShortCode(input: String) = input.uppercase().filter { it != '-' && !it.isWhitespace() }
        .map { when (it) { 'I', 'L' -> '1'; 'O' -> '0'; else -> it } }.joinToString("")

    /** True when a scanned code is one of ours ("lbq1:" or "lbq2:" payload, possibly inside the product's link); other codes are ignored. */
    fun isQr(raw: String?) = raw != null && (qr.containsMatchIn(raw) || checkedQr.containsMatchIn(raw))

    /** A scanned payload or a typed short code (8 characters, or 24 with the handoff secret). Anything else is refused here so it does not cost a wrong-code try on the server. */
    fun parse(input: String): HandoffTarget {
        checkedQr.find(input)?.let { return SlotId(it.groupValues[1], it.groupValues[2]) }
        qr.find(input)?.let { return SlotId(it.groupValues[1]) }
        val normalized = normalizeShortCode(input)
        if (code.matches(normalized)) return ShortCode(normalized)
        if (typed.matches(normalized)) return ShortCode(normalized.take(8), normalized.drop(8))
        throw LoginBillingException("bad_request")
    }
}
