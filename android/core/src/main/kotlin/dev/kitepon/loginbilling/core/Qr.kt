package dev.kitepon.loginbilling.core

sealed interface HandoffTarget
data class SlotId(val id: String) : HandoffTarget
data class ShortCode(val code: String) : HandoffTarget

object Handoff {
    // The product may wrap the payload in its own link, so the payload is searched for, not matched whole.
    private val qr = Regex("lbq1:([A-Za-z0-9_-]{22})(?![A-Za-z0-9_-])")
    private val code = Regex("[0-9A-Z]{8}")

    fun normalizeShortCode(input: String) = input.uppercase().filter { it != '-' && !it.isWhitespace() }

    /** A scanned payload or a typed short code. Anything else is refused here so it does not cost a wrong-code try on the server. */
    fun parse(input: String): HandoffTarget {
        qr.find(input)?.let { return SlotId(it.groupValues[1]) }
        val normalized = normalizeShortCode(input)
        if (code.matches(normalized)) return ShortCode(normalized)
        throw LoginBillingException("bad_request")
    }
}
