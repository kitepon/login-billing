package dev.kitepon.loginbilling.core

import java.util.Base64

/** base64url helpers shared by the local form, the keyholes and the device keys. */
internal object Binding {
    private val b64uText = Regex("[A-Za-z0-9_-]*")

    fun b64u(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** Null for anything that is not base64url text. */
    fun fromB64u(text: String?): ByteArray? {
        if (text == null || !b64uText.matches(text)) return null
        return try { Base64.getUrlDecoder().decode(text) } catch (_: IllegalArgumentException) { null }
    }
}
