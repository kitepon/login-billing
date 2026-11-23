package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.REASON_PARAM
import dev.kitepon.loginbilling.core.WebReturn
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import java.net.URLDecoder

/**
 * The Android return of a web sign-in (contract 1.20): the Auth Tab hands the redirect to this app only (a verified https link or a scheme
 * only its session sees); where the browser has no Auth Tab, a Custom Tab and the verified App Link bring it to the product's activity, which
 * hands it over with AndroidLoginBilling.onWebReturn. Nothing else completes it, and nothing can be typed in.
 */
internal class AuthTabReturn(override val address: String) : WebReturn {
    private val answer = CompletableDeferred<Map<String, String>>()

    /** A returned address (or null for the person's cancel); anything that is not this login's return address is ignored. */
    fun complete(url: String?): Boolean {
        val params = if (url == null) mapOf("error" to "signin_cancelled") else returnParams(url, address) ?: return false
        return answer.complete(params)
    }

    /** No way to bring the return back on this device (a scheme return with no Auth Tab): the login ends at once. */
    fun notReceived(): Boolean = answer.complete(mapOf("error" to "return_not_received"))

    /** A platform failure that is not the person's cancel (an Auth Tab verification failure): signin_failed with the platform's number. */
    fun failed(reason: Int): Boolean = answer.complete(mapOf("error" to "signin_failed", REASON_PARAM to reason.toString()))

    override suspend fun await(timeoutMs: Long): Map<String, String>? = withTimeoutOrNull(timeoutMs) { answer.await() }

    override fun close() { answer.cancel() }
}

/** The query of [url] when it is the configured [address] (same scheme, host and path), else null. */
internal fun returnParams(url: String, address: String): Map<String, String>? {
    val base = url.substringBefore('#').substringBefore('?')
    if (base != address.substringBefore('?')) return null
    val q = url.substringBefore('#').substringAfter('?', "")
    // 1.34: a bad percent sequence is not a return of ours (and never a crash on the caller's thread).
    return try {
        q.split('&').filter { it.isNotEmpty() }.associate {
            URLDecoder.decode(it.substringBefore('='), Charsets.UTF_8) to URLDecoder.decode(it.substringAfter('=', ""), Charsets.UTF_8)
        }
    } catch (_: IllegalArgumentException) { null }
}

internal enum class WebLaunch { AUTH_TAB, CUSTOM_TAB, NONE }

/** How the web sign-in opens (t4v): the Auth Tab intent whenever its launcher is registered and the return can come back by it. */
internal fun webLaunch(launcherRegistered: Boolean, https: Boolean, authTabSupported: Boolean): WebLaunch = when {
    launcherRegistered && (https || authTabSupported) -> WebLaunch.AUTH_TAB
    https -> WebLaunch.CUSTOM_TAB
    else -> WebLaunch.NONE
}

/** The Auth Tab's answer: OK with the redirect, CANCELED (the tab was closed, also the Custom Tab it fell back to) ends the login at once. */
internal fun authTabResult(ret: AuthTabReturn, resultCode: Int, uri: String?) {
    when (resultCode) {
        AUTH_TAB_OK -> ret.complete(uri)
        AUTH_TAB_CANCELED -> ret.complete(null)
        else -> ret.failed(resultCode)
    }
}

// androidx.browser.auth.AuthTabIntent.RESULT_OK / RESULT_CANCELED (Activity.RESULT_OK = -1, RESULT_CANCELED = 0); kept here so the mapping is testable on the JVM.
internal const val AUTH_TAB_OK = -1
internal const val AUTH_TAB_CANCELED = 0
