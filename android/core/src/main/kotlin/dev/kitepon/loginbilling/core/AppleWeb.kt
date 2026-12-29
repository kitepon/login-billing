package dev.kitepon.loginbilling.core

import java.net.URI
import java.net.URLEncoder
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.selects.select
import java.time.Duration

/**
 * Apple's web sign-in for a device that is not Apple's (contract 1.46): [servicesId] is the product's Services ID (it must be among the config's
 * audiences) and [returnUrl] the https address registered on it, where the library's static return page runs.
 */
class AppleWeb(val servicesId: String, val returnUrl: String) {
    init {
        val u = runCatching { URI(returnUrl) }.getOrNull()
        require(u != null && u.scheme.equals("https", true) && !u.host.isNullOrEmpty()) { "returnUrl must be an https address" }
    }
}

/** Makes an Apple identity token for [nonce] (the browser and a loopback address on desktops and Android). */
fun interface AppleTokenSource { suspend fun token(nonce: String): String }

/** 1.76: how a Chrome Auth Tab ended. [Returned.fragment] is the result URL's fragment (Apple's fields), unread; [Unavailable]: no Auth Tab, known before anything opened (the Custom Tab flow runs); [Failed]: Chrome ended the opened tab with a failure code (verification failed or timed out), the sign-in ends. */
sealed interface AuthTabResult {
    class Returned(val fragment: String?) : AuthTabResult
    object Cancelled : AuthTabResult
    object Unavailable : AuthTabResult
    class Failed(val code: Int) : AuthTabResult
}

/** 1.76: opens [url] in an Auth Tab that ends at https [host][path] and answers when it ends. */
fun interface AuthTabOpener { suspend fun open(url: String, host: String, path: String): AuthTabResult }

private val APPLE_ERROR = Regex("[a-z_]{1,64}")

/**
 * The browser flow of Apple's documented web sign-in: response_type "code id_token", response_mode "fragment", no scope, [nonce] as given. The return page POSTs
 * id_token, state and error to this device's [LoopbackReturn]; state = its path token + "." + its port. The person's cancel is signin_cancelled, any other
 * error signin_failed (its code as the detail when it is a plain code), no id_token signin_failed, nothing in [timeout] return_not_received. Nothing of the return is logged or kept.
 * 1.76: with [authTab] the authorize URL opens in an Auth Tab and its result URL's fragment is the return (the same state check as the POST; another state is return_not_received,
 * the person closing the tab is signin_cancelled); the loopback return keeps listening beside it, and where the Auth Tab is [AuthTabResult.Unavailable] (before it opened) the URL opens through [openBrowser] as before; [AuthTabResult.Failed] is return_not_received at once, with the code as the exception's reason and the only thing logged.
 */
fun appleWebTokens(web: AppleWeb, openBrowser: (String) -> Unit, timeout: Duration = Duration.ofMillis(WEB_LOGIN_MS), log: (String) -> Unit = {}, clock: java.time.Clock = java.time.Clock.systemUTC(), authTab: AuthTabOpener? = null): AppleTokenSource = AppleTokenSource { nonce ->
    LoopbackReturn().use { ret ->
        val u = URI(ret.address)
        fun enc(s: String) = URLEncoder.encode(s, Charsets.UTF_8).replace("+", "%20")
        val state = u.path.substringAfterLast('/') + "." + u.port
        val url = "https://appleid.apple.com/auth/authorize?client_id=${enc(web.servicesId)}&redirect_uri=${enc(web.returnUrl)}&response_type=code%20id_token&response_mode=fragment&state=${enc(state)}&nonce=${enc(nonce)}"
        val back = coroutineScope {
            val loop = async { ret.await(timeout.toMillis(), state) }
            if (authTab == null) { openBrowser(url); return@coroutineScope loop.await() }
            // The Auth Tab and the loopback return race; the loopback ends the wait at its timeout, and the one that loses is cancelled.
            val tab = async<Map<String, String>?> {
                val r = URI(web.returnUrl)
                when (val ended = authTab.open(url, r.host, r.path.ifEmpty { "/" })) {
                    is AuthTabResult.Returned -> ended.fragment?.let { LoopbackReturn.parseQuery(it) }?.takeIf { it["state"] == state } ?: throw LoginBillingException("return_not_received")
                    AuthTabResult.Cancelled -> throw LoginBillingException("signin_cancelled")
                    AuthTabResult.Unavailable -> { openBrowser(url); null }
                    is AuthTabResult.Failed -> { log("login-billing apple auth tab failed code=" + ended.code); throw LoginBillingException("return_not_received", reason = ended.code) }
                }
            }
            try {
                select<Map<String, String>?> {
                    loop.onAwait { it }
                    tab.onAwait { it ?: loop.await() }
                }
            } finally {
                // Closing the socket ends its accept at once; cancelling alone is noticed only when the accept times out (up to 1 s).
                loop.cancel(); tab.cancel(); ret.close()
            }
        } ?: throw LoginBillingException("return_not_received")
        log(appleReturnLine(clock.instant(), back))
        back["error"]?.takeIf { it.isNotEmpty() }?.let { e ->
            if (e == "user_cancelled_authorize") throw LoginBillingException("signin_cancelled")
            throw LoginBillingException("signin_failed", detail = e.takeIf(APPLE_ERROR::matches))
        }
        back["id_token"]?.takeIf { it.isNotEmpty() } ?: throw LoginBillingException("signin_failed")
    }
}

/** 1.46: the one line the app's own log gets for an Apple return on this device: the time, which fields arrived, Apple's error code. Never the token, the code or a subject. */
fun appleReturnLine(at: java.time.Instant, back: Map<String, String>): String {
    val fields = listOf("id_token", "state", "error").filter { !back[it].isNullOrEmpty() }
    val error = back["error"]?.takeIf { it.isNotEmpty() }?.let { if (APPLE_ERROR.matches(it)) it else "other" }
    return "login-billing apple return " + at + " fields=" + fields.joinToString(",").ifEmpty { "none" } + (error?.let { " error=$it" } ?: "")
}
