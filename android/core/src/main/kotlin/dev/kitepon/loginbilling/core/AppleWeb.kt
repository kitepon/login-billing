package dev.kitepon.loginbilling.core

import java.net.URI
import java.net.URLEncoder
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

private val APPLE_ERROR = Regex("[a-z_]{1,64}")

/**
 * The browser flow of Apple's documented web sign-in: response_type "code id_token", response_mode "fragment", no scope, [nonce] as given. The return page POSTs
 * id_token, state and error to this device's [LoopbackReturn]; state = its path token + "." + its port. The person's cancel is signin_cancelled, any other
 * error signin_failed (its code as the detail when it is a plain code), no id_token signin_failed, nothing in [timeout] return_not_received. Nothing of the return is logged or kept.
 */
fun appleWebTokens(web: AppleWeb, openBrowser: (String) -> Unit, timeout: Duration = Duration.ofMillis(WEB_LOGIN_MS), log: (String) -> Unit = {}, clock: java.time.Clock = java.time.Clock.systemUTC()): AppleTokenSource = AppleTokenSource { nonce ->
    LoopbackReturn().use { ret ->
        val u = URI(ret.address)
        fun enc(s: String) = URLEncoder.encode(s, Charsets.UTF_8).replace("+", "%20")
        val state = u.path.substringAfterLast('/') + "." + u.port
        openBrowser("https://appleid.apple.com/auth/authorize?client_id=${enc(web.servicesId)}&redirect_uri=${enc(web.returnUrl)}&response_type=code%20id_token&response_mode=fragment&state=${enc(state)}&nonce=${enc(nonce)}")
        val back = ret.await(timeout.toMillis(), state) ?: throw LoginBillingException("return_not_received")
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
