package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.time.Duration

/**
 * Google's flow for desktop apps (contract section 10 "Sign-in", 1.37; 0.21.2, as the .NET desktop part): [clientId] is the product's Desktop-type client
 * (it must be among the config's audiences, or the token check refuses it), [clientSecret] the Desktop client's secret when the product has one
 * (Google answers a Desktop client without it "client_secret is missing."). The secret is configuration, never logged.
 */
class GoogleDesktop(val clientId: String, val clientSecret: String? = null) {
    override fun toString() = "GoogleDesktop"
}

/** A form POST to Google's token endpoint: the status and the body. */
fun interface TokenPost { fun post(url: String, form: String): Pair<Int, String> }

private const val GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
private const val GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
private val OAUTH_ERROR = Regex("[a-z_]{1,40}")

private val httpsTokenPost = TokenPost { url, form ->
    val c = URL(url).openConnection() as HttpURLConnection
    try {
        c.connectTimeout = 10_000; c.readTimeout = 10_000; c.instanceFollowRedirects = false
        c.requestMethod = "POST"; c.doOutput = true
        c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
        c.outputStream.use { it.write(form.toByteArray(Charsets.UTF_8)) }
        val status = c.responseCode
        val body = (if (status in 200..299) c.inputStream else c.errorStream)?.use { it.readNBytes(256 * 1024).toString(Charsets.UTF_8) } ?: ""
        status to body
    } catch (_: IOException) {
        throw LoginBillingException("unreachable")
    } finally { c.disconnect() }
}

/**
 * The browser, a [LoopbackReturn] on 127.0.0.1, PKCE S256, scope openid and [nonce] as given (bound to the request id by the local form), then the code exchange.
 * The return counts only with its own random state (GET and POST alike, 1.48); access_denied is signin_cancelled, any other error signin_failed, no code or no
 * id_token signin_failed (Google's error word as the detail), nothing in [timeout] return_not_received, Google not reached unreachable. The local form then checks
 * the token as its own (signature, issuer, audience, expiry, nonce). Nothing of the return, the code or the token is logged or kept here.
 */
fun googleDesktopTokens(google: GoogleDesktop, openBrowser: (String) -> Unit, timeout: Duration = Duration.ofMillis(WEB_LOGIN_MS), http: TokenPost = httpsTokenPost): GoogleTokenSource = GoogleTokenSource { nonce ->
    fun enc(s: String) = URLEncoder.encode(s, Charsets.UTF_8).replace("+", "%20")
    fun form(vararg p: Pair<String, String?>) = p.filter { it.second != null }.joinToString("&") { enc(it.first) + "=" + enc(it.second!!) }
    val verifier = Binding.b64u(randomBytes(32))
    val state = Binding.b64u(randomBytes(16))
    val challenge = Binding.b64u(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
    LoopbackReturn().use { ret ->
        openBrowser(GOOGLE_AUTH_URL + "?" + form("client_id" to google.clientId, "redirect_uri" to ret.address, "response_type" to "code", "scope" to "openid",
            "state" to state, "nonce" to nonce, "code_challenge" to challenge, "code_challenge_method" to "S256"))
        val back = ret.await(timeout.toMillis(), state) ?: throw LoginBillingException("return_not_received")
        back["error"]?.takeIf { it.isNotEmpty() }?.let { throw LoginBillingException(if (it == "access_denied") "signin_cancelled" else "signin_failed") }
        val code = back["code"]?.takeIf { it.isNotEmpty() } ?: throw LoginBillingException("signin_failed")
        val (status, text) = withContext(Dispatchers.IO) {
            http.post(GOOGLE_TOKEN_URL, form("code" to code, "code_verifier" to verifier, "client_id" to google.clientId, "redirect_uri" to ret.address,
                "grant_type" to "authorization_code", "client_secret" to google.clientSecret))
        }
        val answer = try { kotlinx.serialization.json.Json.parseToJsonElement(text) as? JsonObject } catch (_: Exception) { null }
        fun JsonObject.str(k: String) = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
        if (status !in 200..299) throw LoginBillingException("signin_failed", detail = answer?.str("error")?.takeIf(OAUTH_ERROR::matches))
        answer?.str("id_token")?.takeIf { it.isNotEmpty() } ?: throw LoginBillingException("signin_failed")
    }
}
