package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import java.io.IOException
import java.net.HttpURLConnection
import java.net.MalformedURLException
import java.net.ProtocolException
import java.net.URI
import java.io.InputStream

const val RENEWED_PASS_HEADER = "Login-Billing-Pass"

/**
 * The message is the code. No token, pass, subject, e-mail, name or purchase token ever goes into an error.
 * [reason] (device side only): the provider's own numeric reason where the platform gives one (Google's 28444 "not registered for OAuth",
 * an Auth Tab result code), so a first run can be read from the error. A number only; never sent to the server, never logged by the library.
 */
/*
 * [detail] (the web way, 1.21): why a web sign-in failed, from the server's fixed list (provider_denied, exchange_failed:<OAuth code>,
 * token_invalid:<check>, internal). Words only; nothing that identifies anyone.
 */
class LoginBillingException(val code: String, val status: Int = 0, val reason: Int? = null, val detail: String? = null) : Exception(code)

internal val wireJson = Json { ignoreUnknownKeys = true; explicitNulls = false }

/** Wire shapes of docs/wire-v1.md. */
@Serializable
data class Receipt(val store: String, val productId: String? = null, val transactionId: String? = null, val purchaseToken: String? = null) {
    // The token must not reach a log through toString.
    override fun toString() = "Receipt($store)"
}

@Serializable
data class Entitlement(val productId: String, val kind: String, val store: String, val expiresAt: String? = null)

@Serializable
data class Credited(val purchaseId: String, val productId: String, val quantity: Int)

/** The server's verdict on one receipt (docs/wire-v1.md receiptResults). The caller finishes only ATTACHED ones; the server acknowledges and consumes. */
/** The server's word on one receipt (docs/wire-v1.md). ENDED (contract 1.13): the store stated the purchase is over for everybody. */
enum class ReceiptOutcome {
    ATTACHED, OTHER_ACCOUNT, INVALID, STORE_UNREACHABLE, ENDED;

    companion object {
        // An unknown word is treated like an unreachable store: kept, and sent again later.
        fun fromWire(word: String) = entries.firstOrNull { it.name.lowercase() == word } ?: STORE_UNREACHABLE
    }
}

/** [receiptResults]: one per receipt sent, in the order sent. */
data class SignInResult(val k: String, val purchaseMark: String, val entitlements: List<Entitlement>, val credited: List<Credited>, val receiptResults: List<ReceiptOutcome>) {
    // K and the mark (equal to K) are never printed (contract 1.14).
    override fun toString() = "SignInResult(entitlements=$entitlements, credited=$credited, receiptResults=$receiptResults)"
}
data class ReceiptResult(val entitlements: List<Entitlement>, val credited: List<Credited>, val receiptResults: List<ReceiptOutcome>)

internal const val MAX_BODY_BYTES = 64 * 1024
private val LOCAL_HOSTS = setOf("localhost", "127.0.0.1", "[::1]")

/** scheme://host:port with the default port filled in, or null when [url] has no usable host. */
internal fun originOf(url: String): String? {
    val u = try { URI(url) } catch (_: java.net.URISyntaxException) { return null }
    val scheme = u.scheme?.lowercase() ?: return null
    val host = u.host?.lowercase() ?: return null
    val port = if (u.port != -1) u.port else if (scheme == "https") 443 else 80
    return "$scheme://$host:$port"
}

/** Only a lower-case code word is passed on; any other body text is dropped. */
internal fun errorCodeOf(body: String): String {
    val code = try { wireJson.parseToJsonElement(body).let { (it as? JsonObject)?.get("error")?.jsonPrimitive?.contentOrNull } } catch (_: IllegalArgumentException) { null }
    // Home wire codes are UPPER_CASE (docs/home-wire-v1.md).
    return if (code != null && Regex("[A-Za-z_]{1,32}").matches(code)) code else "internal"
}

private fun InputStream.readCapped(): String {
    val out = java.io.ByteArrayOutputStream()
    val buf = ByteArray(8192)
    while (true) {
        val n = read(buf)
        if (n < 0) break
        if (out.size() + n > MAX_BODY_BYTES) throw LoginBillingException("response_too_large")
        out.write(buf, 0, n)
    }
    return String(out.toByteArray(), Charsets.UTF_8)
}

/**
 * One POST JSON call per wire path under [baseUrl] (for example "https://app.example/auth/v1").
 * [baseUrl] must be https (http only for localhost, 127.0.0.1 and [::1]), else bad_request. The pass goes only to the base origin.
 * [plainHttp]: http to any host too, for a user's own home server inside a home network (selfhosted-form.md section 7, a stated limit).
 */
class WireClient(baseUrl: String, private val timeoutMs: Int = 15_000, plainHttp: Boolean = false) {
    private val base = baseUrl.trimEnd('/')
    private val baseOrigin = originOf(base)?.takeIf {
        val u = URI(base)
        u.scheme.lowercase() == "https" || u.host.lowercase() in LOCAL_HOSTS || (plainHttp && u.scheme.lowercase() == "http")
    } ?: throw LoginBillingException("bad_request")

    class Reply<T>(val value: T, val renewedPass: String?)
    class HttpResult(val status: Int, val body: String, val renewedPass: String?)

    suspend fun <T> call(path: String, body: JsonElement, serializer: DeserializationStrategy<T>, pass: String? = null): Reply<T> {
        val r = request("$base/$path", "POST", wireJson.encodeToString(JsonElement.serializer(), body), pass)
        if (r.status !in 200..299) throw LoginBillingException(errorCodeOf(r.body), r.status)
        val value = try { wireJson.decodeFromString(serializer, r.body) } catch (_: IllegalArgumentException) { throw LoginBillingException("internal", r.status) }
        return Reply(value, r.renewedPass)
    }

    /**
     * Any URL (the product's own routes too). With a [pass] the URL must have the base origin, else bad_request and nothing is sent.
     * Never follows a redirect: the Bearer pass must not leave for another place.
     */
    /** The base origin (scheme://host[:port]); contract 1.29 keeps it beside every record. */
    internal val origin: String get() = baseOrigin

    /** True only for a URL of the base origin (the pass may go there). */
    fun isBaseOrigin(url: String): Boolean = baseOrigin != null && originOf(url) == baseOrigin

    /** The URL of a wire path under the base (the keyholes routes of contract 1.47 sign the exact URL they send). */
    internal fun urlOf(path: String) = "$base/$path"

    /** [headers]: extra request headers (contract 1.47: the signed-request header). */
    suspend fun request(url: String, method: String = "GET", body: String? = null, pass: String? = null, contentType: String = "application/json", headers: Map<String, String> = emptyMap()): HttpResult {
        if (pass != null && originOf(url) != baseOrigin) throw LoginBillingException("bad_request")
        return withContext(Dispatchers.IO) {
            var c: HttpURLConnection? = null
            try {
                c = (try { URI.create(url).toURL() } catch (_: IllegalArgumentException) { throw MalformedURLException() }).openConnection() as HttpURLConnection
                c.requestMethod = method
                c.instanceFollowRedirects = false
                c.connectTimeout = timeoutMs
                c.readTimeout = timeoutMs
                c.setRequestProperty("Accept", "application/json")
                if (pass != null) c.setRequestProperty("Authorization", "Bearer $pass")
                headers.forEach { (k, v) -> c.setRequestProperty(k, v) }
                if (body != null) {
                    c.doOutput = true
                    c.setRequestProperty("Content-Type", contentType)
                    c.outputStream.use { it.write(body.toByteArray()) }
                }
                val status = c.responseCode
                val text = (if (status >= 400) c.errorStream else c.inputStream)?.use { it.readCapped() }.orEmpty()
                HttpResult(status, text, c.getHeaderField(RENEWED_PASS_HEADER))
            } catch (_: MalformedURLException) {
                throw LoginBillingException("bad_request")
            } catch (_: ProtocolException) {
                throw LoginBillingException("bad_request")
            } catch (_: IOException) {
                // The IOException text can name the host; only the code is kept.
                throw LoginBillingException("unreachable")
            } finally {
                c?.disconnect()
            }
        }
    }
}
