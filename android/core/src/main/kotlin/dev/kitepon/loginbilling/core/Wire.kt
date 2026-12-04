package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import java.io.IOException
import java.net.HttpURLConnection
import java.net.MalformedURLException
import java.net.ProtocolException
import java.net.URI
import java.io.InputStream

/**
 * The message is the code. No token, subject, e-mail, name or key ever goes into an error.
 * [reason] (device side only): the provider's own numeric reason where the platform gives one (Google's 28444 "not registered for OAuth",
 * an Auth Tab result code), so a first run can be read from the error. A number only; never sent to the server, never logged by the library.
 * [detail]: why a browser sign-in failed, the provider's own plain error word (Apple's or Google's). Words only; nothing that identifies anyone.
 */
class LoginBillingException(val code: String, val status: Int = 0, val reason: Int? = null, val detail: String? = null) : Exception(code)

internal val wireJson = Json { ignoreUnknownKeys = true; explicitNulls = false }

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
 * The HTTP transport of the keyholes calls (contract 1.47). [baseUrl] must be https (http only for localhost, 127.0.0.1 and [::1]), else bad_request.
 * It never follows a redirect.
 */
class WireClient private constructor(baseUrl: String, private val timeoutMs: Int, private val transport: WireTransport?) {
    constructor(baseUrl: String, timeoutMs: Int = 15_000) : this(baseUrl, timeoutMs, null)
    constructor(baseUrl: String, transport: WireTransport) : this(baseUrl, 15_000, transport)

    private val base = baseUrl.trimEnd('/')
    private val baseOrigin = originOf(base)?.takeIf {
        val u = URI(base)
        u.scheme.lowercase() == "https" || (u.scheme.lowercase() == "http" && u.host.lowercase() in LOCAL_HOSTS)
    } ?: throw LoginBillingException("bad_request")

    init {
        if (transport != null && (!validHttps(base) || URI(base).rawQuery != null)) throw LoginBillingException("bad_request")
    }

    private fun validHttps(url: String): Boolean {
        if (originOf(url) != baseOrigin || !baseOrigin.startsWith("https://")) return false
        val uri = URI(url)
        return uri.rawUserInfo == null && uri.rawFragment == null
    }

    class HttpResult(val status: Int, val body: String)

    /** The base origin (scheme://host[:port]); contract 1.29 keeps it beside every record. */
    internal val origin: String get() = baseOrigin

    /** The URL of a wire path under the base (the keyholes routes of contract 1.47 sign the exact URL they send). */
    internal fun urlOf(path: String) = "$base/$path"

    /** [headers]: extra request headers (contract 1.47: the signed-request header). */
    suspend fun request(url: String, method: String = "GET", body: String? = null, headers: Map<String, String> = emptyMap()): HttpResult {
        return withContext(Dispatchers.IO) {
            if (transport != null) {
                if (!validHttps(url)) throw LoginBillingException("bad_request")
                val r = transport.request(url, method, body?.toByteArray(Charsets.UTF_8), headers)
                if (r.status in 300..399) throw LoginBillingException("bad_response", r.status)
                if (r.body.toByteArray(Charsets.UTF_8).size > MAX_BODY_BYTES) throw LoginBillingException("response_too_large", r.status)
                return@withContext r
            }
            // A direct call goes only to this client's own origin (the keyholes and team clients always give a URL under it).
            if (originOf(url) != baseOrigin) throw LoginBillingException("bad_request")
            var c: HttpURLConnection? = null
            try {
                c = (try { URI.create(url).toURL() } catch (_: IllegalArgumentException) { throw MalformedURLException() }).openConnection() as HttpURLConnection
                c.requestMethod = method
                c.instanceFollowRedirects = false
                c.connectTimeout = timeoutMs
                c.readTimeout = timeoutMs
                c.setRequestProperty("Accept", "application/json")
                headers.forEach { (k, v) -> c.setRequestProperty(k, v) }
                if (body != null) {
                    c.doOutput = true
                    c.setRequestProperty("Content-Type", "application/json")
                    c.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
                }
                val status = c.responseCode
                val text = (if (status >= 400) c.errorStream else c.inputStream)?.use { it.readCapped() }.orEmpty()
                HttpResult(status, text)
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

/** Sends one validated HTTPS request without changing its signed fields. Use platform TLS verification and do not follow redirects. */
fun interface WireTransport {
    suspend fun request(url: String, method: String, body: ByteArray?, headers: Map<String, String>): WireClient.HttpResult
}
