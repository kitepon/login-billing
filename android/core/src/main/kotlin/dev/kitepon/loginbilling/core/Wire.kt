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
private val DOTTED_QUAD = Regex("^(0|[1-9]\\d{0,2})\\.(0|[1-9]\\d{0,2})\\.(0|[1-9]\\d{0,2})\\.(0|[1-9]\\d{0,2})$")

private fun privateV4(a: Int, b: Int) = a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168) || (a == 169 && b == 254)

/** Contract 1.76 (11.8): plain http is for loopback and private-LAN hosts only. Reads the host text, never resolves a name. */
internal fun isLocalNetworkHost(rawHost: String): Boolean {
    val h = rawHost.lowercase().removePrefix("[").removeSuffix("]")
    if (h == "localhost" || h == "127.0.0.1" || h == "::1") return true
    if (':' in h) { // a literal: with a colon getByName never asks DNS
        val b = runCatching { java.net.InetAddress.getByName(h).address }.getOrNull() ?: return false
        val x = b.map { it.toInt() and 0xFF }
        return if (x.size == 4) privateV4(x[0], x[1]) else (x[0] and 0xFE) == 0xFC || (x[0] == 0xFE && (x[1] and 0xC0) == 0x80)
    }
    DOTTED_QUAD.matchEntire(h)?.let { m ->
        val x = m.groupValues.drop(1).map { it.toInt() }
        return x.all { it <= 255 } && privateV4(x[0], x[1])
    }
    return h.length > ".local".length && h.endsWith(".local")
}

/** Contract 11.8: the team routes carry secrets, so their plain http is for loopback only. */
internal fun isLoopbackHost(rawHost: String): Boolean = rawHost.lowercase().removePrefix("[").removeSuffix("]") in listOf("localhost", "127.0.0.1", "::1")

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
 * The HTTP transport of the keyholes calls (contract 1.47). [baseUrl] must be https, or http on a loopback or private-LAN host ([isLocalNetworkHost], contract 1.76), else bad_request; the same holds with a [WireTransport], whose every url must also have the base's scheme, host and port.
 * It never follows a redirect.
 */
class WireClient private constructor(baseUrl: String, private val timeoutMs: Int, private val transport: WireTransport?) {
    constructor(baseUrl: String, timeoutMs: Int = 15_000) : this(baseUrl, timeoutMs, null)
    constructor(baseUrl: String, transport: WireTransport) : this(baseUrl, 15_000, transport)

    /** The same wire with its socket timeouts no longer than [ms]. */
    internal fun atMost(ms: Int) = WireClient(base, minOf(timeoutMs, ms), transport)

    private val base = baseUrl.trimEnd('/')
    private val baseOrigin = originOf(base)?.takeIf {
        val u = URI(base)
        u.scheme.lowercase() == "https" || (u.scheme.lowercase() == "http" && isLocalNetworkHost(u.host.orEmpty()))
    } ?: throw LoginBillingException("bad_request")

    init {
        if (transport != null && (!validOrigin(base) || URI(base).rawQuery != null)) throw LoginBillingException("bad_request")
    }

    // The scheme, host and port must be the base's, which is https or private-LAN http (1.76 11.8); the same rule as the direct path.
    private fun validOrigin(url: String): Boolean {
        if (originOf(url) != baseOrigin) return false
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
                if (!validOrigin(url)) throw LoginBillingException("bad_request")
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
                throw LoginBillingException("request_failed")
            } finally {
                c?.disconnect()
            }
        }
    }
}

/** Sends one validated request (https, or http on a loopback or private-LAN host) without changing its signed fields. Use platform TLS verification and do not follow redirects. */
fun interface WireTransport {
    suspend fun request(url: String, method: String, body: ByteArray?, headers: Map<String, String>): WireClient.HttpResult
}
