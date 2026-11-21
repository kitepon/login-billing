package dev.kitepon.loginbilling.core

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.net.URI
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration

/** What a home server answered for this app's session (selfhosted-form.md section 3). */
class HomeSession(val sessionId: String, val state: String, val entitlements: List<Entitlement>) {
    override fun toString() = "HomeSession($state, $entitlements)"
}

/** scheme://host[:port] of [url]: lowercase host, default port dropped, no path (contract 1.20); null when it is not http(s) with a host. */
fun homeAudienceOf(url: String): String? {
    val u = try { URI(url) } catch (_: java.net.URISyntaxException) { return null }
    val scheme = u.scheme?.lowercase()?.takeIf { it == "https" || it == "http" } ?: return null
    val host = u.host?.lowercase()?.takeIf { it.isNotEmpty() } ?: return null
    val port = if (u.port == -1 || u.port == (if (scheme == "https") 443 else 80)) "" else ":${u.port}"
    return "$scheme://$host$port"
}

/**
 * The home calls of a client part (contract 1.21 section 9, selfhosted-form.md section 6; docs/function-diagram.md "Home calls"): this app's one
 * session at one user's own home server. [store] is the product's (one opaque record: base, token, session id, ticketFor, last proof);
 * [proveStart] is the client part's (StoreDevice / OtherDevice / AndroidLoginBilling .proveStart). Only a definite 401 deletes the record.
 */
class HomeConnection(
    private val store: PassStore,
    private val proveStart: suspend (audience: String, nonce: String, ticketFor: String?) -> String,
    private val reproveEvery: Duration = Duration.ofDays(7),
    private val clock: Clock = Clock.systemUTC(),
) {
    @Serializable
    private class Record(val base: String, val token: String, val sessionId: String, val ticketFor: String, val provedAt: Long)

    @Serializable
    private class Proved(val token: String? = null, val sessionId: String, val state: String = "none", val entitlements: List<Entitlement> = emptyList())

    @Serializable
    private class NonceAnswer(val nonce: String)

    private val lock = Mutex()

    private fun record(): Record? = store.get()?.let { runCatching { wireJson.decodeFromString(Record.serializer(), it) }.getOrNull() }
    private fun keep(r: Record) = store.set(wireJson.encodeToString(Record.serializer(), r))

    /** Signs this app in at the home server mounted at [baseUrl] with its own pass ([kind]: the product's app kind; [setupCode] only at the first binding). */
    suspend fun connectHome(baseUrl: String, kind: String, setupCode: String? = null, ticketFor: String? = null): HomeSession = lock.withLock {
        val base = baseUrl.trimEnd('/')
        // The audience is the address this app itself connects to, never one a server answered.
        val audience = homeAudienceOf(base) ?: throw LoginBillingException("bad_request")
        if (ticketFor != null && (ticketFor.isEmpty() || ticketFor.toByteArray().size > 64)) throw LoginBillingException("bad_request")
        record()?.let { old -> runCatching { end(old) } }
        val tv = ticketFor ?: Binding.b64u(ByteArray(16).also(SecureRandom()::nextBytes))
        val nonce = call(base, null, "POST", "login/nonce", buildJsonObject {}, NonceAnswer.serializer()).nonce
        val code = proveStart(audience, nonce, tv)
        val p = call(base, null, "POST", "login/prove", buildJsonObject {
            put("code", code); put("audience", audience); put("nonce", nonce); put("kind", kind); put("ticketFor", tv)
            setupCode?.let { put("setupCode", it) }
        }, Proved.serializer())
        keep(Record(base, p.token ?: throw LoginBillingException("internal"), p.sessionId, tv, clock.millis()))
        HomeSession(p.sessionId, p.state, p.entitlements)
    }

    /** "Bearer <token>" for a URL of the home server's own origin, else null: the token goes nowhere else. */
    fun homeHeader(url: String): String? {
        val r = record() ?: return null
        val at = homeAudienceOf(url) ?: return null
        return if (at == homeAudienceOf(r.base)) "Bearer ${r.token}" else null
    }

    /** Proves again when [reproveEvery] has passed since the last proof, or [ticketFor] changed; null when nothing was due or there is no session. */
    suspend fun reproveIfDue(ticketFor: String? = null): HomeSession? = lock.withLock {
        val r = record() ?: return@withLock null
        if (ticketFor != null && (ticketFor.isEmpty() || ticketFor.toByteArray().size > 64)) throw LoginBillingException("bad_request")
        val tv = ticketFor ?: r.ticketFor
        if (tv == r.ticketFor && clock.millis() - r.provedAt < reproveEvery.toMillis()) return@withLock null
        val audience = homeAudienceOf(r.base) ?: throw LoginBillingException("bad_request")
        val nonce = call(r.base, null, "POST", "login/nonce", buildJsonObject {}, NonceAnswer.serializer()).nonce
        val code = proveStart(audience, nonce, tv)
        val p = call(r.base, r, "POST", "session/prove", buildJsonObject {
            put("code", code); put("audience", audience); put("nonce", nonce); put("ticketFor", tv)
        }, Proved.serializer())
        keep(Record(r.base, r.token, r.sessionId, tv, clock.millis()))
        HomeSession(p.sessionId, p.state, p.entitlements)
    }

    /** Ends this app's session at the home server (the sign-out); the record stays when the server could not say so, for a retry. */
    suspend fun endHomeSession(): Unit = lock.withLock { record()?.let { end(it) } }

    private suspend fun end(r: Record) {
        try {
            call(r.base, r, "DELETE", "sessions/" + java.net.URLEncoder.encode(r.sessionId, Charsets.UTF_8), null, JsonObject.serializer())
        } catch (e: LoginBillingException) {
            if (e.status != 404) throw e
        }
        store.delete()
    }

    /** One home wire call under [base]; with [r] its token goes as the Bearer, and a definite 401 deletes the record. */
    private suspend fun <T> call(base: String, r: Record?, method: String, path: String, body: JsonObject?, serializer: DeserializationStrategy<T>): T {
        val res = WireClient(base, plainHttp = true).request("$base/$path", method, body?.let { wireJson.encodeToString(JsonObject.serializer(), it) }, r?.token)
        if (res.status == 401 && r != null) store.delete()
        if (res.status !in 200..299) throw LoginBillingException(errorCodeOf(res.body), res.status)
        return try { wireJson.decodeFromString(serializer, res.body) } catch (_: IllegalArgumentException) { throw LoginBillingException("internal", res.status) }
    }
}
