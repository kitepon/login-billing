package dev.kitepon.loginbilling.core

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.security.SecureRandom
import java.time.Clock
import kotlin.coroutines.coroutineContext

@Serializable
internal class KeyholeRecovery(val entry: String, val role: String, val parent: String? = null, val parents: List<String>? = null) {
    fun parentSet(): List<String> = parents ?: listOfNotNull(parent)
    fun result() = KeyholeEntry(entry, role)
}

/**
 * Contract 1.47 (docs/keyholes.md): the device's calls to a product server's `keys/...` routes, each a POST of JSON signed with the device's own key.
 * [origin] is the product server's origin (the signed text names it); [http] must be the wire of that origin, its base being the product's keys prefix.
 * The header goes only to that origin. A server clock that disagrees is learned once from `time_off` (the offset applies to every later call).
 * Nothing here logs; a key, a signature and a nonce never go into an error.
 */
class KeyholeClient(origin: String, private val appId: String, private val keys: DeviceKeys, private val http: WireClient, private val clock: Clock = Clock.systemUTC()) : BrowserAdmit {
    private val origin: String = Keyholes.origin(origin) ?: throw LoginBillingException("bad_request")
    private val caller = SignedCaller(this.origin, appId, http, clock)

    init {
        Keyholes.checkAppId(appId)
        if (originOf(this.origin) != http.origin) throw LoginBillingException("bad_request")
    }

    /**
     * For a product's own HTTP stack: the [KEYHOLE_HEADER] value for a request of [method] to [url] with [body] (null for none), signed now.
     * Null for any other origin than the configured one, and while no key is kept.
     * Blocking (the key store reads and signs): on Android call it off the UI thread.
     */
    fun header(method: String, url: String, body: ByteArray? = null): String? {
        if (Keyholes.origin(url) != origin) return null
        val path = Keyholes.pathOf(url) ?: return null
        val key = keys.current() ?: return null
        return caller.sign(key, method, path, body ?: ByteArray(0))
    }

    /**
     * 1.48 11.10: for a product that signs its own calls with [header]: when its own call is refused with 401 time_off, give the answer's "now" (the server's ms,
     * from the JSON body { "error": "time_off", "now": ... }); every later header is signed with that clock. Then sign the call again with a new header, once.
     */
    fun useServerTime(nowMs: Long) = caller.useServerTime(nowMs)

    /** keys/start: this device's key becomes the first keyhole of a new entry, its one parent (store-capable device only: parent_unsupported otherwise, 0.30.4). 1.49: call it only when the person chooses "start here" on the first device; the library never calls it. */
    suspend fun start(): KeyholeEntry {
        keys.requireStoreCapable() // a plain JVM (Linux) key is never a parent: parent_unsupported
        return entry(post("start", buildJsonObject { put("role", "parent") }))
    }

    /** The entry and current server-side role of this device's registered key. */
    suspend fun me(): KeyholeEntry = entry(post("me", JsonObject(emptyMap())))

    internal suspend fun recovery(pub: String): KeyholeRecovery {
        val answer = caller.post("keys/recovery", { JsonObject(emptyMap()) }, withContext(Dispatchers.IO) { recoveryKey(pub) })
        return try {
            wireJson.decodeFromJsonElement(KeyholeRecovery.serializer(), answer)
        } catch (_: IllegalArgumentException) { throw LoginBillingException("bad_response") }
    }

    internal suspend fun recover(snapshot: KeyholeRecovery, pub: String, provider: String, subject: String): KeyholeEntry {
        val key = withContext(Dispatchers.IO) { recoveryKey(pub) }
        val answer = caller.post("keys/recover", {
            buildJsonObject {
                put("entry", snapshot.entry)
                val parents = snapshot.parentSet()
                if (parents.size <= 1) put("parent", parents.firstOrNull()?.let(::JsonPrimitive) ?: JsonNull)
                else put("parents", JsonArray(parents.map(::JsonPrimitive)))
            }
        }, key) {
            keys.keptFor(provider, subject)?.takeIf { it.pub() == pub } ?: throw LoginBillingException("account_changed")
        }
        return entry(answer)
    }

    private fun recoveryKey(pub: String): DeviceKey =
        keys.current()?.takeIf { it.pub() == pub } ?: throw LoginBillingException("account_changed")

    /** keys/accept: the parent's [add] of this device's key into the parent's entry. */
    suspend fun sendAdd(add: Add): KeyholeEntry = entry(post("accept", buildJsonObject { put("add", wireJson.encodeToJsonElement(Add.serializer(), add)) }))

    /** 1.57 keys/admit: the [add] of a browser's key as a child of this device's entry (this device is a parent); the server's refusal is the error. */
    override suspend fun admit(add: Add, consent: AdmitConsent) {
        post("admit", buildJsonObject {
            put("add", wireJson.encodeToJsonElement(Add.serializer(), add))
            put("consent", buildJsonObject { put("id", consent.id); put("exp", consent.exp); put("s", consent.s) }) // 1.59: the browser's own, as its QR carried it
        })
    }

    /** keys/others: removes every other keyhole of this device's entry (a parent only); how many were removed. */
    suspend fun signOutOthers(): Int =
        post("others", JsonObject(emptyMap()))["removed"]?.jsonPrimitive?.longOrNull?.toInt() ?: throw LoginBillingException("bad_response")

    /**
     * keys/leave, then this device's key is deleted, also when the server cannot be reached or refuses. True when the server removed the keyhole.
     * A failed call is not an error here (the keyhole stays on the server until a parent signs the device out); a key that cannot be deleted is key_store_unavailable.
     */
    suspend fun leave(): Boolean = try {
        if (coroutineContext[LeaveInBackground] == null) post("leave", JsonObject(emptyMap()))
        else {
            // An account switch: signed now, while the old key is there; sent once, and any failure leaves the keyhole as above.
            val send = caller.presign("keys/leave", JsonObject(emptyMap()), currentKey())
            background.launch { runCatching { withTimeout(10_000) { send() } } }
        }
        true
    } catch (_: LoginBillingException) {
        false
    } finally {
        withContext(NonCancellable + Dispatchers.IO) { keys.deleteKey() }
    }

    private fun entry(answer: JsonObject): KeyholeEntry =
        try { wireJson.decodeFromJsonElement(KeyholeEntry.serializer(), answer) } catch (_: IllegalArgumentException) { throw LoginBillingException("bad_response") }

    /** One signed POST of [body] to keys/[route]. */
    private suspend fun post(route: String, body: JsonObject): JsonObject = caller.post("keys/$route", { body }, currentKey())

    private suspend fun currentKey(): DeviceKey = withContext(Dispatchers.IO) { keys.current() } ?: throw LoginBillingException("not_signed_in")

    private companion object { val background = CoroutineScope(SupervisorJob() + Dispatchers.IO) }
}

/**
 * The signed POST of docs/keyholes.md for any route under [http]'s base, shared by [KeyholeClient] and the team client. The clock offset is learned once from `time_off`.
 * Nothing here logs; a key, a signature and a nonce never go into an error.
 */
internal class SignedCaller(private val origin: String, private val appId: String, private val http: WireClient, private val clock: Clock) {
    private val random = SecureRandom()
    @Volatile private var offsetMs = 0L

    /** This device's clock moved by what the server taught it. */
    fun nowMs() = clock.millis() + offsetMs

    fun newNonce() = Keyholes.b64u(ByteArray(16).also(random::nextBytes))

    fun useServerTime(nowMs: Long) { offsetMs = nowMs - clock.millis() }

    fun sign(key: DeviceKey, method: String, path: String, body: ByteArray, nonce: String = newNonce()): String {
        val t = nowMs()
        val pub = key.pub()
        return Keyholes.headerValue(pub, t, nonce, key.sign(Keyholes.reqText(appId, pub, method, path, body, origin, t, nonce)))
    }

    /**
     * One signed POST to [route] with [key]; [body] is built again for the one retry (an add inside it takes the corrected clock). [nonce] fixes n when something
     * (a provider token) is bound to it. On time_off, once more with the server's now as the clock (and a new nonce unless one was fixed).
     */
    suspend fun post(route: String, body: () -> JsonObject, key: DeviceKey, nonce: String? = null, signingKey: (() -> DeviceKey)? = null): JsonObject {
        val url = http.urlOf(route)
        val path = Keyholes.pathOf(url) ?: throw LoginBillingException("bad_request")
        var retried = false
        while (true) {
            val text = wireJson.encodeToString(JsonObject.serializer(), body())
            val headers = withContext(Dispatchers.IO) { mapOf(KEYHOLE_HEADER to sign(signingKey?.invoke() ?: key, "POST", path, text.toByteArray(Charsets.UTF_8), nonce ?: newNonce())) }
            val r = http.request(url, "POST", text, headers = headers)
            if (r.status in 200..299) {
                return try { wireJson.parseToJsonElement(r.body) as? JsonObject } catch (_: IllegalArgumentException) { null } ?: throw LoginBillingException("bad_response", r.status)
            }
            val code = errorCodeOf(r.body)
            val serverNow = if (code == "time_off") serverNow(r.body) else null
            if (serverNow == null || retried) throw LoginBillingException(code, r.status)
            useServerTime(serverNow)
            retried = true
        }
    }

    /** One POST to [route] signed with [key] now; the returned call sends it, once, later (no time_off retry: the key may be gone by then). */
    suspend fun presign(route: String, body: JsonObject, key: DeviceKey): suspend () -> Unit {
        val url = http.urlOf(route)
        val path = Keyholes.pathOf(url) ?: throw LoginBillingException("bad_request")
        val text = wireJson.encodeToString(JsonObject.serializer(), body)
        val headers = withContext(Dispatchers.IO) { mapOf(KEYHOLE_HEADER to sign(key, "POST", path, text.toByteArray(Charsets.UTF_8))) }
        val wire = http.atMost(10_000) // a blocking connect or read cannot be cancelled: the socket itself is bounded
        return { wire.request(url, "POST", text, headers = headers) }
    }

    private fun serverNow(body: String): Long? =
        try { (wireJson.parseToJsonElement(body) as? JsonObject)?.get("now")?.jsonPrimitive?.longOrNull } catch (_: IllegalArgumentException) { null }
}
