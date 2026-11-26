package dev.kitepon.loginbilling.core

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.security.SecureRandom
import java.time.Clock

/**
 * Contract 1.47 (docs/keyholes.md): the device's calls to a product server's `keys/...` routes, each a POST of JSON signed with the device's own key.
 * [origin] is the product server's origin (the signed text names it); [http] must be the wire of that origin, its base being the product's keys prefix.
 * The header goes only to that origin. A server clock that disagrees is learned once from `time_off` (the offset applies to every later call).
 * Nothing here logs; a key, a signature and a nonce never go into an error.
 */
class KeyholeClient(origin: String, private val appId: String, private val keys: DeviceKeys, private val http: WireClient, private val clock: Clock = Clock.systemUTC()) : BrowserAdmit {
    private val origin: String = Keyholes.origin(origin) ?: throw LoginBillingException("bad_request")
    private val random = SecureRandom()
    @Volatile private var offsetMs = 0L

    init {
        Keyholes.checkAppId(appId)
        if (originOf(this.origin) != http.origin) throw LoginBillingException("bad_request")
    }

    /**
     * For a product's own HTTP stack: the [KEYHOLE_HEADER] value for a request of [method] to [url] with [body] (null for none), signed now.
     * Null for any other origin than the configured one, and while no key is kept.
     */
    fun header(method: String, url: String, body: ByteArray? = null): String? {
        if (Keyholes.origin(url) != origin) return null
        val path = Keyholes.pathOf(url) ?: return null
        val key = keys.current() ?: return null
        return sign(key, method, path, body ?: ByteArray(0))
    }

    private fun sign(key: DeviceKey, method: String, path: String, body: ByteArray): String {
        val t = clock.millis() + offsetMs
        val nonce = Keyholes.b64u(ByteArray(16).also(random::nextBytes))
        val pub = key.pub()
        return Keyholes.headerValue(pub, t, nonce, key.sign(Keyholes.reqText(appId, pub, method, path, body, origin, t, nonce)))
    }

    /**
     * 1.48 11.10: for a product that signs its own calls with [header]: when its own call is refused with 401 time_off, give the answer's "now" (the server's ms,
     * from the JSON body { "error": "time_off", "now": ... }); every later header is signed with that clock. Then sign the call again with a new header, once.
     */
    fun useServerTime(nowMs: Long) { offsetMs = nowMs - clock.millis() }

    /** keys/start: this device's key becomes the first keyhole of a new entry, its one parent. 1.49: call it only when the person chooses "start here" on the first device; the library never calls it. */
    suspend fun start(): KeyholeEntry = entry(post("start", buildJsonObject { put("role", "parent") }))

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
        post("others", JsonObject(emptyMap()))["removed"]?.jsonPrimitive?.longOrNull?.toInt() ?: throw LoginBillingException("internal")

    /**
     * keys/leave, then this device's key is deleted, also when the server cannot be reached or refuses. True when the server removed the keyhole.
     * A failed call is not an error here (the keyhole stays on the server until a parent signs the device out); a key that cannot be deleted is key_store_unavailable.
     */
    suspend fun leave(): Boolean = try {
        post("leave", JsonObject(emptyMap()))
        true
    } catch (_: LoginBillingException) {
        false
    } finally {
        keys.deleteKey()
    }

    private fun entry(answer: JsonObject): KeyholeEntry =
        try { wireJson.decodeFromJsonElement(KeyholeEntry.serializer(), answer) } catch (_: IllegalArgumentException) { throw LoginBillingException("internal") }

    /** One signed POST of [body] to keys/[route]; on time_off, once more with the server's now as the clock and a new nonce. */
    private suspend fun post(route: String, body: JsonObject): JsonObject {
        val url = http.urlOf("keys/$route")
        val path = Keyholes.pathOf(url) ?: throw LoginBillingException("bad_request")
        val text = wireJson.encodeToString(JsonObject.serializer(), body)
        var retried = false
        while (true) {
            val key = keys.current() ?: throw LoginBillingException("not_signed_in")
            val r = http.request(url, "POST", text, headers = mapOf(KEYHOLE_HEADER to sign(key, "POST", path, text.toByteArray(Charsets.UTF_8))))
            if (r.status in 200..299) {
                return try { wireJson.parseToJsonElement(r.body) as? JsonObject } catch (_: IllegalArgumentException) { null } ?: throw LoginBillingException("internal", r.status)
            }
            val code = errorCodeOf(r.body)
            val serverNow = if (code == "time_off") serverNow(r.body) else null
            if (serverNow == null || retried) throw LoginBillingException(code, r.status)
            offsetMs = serverNow - clock.millis()
            retried = true
        }
    }

    private fun serverNow(body: String): Long? =
        try { (wireJson.parseToJsonElement(body) as? JsonObject)?.get("now")?.jsonPrimitive?.longOrNull } catch (_: IllegalArgumentException) { null }
}
