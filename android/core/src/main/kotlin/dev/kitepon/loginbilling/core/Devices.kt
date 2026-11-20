package dev.kitepon.loginbilling.core

import kotlinx.coroutines.delay
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.time.Clock

/** Pass handling shared by both devices: Bearer on every call, renewals kept, sign-out. */
abstract class PassSession internal constructor(protected val wire: WireClient, protected val passStore: PassStore) {
    val pass: String? get() = passStore.get()

    protected suspend fun <T> authed(path: String, body: JsonElement, serializer: DeserializationStrategy<T>): T {
        val current = passStore.get() ?: throw LoginBillingException("pass_invalid")
        val r = wire.call(path, body, serializer, current)
        r.renewedPass?.let(passStore::set)
        return r.value
    }

    /** The pass is dropped once the server refused it or said it was already dead; a network failure keeps it so sign-out can be retried. */
    open suspend fun signOut() {
        try {
            authed("signout", buildJsonObject {}, JsonObject.serializer())
        } catch (e: LoginBillingException) {
            if (!e.code.startsWith("pass_")) throw e
        }
        passStore.delete()
    }
}

@Serializable
private class SignInReply(val pass: String, val k: String, val purchaseMark: String, val entitlements: List<Entitlement> = emptyList(), val credited: List<Credited> = emptyList())

@Serializable
private class ReceiptReply(val pass: String, val entitlements: List<Entitlement> = emptyList(), val credited: List<Credited> = emptyList())

@Serializable
private class SeenReply(val slotId: String, val deviceLabel: String, val checkNumber: String)

@Serializable
private class IssuedReply(val issuedPassId: String)

@Serializable
private class StartReply(val slotId: String, val qrPayload: String, val shortCode: String, val takeSecret: String, val checkNumber: String, val expiresAt: String)

@Serializable
private class TakeReply(val status: String, val pass: String? = null)

private fun receiptsJson(receipts: List<Receipt>) = wireJson.encodeToJsonElement(ListSerializer(Receipt.serializer()), receipts)

/** The phone side: signs in, holds the pass, approves other devices. */
class StoreDevice(
    wire: WireClient,
    passStore: PassStore,
    private val linked: LinkedDevicesStore,
    private val clock: Clock = Clock.systemUTC(),
) : PassSession(wire, passStore) {
    /** The live entitlements the server last answered with (empty until sign-in or attachReceipts). */
    var entitlements: List<Entitlement> = emptyList()
        private set

    suspend fun signIn(provider: String = "google", idToken: String, nonce: String?, receipts: List<Receipt> = emptyList(), deviceLabel: String? = null): SignInResult {
        val body = buildJsonObject {
            put("provider", provider)
            put("idToken", idToken)
            nonce?.let { put("nonce", it) }
            if (receipts.isNotEmpty()) put("receipts", receiptsJson(receipts))
            deviceLabel?.let { put("deviceLabel", it) }
        }
        val r = wire.call("signin", body, SignInReply.serializer()).value
        passStore.set(r.pass)
        entitlements = r.entitlements
        return SignInResult(r.k, r.purchaseMark, r.entitlements, r.credited)
    }

    /** Google id-only route (switch, off by default): a serverAuthCode for scope "openid" only; the server exchanges it. */
    suspend fun signInWithAuthCode(authCode: String, receipts: List<Receipt> = emptyList(), deviceLabel: String? = null): SignInResult {
        val body = buildJsonObject {
            put("provider", "google")
            put("authCode", authCode)
            if (receipts.isNotEmpty()) put("receipts", receiptsJson(receipts))
            deviceLabel?.let { put("deviceLabel", it) }
        }
        val r = wire.call("signin", body, SignInReply.serializer()).value
        passStore.set(r.pass)
        entitlements = r.entitlements
        return SignInResult(r.k, r.purchaseMark, r.entitlements, r.credited)
    }

    /** The answer carries a new pass (it now lists the new purchases); it replaces the stored one. */
    suspend fun attachReceipts(receipts: List<Receipt>): ReceiptResult {
        val body = buildJsonObject { put("receipts", receiptsJson(receipts)) }
        val r = authed("receipt", body, ReceiptReply.serializer())
        passStore.set(r.pass)
        entitlements = r.entitlements
        return ReceiptResult(r.entitlements, r.credited)
    }

    /**
     * [input] is a scanned QR payload or a typed short code. [confirm] shows the product's own screen
     * ("Log in <label>? Number NN") and answers the user's choice. Returns the issued pass id, or null when declined.
     */
    suspend fun approve(input: String, confirm: suspend (deviceLabel: String, checkNumber: String) -> Boolean): String? {
        val body = when (val target = Handoff.parse(input)) {
            is SlotId -> buildJsonObject { put("slotId", target.id) }
            is ShortCode -> buildJsonObject { put("shortCode", target.code) }
        }
        val seen = authed("handoff/approve", body, SeenReply.serializer())
        if (!confirm(seen.deviceLabel, seen.checkNumber)) return null
        val issued = authed("handoff/confirm", buildJsonObject { put("slotId", seen.slotId) }, IssuedReply.serializer()).issuedPassId
        linked.add(LinkedDevice(issued, seen.deviceLabel, clock.instant().toString()))
        return issued
    }

    override suspend fun signOut() {
        super.signOut()
        entitlements = emptyList()
    }

    /** Stops one device this phone logged in. */
    suspend fun stop(passId: String) {
        authed("refuse", buildJsonObject { put("passId", passId) }, JsonObject.serializer())
        linked.remove(passId)
    }

    /** Lost or stolen device: every other pass of this account that logged in before now stops; this device's pass is re-issued and kept. */
    suspend fun stopAllOthers() {
        val r = authed("stop-all-others", buildJsonObject {}, StopAllReply.serializer())
        r.pass?.let(passStore::set)
        linked.list().forEach { linked.remove(it.passId) }
    }
}

@Serializable
private class StopAllReply(val ok: Boolean = false, val pass: String? = null)

class LoginStart(val qrPayload: String, val shortCode: String, val checkNumber: String, val expiresAt: String)

/** A device without a store (Linux desktop and the like): logged in by a store device through QR or short code. */
class OtherDevice(wire: WireClient, passStore: PassStore, private val pollMs: Long = 2_000) : PassSession(wire, passStore) {
    private var slotId: String? = null
    private var takeSecret: String? = null // never leaves this object

    suspend fun startLogin(deviceLabel: String): LoginStart {
        val r = wire.call("handoff/start", buildJsonObject { put("deviceLabel", deviceLabel) }, StartReply.serializer()).value
        slotId = r.slotId
        takeSecret = r.takeSecret
        return LoginStart(r.qrPayload, r.shortCode, r.checkNumber, r.expiresAt)
    }

    /** Polls until the store device confirmed, then keeps the pass. slot_gone (expired or too many wrong tries) ends the wait. */
    suspend fun waitForPass() {
        val id = slotId
        val secret = takeSecret
        if (id == null || secret == null) throw LoginBillingException("bad_request")
        val body = buildJsonObject { put("slotId", id); put("takeSecret", secret); put("carrier", "bearer") }
        while (true) {
            val t = try {
                wire.call("handoff/take", body, TakeReply.serializer()).value
            } catch (e: LoginBillingException) {
                if (e.code == "slot_gone") { slotId = null; takeSecret = null }
                throw e
            }
            if (t.status == "ready") {
                passStore.set(t.pass ?: throw LoginBillingException("internal"))
                slotId = null
                takeSecret = null
                return
            }
            delay(pollMs)
        }
    }

    /** A call to the product's own route with the Bearer pass; a renewed pass is kept. Answers of any status come back as they are. */
    suspend fun authorizedRequest(url: String, method: String = "GET", body: String? = null, contentType: String = "application/json"): WireClient.HttpResult {
        val current = passStore.get() ?: throw LoginBillingException("pass_invalid")
        val r = wire.request(url, method, body, current, contentType)
        r.renewedPass?.let(passStore::set)
        return r
    }
}
