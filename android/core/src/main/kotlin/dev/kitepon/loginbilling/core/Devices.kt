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
import java.time.Instant
import java.time.format.DateTimeParseException

/** Answers that mean the server will never take this pass again. */
internal val DEAD_PASS = setOf("pass_invalid", "pass_expired", "pass_refused")

/** The wire accepts at most 20 receipts per call (docs/wire-v1.md). */
const val MAX_RECEIPTS_PER_CALL = 20

/** Pass handling shared by both devices: Bearer on every call, renewals kept, a dead pass dropped, sign-out. */
abstract class PassSession internal constructor(protected val wire: WireClient, protected val passStore: PassStore) {
    val pass: String? get() = passStore.get()

    protected suspend fun <T> authed(path: String, body: JsonElement, serializer: DeserializationStrategy<T>): T {
        val current = passStore.get() ?: throw LoginBillingException("pass_invalid")
        val r = try {
            wire.call(path, body, serializer, current)
        } catch (e: LoginBillingException) {
            if (e.code in DEAD_PASS) passStore.delete()
            throw e
        }
        r.renewedPass?.let(passStore::set)
        return r.value
    }

    /** Both devices (contract 1.7): a call to the product's own route with the Bearer pass; a renewed pass is kept. Answers of any status come back as they are. */
    suspend fun authorizedRequest(url: String, method: String = "GET", body: String? = null, contentType: String = "application/json"): WireClient.HttpResult {
        val current = passStore.get() ?: throw LoginBillingException("pass_invalid")
        val r = wire.request(url, method, body, current, contentType)
        if (r.status == 401 && errorCodeOf(r.body) in DEAD_PASS) passStore.delete()
        r.renewedPass?.let(passStore::set)
        return r
    }

    /** For a product's own HTTP stack (contract 1.8): the Authorization value, only for a URL of the base origin. */
    fun passHeader(url: String): String? = if (wire.isBaseOrigin(url)) passStore.get()?.let { "Bearer $it" } else null

    /**
     * After the product's own call: keeps a renewed pass from Login-Billing-Pass, drops the pass on a pass_* [errorCode].
     * Only for the base origin; with [sent] (the Authorization value that went out) only while that pass is still current.
     */
    fun noteResponse(url: String, status: Int, header: (String) -> String?, errorCode: String? = null, sent: String? = null) {
        if (!wire.isBaseOrigin(url)) return
        val current = passStore.get() ?: return
        if (sent != null && sent.removePrefix("Bearer ") != current) return
        if (errorCode in DEAD_PASS) { passStore.delete(); return }
        if (status in 200..399) header(RENEWED_PASS_HEADER)?.takeIf { it.isNotEmpty() }?.let(passStore::set)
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
private class NonceReply(val nonce: String, val expiresAt: String? = null)

@Serializable
private class ResultItem(val result: String)

@Serializable
private class SignInReply(val pass: String, val k: String, val purchaseMark: String, val entitlements: List<Entitlement> = emptyList(), val credited: List<Credited> = emptyList(), val receiptResults: List<ResultItem> = emptyList())

@Serializable
private class ReceiptReply(val pass: String, val entitlements: List<Entitlement> = emptyList(), val credited: List<Credited> = emptyList(), val receiptResults: List<ResultItem> = emptyList())

private fun outcomes(items: List<ResultItem>) = items.map { ReceiptOutcome.fromWire(it.result) }

@Serializable
private class SeenReply(val slotId: String, val deviceLabel: String, val checkNumber: String)

@Serializable
private class IssuedReply(val issuedPassId: String)

@Serializable
private class StartReply(val slotId: String, val qrPayload: String, val shortCode: String, val takeSecret: String, val checkNumber: String, val expiresAt: String)

@Serializable
private class TakeReply(val status: String, val pass: String? = null)

private fun receiptsJson(receipts: List<Receipt>) = wireJson.encodeToJsonElement(ListSerializer(Receipt.serializer()), receipts)

/** What the phone holds (contract 1.10): no pass, a pass from its own sign-in, or a pass another phone approved by QR. */
enum class PassKind { NONE, STORE, HANDOFF }

/** The phone side: signs in, holds the pass, approves other devices; or is itself logged in by a store device of the other store. */
class StoreDevice(
    wire: WireClient,
    passStore: PassStore,
    private val linked: LinkedDevicesStore,
    private val clock: Clock = Clock.systemUTC(),
    private val account: AccountStore = MemoryAccountStore(),
    pollMs: Long = 2_000,
) : PassSession(wire, passStore) {
    /** The live entitlements the server last answered with (empty until sign-in or attachReceipts). */
    var entitlements: List<Entitlement> = emptyList()
        private set

    // Takes a handoff pass into the same pass store; what an earlier sign-in left goes first, so the kind reads right.
    private val receiver = OtherDevice(wire, passStore, pollMs, clock, beforeKeep = ::makeRoomForHandoff)

    /** Only signIn writes the account, so a pass without one is a handoff pass. */
    val passKind: PassKind get() = when {
        passStore.get() == null -> PassKind.NONE
        account.get() != null -> PassKind.STORE
        else -> PassKind.HANDOFF
    }

    /** Refuses before any request what only a store pass may do (the server would answer not_store_device). */
    fun checkStoreDevice() {
        if (passKind == PassKind.HANDOFF) throw LoginBillingException("not_store_device")
    }

    /** The mark for purchases, from the last sign-in (null when signed out). */
    val purchaseMark: String? get() = account.get()?.purchaseMark

    /** The mark a purchase needs. No pass (or no mark) means no purchase: the store would charge and the server could never acknowledge it. */
    fun requirePurchaseMark(): String {
        passStore.get() ?: throw LoginBillingException("pass_invalid")
        checkStoreDevice()
        return purchaseMark ?: throw LoginBillingException("pass_invalid")
    }

    /** Devices this phone logged in; a handoff pass has none. */
    fun linkedDevices(): List<LinkedDevice> {
        checkStoreDevice()
        return linked.list()
    }

    /** Being logged in by a store device of the other store (QR or short code). One pass per device: refused while a pass is kept. */
    suspend fun startLogin(deviceLabel: String): LoginStart {
        if (passStore.get() != null) throw LoginBillingException("signed_in")
        return receiver.startLogin(deviceLabel)
    }

    /** Polls until the other phone confirmed, then keeps the handoff pass (see [OtherDevice.waitForPass]). */
    suspend fun waitForPass() = receiver.waitForPass()

    // A sign-in while the QR was open keeps its pass and account; the taken pass is dropped (contract 1.11).
    private fun makeRoomForHandoff() {
        if (passStore.get() != null) throw LoginBillingException("signed_in")
        forgetAccount()
    }

    private fun forgetAccount() {
        entitlements = emptyList()
        account.delete()
        linked.clear()
    }

    /** A fresh server-issued nonce (valid 5 minutes, used once) for [signIn]. */
    suspend fun signInNonce(): String = wire.call("signin/nonce", buildJsonObject {}, NonceReply.serializer()).value.nonce

    // shortcut: signin carries at most MAX_RECEIPTS_PER_CALL receipts and the rest are not sent; the next attachReceipts (start/refresh) sends them. Upgrade if a product can own more than 20.
    suspend fun signIn(provider: String = "google", idToken: String, nonce: String, receipts: List<Receipt> = emptyList(), deviceLabel: String? = null): SignInResult {
        val sent = receipts.take(MAX_RECEIPTS_PER_CALL)
        val body = buildJsonObject {
            put("provider", provider)
            put("idToken", idToken)
            put("nonce", nonce)
            if (sent.isNotEmpty()) put("receipts", receiptsJson(sent))
            deviceLabel?.let { put("deviceLabel", it) }
        }
        return signedIn(wire.call("signin", body, SignInReply.serializer()).value)
    }

    private fun signedIn(r: SignInReply): SignInResult {
        // Another account on this phone must not inherit the previous one's linked devices.
        if (account.get()?.k != r.k) linked.clear()
        account.set(Account(r.k, r.purchaseMark))
        // The pass last: an interrupted write leaves no new pass, never a store pass that reads as handoff.
        passStore.set(r.pass)
        entitlements = r.entitlements
        return SignInResult(r.k, r.purchaseMark, r.entitlements, r.credited, outcomes(r.receiptResults))
    }

    /** Google id-only route (switch, off by default): a serverAuthCode for scope "openid" only; the server exchanges it. */
    suspend fun signInWithAuthCode(authCode: String, receipts: List<Receipt> = emptyList(), deviceLabel: String? = null): SignInResult {
        val body = buildJsonObject {
            put("provider", "google")
            put("authCode", authCode)
            if (receipts.isNotEmpty()) put("receipts", receiptsJson(receipts.take(MAX_RECEIPTS_PER_CALL)))
            deviceLabel?.let { put("deviceLabel", it) }
        }
        return signedIn(wire.call("signin", body, SignInReply.serializer()).value)
    }

    /**
     * Sends [receipts] in calls of at most 20; each answer carries a new pass that replaces the stored one. Also with none: the entitlements come back.
     * receiptResults holds one verdict per receipt, in order. A receipt never fails the call.
     */
    suspend fun attachReceipts(receipts: List<Receipt>): ReceiptResult {
        checkStoreDevice()
        var credited = emptyList<Credited>()
        var results = emptyList<ReceiptOutcome>()
        for (chunk in receipts.chunked(MAX_RECEIPTS_PER_CALL).ifEmpty { listOf(emptyList()) }) {
            val r = authed("receipt", buildJsonObject { put("receipts", receiptsJson(chunk)) }, ReceiptReply.serializer())
            passStore.set(r.pass)
            entitlements = r.entitlements
            credited = credited + r.credited
            results = results + outcomes(r.receiptResults)
        }
        return ReceiptResult(entitlements, credited, results)
    }

    /**
     * [input] is a scanned QR payload or a typed short code. [confirm] shows the product's own screen
     * ("Log in <label>? Number NN") and answers the user's choice. Returns the issued pass id, or null when declined.
     */
    suspend fun approve(input: String, confirm: suspend (deviceLabel: String, checkNumber: String) -> Boolean): String? {
        checkStoreDevice()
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

    /** Everything of this account leaves the device: pass, k, purchase mark, linked-device list. A call that did not reach the server keeps it all, so sign-out can be retried. */
    override suspend fun signOut() {
        super.signOut()
        forgetAccount()
    }

    /** Stops one device this phone logged in. */
    suspend fun stop(passId: String) {
        checkStoreDevice()
        authed("refuse", buildJsonObject { put("passId", passId) }, JsonObject.serializer())
        linked.remove(passId)
    }

    /** Lost or stolen device: every other pass of this account that logged in before now stops; this device's pass is re-issued and kept. */
    suspend fun stopAllOthers() {
        checkStoreDevice()
        val r = authed("stop-all-others", buildJsonObject {}, StopAllReply.serializer())
        r.pass?.let(passStore::set)
        linked.clear()
    }
}

@Serializable
private class StopAllReply(val ok: Boolean = false, val pass: String? = null)

class LoginStart(val qrPayload: String, val shortCode: String, val checkNumber: String, val expiresAt: String)

/** A device without a store (Linux desktop and the like): logged in by a store device through QR or short code. */
class OtherDevice(
    wire: WireClient,
    passStore: PassStore,
    private val pollMs: Long = 2_000,
    private val clock: Clock = Clock.systemUTC(),
    private val beforeKeep: () -> Unit = {},
) : PassSession(wire, passStore) {
    private var slotId: String? = null
    private var takeSecret: String? = null // never leaves this object
    private var expiresAt: Instant? = null

    suspend fun startLogin(deviceLabel: String): LoginStart {
        val r = wire.call("handoff/start", buildJsonObject { put("deviceLabel", deviceLabel) }, StartReply.serializer()).value
        slotId = r.slotId
        takeSecret = r.takeSecret
        expiresAt = try { Instant.parse(r.expiresAt) } catch (_: DateTimeParseException) { throw LoginBillingException("internal") }
        return LoginStart(r.qrPayload, r.shortCode, r.checkNumber, r.expiresAt)
    }

    /**
     * Polls until the store device confirmed, then keeps the pass. Network errors, 5xx and 429 keep polling until expiresAt;
     * slot_gone (expired or too many wrong tries) ends the wait, and so does any other error.
     */
    suspend fun waitForPass() {
        val id = slotId
        val secret = takeSecret
        val until = expiresAt
        if (id == null || secret == null || until == null) throw LoginBillingException("bad_request")
        val body = buildJsonObject { put("slotId", id); put("takeSecret", secret); put("carrier", "bearer") }
        while (true) {
            val t = try {
                wire.call("handoff/take", body, TakeReply.serializer()).value
            } catch (e: LoginBillingException) {
                if (e.code == "slot_gone") forgetSlot()
                if (!(e.code == "unreachable" || e.code == "rate_limited" || e.status >= 500)) throw e
                null
            }
            if (t?.status == "ready") {
                val pass = t.pass ?: throw LoginBillingException("internal")
                forgetSlot()
                beforeKeep()
                passStore.set(pass)
                return
            }
            if (!clock.instant().isBefore(until)) { forgetSlot(); throw LoginBillingException("slot_gone") }
            delay(pollMs)
        }
    }

    private fun forgetSlot() { slotId = null; takeSecret = null; expiresAt = null }

}
