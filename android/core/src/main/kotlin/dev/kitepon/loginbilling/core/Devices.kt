package dev.kitepon.loginbilling.core

import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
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

/**
 * Pass handling shared by both devices: Bearer on every call, renewals kept, a dead pass dropped, sign-out.
 * One rule for every answer (contract 1.15): the unit is the sign-in. An answer of an earlier sign-in changes nothing (pass_changed);
 * an answer of the current one is applied in full. A plain renewal is kept only while the pass it was sent with is still current.
 * Everything runs under the pass store's lock (every writer of that store takes it).
 */
abstract class PassSession internal constructor(protected val wire: WireClient, protected val passStore: PassStore) {
    val pass: String? get() = passStore.get()

    /** Counts this device's sign-ins in memory; raised under the lock by sign-in, sign-out, handoff take and pass_* removal. */
    protected var signIn = 0L

    private fun dropDead(sent: String) = ifCurrent(sent) { passStore.delete(); signIn++ }

    /** Runs [write] only while [sent] is still the current pass; false when another sign-in, sign-out or renewal came in between. */
    protected fun ifCurrent(sent: String, write: () -> Unit): Boolean = synchronized(passStore) {
        if (passStore.get() != sent) return false
        write()
        true
    }

    /** [apply] writes what the answer means for the device; it runs only while the sign-in the call was made under is current, else pass_changed. */
    protected suspend fun <T> authed(path: String, body: JsonElement, serializer: DeserializationStrategy<T>, apply: (T) -> Unit = {}): T {
        val (sent, at) = synchronized(passStore) { (passStore.get() ?: throw LoginBillingException("pass_invalid")) to signIn }
        val r = try {
            wire.call(path, body, serializer, sent)
        } catch (e: LoginBillingException) {
            if (e.code in DEAD_PASS) dropDead(sent)
            throw e
        }
        synchronized(passStore) {
            if (signIn != at) throw LoginBillingException("pass_changed")
            if (passStore.get() == sent) r.renewedPass?.let(passStore::set)
            apply(r.value)
        }
        return r.value
    }

    /** Both devices (contract 1.7): a call to the product's own route with the Bearer pass; a renewed pass is kept. Answers of any status come back as they are. */
    suspend fun authorizedRequest(url: String, method: String = "GET", body: String? = null, contentType: String = "application/json"): WireClient.HttpResult {
        val sent = passStore.get() ?: throw LoginBillingException("pass_invalid")
        val r = wire.request(url, method, body, sent, contentType)
        if (r.status == 401 && errorCodeOf(r.body) in DEAD_PASS) dropDead(sent) else ifCurrent(sent) { r.renewedPass?.let(passStore::set) }
        return r
    }

    /** For a product's own HTTP stack (contract 1.8): the Authorization value, only for a URL of the base origin. */
    fun passHeader(url: String): String? = if (wire.isBaseOrigin(url)) passStore.get()?.let { "Bearer $it" } else null

    /**
     * After the product's own call: keeps a renewed pass from Login-Billing-Pass, drops the pass on a pass_* [errorCode].
     * Only for the base origin and only while [sent] (the Authorization value that went out) is still the current pass; without it, nothing.
     */
    fun noteResponse(url: String, status: Int, header: (String) -> String?, errorCode: String? = null, sent: String? = null) {
        if (!wire.isBaseOrigin(url) || sent == null) return
        val pass = sent.removePrefix("Bearer ")
        if (errorCode in DEAD_PASS) dropDead(pass)
        else if (status in 200..399) ifCurrent(pass) { header(RENEWED_PASS_HEADER)?.takeIf { it.isNotEmpty() }?.let(passStore::set) }
    }

    /** The pass is dropped once the server refused it or said it was already dead; a network failure keeps it so sign-out can be retried. */
    open suspend fun signOut() = signOutThen {}

    /** [forget] removes the rest of the account with the pass; a sign-in that came in meanwhile is left as it is. */
    protected suspend fun signOutThen(forget: () -> Unit) {
        val (sent, at) = synchronized(passStore) { passStore.get() to signIn }
        if (sent != null) {
            try {
                wire.call("signout", buildJsonObject {}, JsonObject.serializer(), sent)
            } catch (e: LoginBillingException) {
                if (!e.code.startsWith("pass_")) throw e
            }
        }
        synchronized(passStore) {
            if (signIn != at) return
            passStore.delete()
            forget()
            signIn++
        }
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
private class SeenReply(val slotId: String, val deviceLabel: String, val checkNumber: String, val payload: String? = null, val tag: String? = null)

@Serializable
private class IssuedReply(val issuedPassId: String)

@Serializable
private class StartReply(val slotId: String, val qrPayload: String, val shortCode: String, val takeSecret: String, val checkNumber: String, val expiresAt: String)

@Serializable
private class TakeReply(val status: String, val pass: String? = null, val payload: String? = null, val tag: String? = null)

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
    // Receipts go one call at a time: each carries the pass the previous answer gave, so no attached contract is lost (contract 1.15).
    private val receiptCalls = Mutex()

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
    suspend fun startLogin(deviceLabel: String, payload: ByteArray? = null): LoginStart {
        if (passStore.get() != null) throw LoginBillingException("signed_in")
        return receiver.startLogin(deviceLabel, payload)
    }

    /** Polls until the other phone confirmed, then keeps the handoff pass (see [OtherDevice.waitForPass]); a checked handoff answers the approving device's payload. */
    suspend fun waitForPass(): ByteArray? = receiver.waitForPass()

    // A sign-in while the QR was open keeps its pass and account; the taken pass is dropped (contract 1.11).
    private fun makeRoomForHandoff() {
        if (passStore.get() != null) throw LoginBillingException("signed_in")
        forgetAccount()
        signIn++
    }

    private fun forgetAccount() {
        entitlements = emptyList()
        account.delete()
        linked.clear()
    }

    /** A fresh server-issued nonce (valid 5 minutes, used once) for [signIn]. */
    suspend fun signInNonce(): String = wire.call("signin/nonce", buildJsonObject {}, NonceReply.serializer()).value.nonce

    /**
     * [stopOthers] (contract 1.14, SEC-058): in this one call every older pass of the account is refused and the returned pass starts now;
     * it is how a lost or stolen phone is stopped. The pass kept until now goes as replaces and is refused by the server in the same call.
     */
    // shortcut: signin carries at most MAX_RECEIPTS_PER_CALL receipts and the rest are not sent; the next attachReceipts (start/refresh) sends them. Upgrade if a product can own more than 20.
    suspend fun signIn(provider: String = "google", idToken: String, nonce: String, receipts: List<Receipt> = emptyList(), deviceLabel: String? = null, stopOthers: Boolean = false, onApplied: (SignInResult) -> Unit = {}): SignInResult {
        val sent = receipts.take(MAX_RECEIPTS_PER_CALL)
        val body = buildJsonObject {
            put("provider", provider)
            put("idToken", idToken)
            put("nonce", nonce)
            if (sent.isNotEmpty()) put("receipts", receiptsJson(sent))
            deviceLabel?.let { put("deviceLabel", it) }
            signInExtras(stopOthers)
        }
        return signedIn(wire.call("signin", body, SignInReply.serializer()).value, stopOthers, onApplied)
    }

    private fun kotlinx.serialization.json.JsonObjectBuilder.signInExtras(stopOthers: Boolean) {
        if (stopOthers) {
            put("stopOthers", true)
            // The stop applies to the account this device holds (contract 1.16); another account on the sheet gets account_mismatch and nothing changes here.
            // The account record outlives an expired or unreadable pass, so it is read from there, not from the pass.
            account.get()?.k?.let { put("heldK", it) }
        }
        passStore.get()?.let { put("replaces", it) }
    }

    /** [onApplied] runs under the same lock, so what the caller records belongs to this sign-in. */
    private fun signedIn(r: SignInReply, stopOthers: Boolean, onApplied: (SignInResult) -> Unit): SignInResult = synchronized(passStore) {
        // SEC-061: the kept pass goes first, then the account, then the new pass; an interrupted sign-in leaves no pass.
        passStore.delete()
        // Another account must not inherit the previous one's linked devices; after stopping all others none of them lives.
        if (stopOthers || account.get()?.k != r.k) linked.clear()
        account.set(Account(r.k, r.purchaseMark))
        passStore.set(r.pass)
        signIn++
        entitlements = r.entitlements
        SignInResult(r.k, r.purchaseMark, r.entitlements, r.credited, outcomes(r.receiptResults)).also(onApplied)
    }

    /** Google id-only route (switch, off by default): a serverAuthCode for scope "openid" only; the server exchanges it. */
    suspend fun signInWithAuthCode(authCode: String, receipts: List<Receipt> = emptyList(), deviceLabel: String? = null, stopOthers: Boolean = false, onApplied: (SignInResult) -> Unit = {}): SignInResult {
        val body = buildJsonObject {
            put("provider", "google")
            put("authCode", authCode)
            if (receipts.isNotEmpty()) put("receipts", receiptsJson(receipts.take(MAX_RECEIPTS_PER_CALL)))
            deviceLabel?.let { put("deviceLabel", it) }
            signInExtras(stopOthers)
        }
        return signedIn(wire.call("signin", body, SignInReply.serializer()).value, stopOthers, onApplied)
    }

    /**
     * Sends [receipts] in calls of at most 20; each answer carries a new pass that replaces the stored one. Also with none: the entitlements come back.
     * receiptResults holds one verdict per receipt, in order. A receipt never fails the call.
     */
    // [record] gets each chunk's words under the same guard as the pass, so a caller's memory never holds another sign-in's answer.
    suspend fun attachReceipts(receipts: List<Receipt>, record: (List<Receipt>, List<ReceiptOutcome>) -> Unit = { _, _ -> }): ReceiptResult = receiptCalls.withLock {
        checkStoreDevice()
        var credited = emptyList<Credited>()
        var results = emptyList<ReceiptOutcome>()
        for (chunk in receipts.chunked(MAX_RECEIPTS_PER_CALL).ifEmpty { listOf(emptyList()) }) {
            val r = authed("receipt", buildJsonObject { put("receipts", receiptsJson(chunk)) }, ReceiptReply.serializer()) {
                // The receipt answer's pass replaces whatever renewal of this sign-in came in meanwhile: it holds every attached contract.
                passStore.set(it.pass)
                entitlements = it.entitlements
                record(chunk, outcomes(it.receiptResults))
            }
            credited = credited + r.credited
            results = results + outcomes(r.receiptResults)
        }
        ReceiptResult(entitlements, credited, results)
    }

    /** Unchecked handoffs only (no payload exchange); see the overload with a payload. */
    suspend fun approve(input: String, confirm: suspend (deviceLabel: String, checkNumber: String) -> Boolean): String? =
        approve(input, null) { label, number, _ -> confirm(label, number) }

    /**
     * [input] is a scanned QR payload or a typed code. [confirm] shows the product's own screen
     * ("Log in <label>? Number NN") and answers the user's choice; for a checked handoff (contract 1.17: "lbq2:" QR or the 24-character typed form)
     * it also gets the starting device's payload, after its tag was verified. [payload] is this phone's payload for the starting device (empty when null on a checked handoff).
     * binding_failed, before [confirm], when the starter's tag is missing or wrong, the answer names another slot than the QR, or a payload is asked for on an unchecked handoff.
     * Returns the issued pass id, or null when declined.
     */
    suspend fun approve(input: String, payload: ByteArray?, confirm: suspend (deviceLabel: String, checkNumber: String, starterPayload: ByteArray?) -> Boolean): String? {
        checkStoreDevice()
        if (payload != null && payload.size > Binding.MAX_PAYLOAD) throw LoginBillingException("bad_request")
        val target = Handoff.parse(input)
        val secret = target.secret?.let(Binding::decodeCrockford)
        // A payload for a handoff that cannot be checked: refused before any request, so no slot is marked as seen.
        if (payload != null && secret == null) throw LoginBillingException("binding_failed")
        try {
            val body = when (target) {
                is SlotId -> buildJsonObject { put("slotId", target.id) }
                is ShortCode -> buildJsonObject { put("shortCode", target.code) }
            }
            val seen = authed("handoff/approve", body, SeenReply.serializer())
            var starterPayload: ByteArray? = null
            if (secret != null) {
                if (target is SlotId && seen.slotId != target.id) throw LoginBillingException("binding_failed")
                starterPayload = Binding.starterPayload(secret, seen.payload, seen.tag) ?: throw LoginBillingException("binding_failed")
            } else if (seen.payload != null || seen.tag != null) {
                throw LoginBillingException("binding_failed")
            }
            if (!confirm(seen.deviceLabel, seen.checkNumber, starterPayload)) return null
            val confirmBody = buildJsonObject {
                put("slotId", seen.slotId)
                if (secret != null) {
                    val own = payload ?: ByteArray(0)
                    put("payload", Binding.b64u(own))
                    put("tag", Binding.b64u(Binding.tag(secret, Binding.approverInput(seen.slotId, starterPayload!!, own))))
                }
            }
            // The record goes to this account's list only while its pass is still the device's (the list is not kept per K).
            return authed("handoff/confirm", confirmBody, IssuedReply.serializer()) {
                linked.add(LinkedDevice(it.issuedPassId, seen.deviceLabel, clock.instant().toString()))
            }.issuedPassId
        } finally {
            secret?.fill(0)
        }
    }

    /** Everything of this account leaves the device: pass, k, purchase mark, linked-device list. A call that did not reach the server keeps it all, so sign-out can be retried. */
    override suspend fun signOut() = signOutThen(::forgetAccount)

    /** Stops one device this phone logged in. */
    suspend fun stop(passId: String) {
        checkStoreDevice()
        authed("refuse", buildJsonObject { put("passId", passId) }, JsonObject.serializer()) { linked.remove(passId) }
    }
}

/** For a checked handoff [qrPayload] and [shortCode] carry the one-time secret: not printed. */
class LoginStart(val qrPayload: String, val shortCode: String, val checkNumber: String, val expiresAt: String) {
    override fun toString() = "LoginStart(checkNumber=$checkNumber, expiresAt=$expiresAt)"
}

/** A device without a store (Linux desktop and the like): logged in by a store device through QR or short code. */
class OtherDevice(
    wire: WireClient,
    passStore: PassStore,
    private val pollMs: Long = 2_000,
    private val clock: Clock = Clock.systemUTC(),
    private val beforeKeep: () -> Unit = {},
    private val nanoTime: () -> Long = System::nanoTime,
) : PassSession(wire, passStore) {
    private class Bind(val secret: ByteArray, val payload: ByteArray, val startedNs: Long)

    private var slotId: String? = null
    private var takeSecret: String? = null // never leaves this object
    private var expiresAt: Instant? = null
    private var bind: Bind? = null // the checked handoff's secret and payload; memory only, dropped when the handoff ends

    /**
     * With a [payload] (at most 1024 bytes, an empty one included) the handoff is checked end to end (contract 1.17):
     * qrPayload is the "lbq2:" form and shortCode the typed form, both carrying a one-time secret the server never sees.
     */
    suspend fun startLogin(deviceLabel: String, payload: ByteArray? = null): LoginStart {
        if (payload != null && payload.size > Binding.MAX_PAYLOAD) throw LoginBillingException("bad_request")
        val own = payload?.copyOf()
        val secret = own?.let { Binding.newSecret() }
        try {
            val body = buildJsonObject {
                put("deviceLabel", deviceLabel)
                if (own != null && secret != null) {
                    put("payload", Binding.b64u(own))
                    put("tag", Binding.b64u(Binding.tag(secret, Binding.starterInput(own))))
                }
            }
            val r = wire.call("handoff/start", body, StartReply.serializer()).value
            val until = try { Instant.parse(r.expiresAt) } catch (_: DateTimeParseException) { throw LoginBillingException("internal") }
            val startedNs = nanoTime() // the 5 minutes of a checked wait count from the start answer
            forgetSlot()
            slotId = r.slotId
            takeSecret = r.takeSecret
            expiresAt = until
            if (own == null || secret == null) return LoginStart(r.qrPayload, r.shortCode, r.checkNumber, r.expiresAt)
            bind = Bind(secret, own, startedNs)
            return LoginStart("lbq2:" + r.slotId + "." + Binding.crockford(secret), Binding.typedForm(r.shortCode, secret), r.checkNumber, r.expiresAt)
        } catch (e: Throwable) {
            secret?.fill(0)
            throw e
        }
    }

    /**
     * Polls until the store device confirmed, then keeps the pass. Network errors, 5xx and 429 keep polling until expiresAt;
     * slot_gone (expired or too many wrong tries) ends the wait, and so does any other error.
     * Unchecked handoff: answers null. Checked handoff: the approving device's tag is verified before the pass is kept and its payload is answered;
     * a missing or wrong tag keeps no pass, signs the taken one out and throws binding_failed; the wait also ends 5 minutes after the start answer on the monotonic clock.
     * The secret and the payload are dropped when a checked handoff ends either way.
     */
    suspend fun waitForPass(): ByteArray? {
        val id = slotId
        val secret = takeSecret
        val until = expiresAt
        if (id == null || secret == null || until == null) throw LoginBillingException("bad_request")
        val b = bind
        val body = buildJsonObject { put("slotId", id); put("takeSecret", secret); put("carrier", "bearer") }
        try {
            while (true) {
                if (b != null && nanoTime() - b.startedNs >= Binding.CHECKED_WAIT_NS) throw LoginBillingException("slot_gone")
                val t = try {
                    wire.call("handoff/take", body, TakeReply.serializer()).value
                } catch (e: LoginBillingException) {
                    if (e.code == "slot_gone") forgetSlot()
                    if (!(e.code == "unreachable" || e.code == "rate_limited" || e.status >= 500)) throw e
                    null
                }
                if (t?.status == "ready") {
                    val pass = t.pass ?: throw LoginBillingException("internal")
                    val theirs = if (b == null) null else Binding.approverPayload(b.secret, id, b.payload, t.payload, t.tag)
                        ?: run { signOutTaken(pass); throw LoginBillingException("binding_failed") }
                    forgetSlot()
                    synchronized(passStore) {
                        beforeKeep()
                        passStore.set(pass)
                        signIn++
                    }
                    return theirs
                }
                if (!clock.instant().isBefore(until)) { forgetSlot(); throw LoginBillingException("slot_gone") }
                delay(pollMs)
            }
        } finally {
            if (b != null && bind === b) forgetSlot()
        }
    }

    /** The pass of a handoff that failed its check is not kept; errors of this call are ignored. */
    private suspend fun signOutTaken(pass: String) {
        try {
            wire.call("signout", buildJsonObject {}, JsonObject.serializer(), pass)
        } catch (_: LoginBillingException) {
        }
    }

    private fun forgetSlot() {
        slotId = null; takeSecret = null; expiresAt = null
        bind?.let { it.secret.fill(0); it.payload.fill(0) }
        bind = null
    }
}
