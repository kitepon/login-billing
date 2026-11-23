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
abstract class PassSession internal constructor(protected val wire: WireClient, passStore: PassStore) {
    /** Contract 1.29: the given store, read and written only for this instance's base origin. */
    protected val passStore: PassStore = OriginPassStore.of(passStore, wire.origin)

    init { StoreClaims.claim(OriginPassStore.innerOf(passStore), wire.origin, this) }

    val pass: String? get() = passStore.get()

    /** The kind of the kept pass as this device knows it without a request; null when it does not know (a product's own store, a new run). */
    protected abstract fun knownKind(): PassKind?

    /** Counts this device's sign-ins in memory; raised under the lock by sign-in, sign-out, handoff take and pass_* removal. */
    protected var signIn = 0L

    /** 1.22: the pass a sign-in sends as replaces. A record that cannot be read is sent nowhere, and the sign-in removes it; only a stop-all-others sign-in refuses it. */
    protected fun replaces(stopOthers: Boolean): String? =
        try { passStore.get() } catch (e: LoginBillingException) { if (e.code != "pass_store_unavailable" || stopOthers) throw e; null }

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

    /**
     * Contract 1.20: signs this device in with [provider] ("apple" or "google") in the system browser. [ret] is where the operator sends that
     * browser back (LoopbackReturn on a desktop); [openBrowser] opens the provider page in the system browser, never in an embedded view.
     * The result comes only through [ret]: the person's cancel is signin_cancelled, any other failure signin_failed, and nothing before the
     * login's end return_not_received. [stopOthers] stops every other login of the account in the same step (heldK: the account this device holds).
     */
    protected suspend fun webSignIn(provider: String, ret: WebReturn, openBrowser: (String) -> Unit, stopOthers: Boolean, heldK: String?, apply: (WebTake) -> Unit): WebTake {
        // 1.22: a stop-all-others sign-in over an unreadable record is refused before any request (the held account is unknown).
        if (stopOthers) replaces(true)
        val secret = ByteArray(32).also(java.security.SecureRandom()::nextBytes)
        try {
            ret.use { r ->
                val secretText = Binding.b64u(secret)
                val hash = java.security.MessageDigest.getInstance("SHA-256").digest(secretText.toByteArray()).joinToString("") { "%02x".format(it) }
                val started = wire.call("websignin/start", buildJsonObject {
                    put("provider", provider)
                    put("return", r.address)
                    put("secretHash", hash)
                    if (stopOthers) {
                        put("stopOthers", true)
                        heldK?.let { put("heldK", it) }
                    }
                }, WebStartReply.serializer()).value
                // 1.22: the server's answer must not make the device open any page but the provider's own sign-in.
                if (!providerAddressOk(provider, started.providerUrl)) throw LoginBillingException("signin_failed")
                openBrowser(started.providerUrl)
                val back = r.await(WEB_LOGIN_MS) ?: throw LoginBillingException("return_not_received")
                back["error"]?.let { e ->
                    val code = if (e == "signin_cancelled" || e == "return_not_received") e else "signin_failed"
                    throw LoginBillingException(code, 0, back[REASON_PARAM]?.toIntOrNull(), back["reason"]?.takeIf(WEB_REASON::matches))
                }
                val result = back["result"] ?: throw LoginBillingException("signin_failed")
                val taken = wire.call("websignin/take", buildJsonObject {
                    put("loginId", started.loginId)
                    put("secret", secretText)
                    put("resultCode", result)
                    replaces(stopOthers)?.let { put("replaces", it) }
                }, WebTake.serializer()).value
                synchronized(passStore) {
                    // SEC-061 order: the kept pass first, then the account, then the new pass.
                    passStore.delete()
                    apply(taken)
                    passStore.set(taken.pass)
                    signIn++
                }
                return taken
            }
        } finally {
            secret.fill(0)
        }
    }

    /**
     * Contract 1.20: a one-use code for the user's own server at [audience] (the address this app connects to: scheme://host[:port], lowercase,
     * default port dropped). The app gives the code to that server, which takes it once. A handoff pass is refused before any request.
     */
    suspend fun proveStart(audience: String, nonce: String, ticketFor: String? = null): String {
        if (knownKind() == PassKind.HANDOFF) throw LoginBillingException("not_store_device")
        return authed("prove/start", buildJsonObject {
            put("audience", audience)
            put("nonce", nonce)
            ticketFor?.let { put("ticketFor", it) }
        }, ProveReply.serializer()).code
    }

    /** Contract 1.20 (POST check): the public face of the kept pass, { k, kind, passId, entitlements }; a renewal is kept. */
    suspend fun check(): CheckAnswer {
        val r = authed("check", buildJsonObject {}, CheckReply.serializer())
        return CheckAnswer(r.k, kindOf(r.kind), r.passId, r.entitlements)
    }

    /** Contract 1.31: the operator is asked once and the pass leaves the device whatever the answer; only a record that cannot be removed throws (pass_store_unavailable). */
    open suspend fun signOut(): SignOutResult = signOutThen {}

    /** [forget] removes the rest of the account with the pass and runs only when the sign-out applied: a sign-in that came in meanwhile is left as it is (1.15). */
    protected suspend fun signOutThen(forget: () -> Unit): SignOutResult {
        // 1.22: an unreadable record is not sent anywhere, only removed.
        val (sent, at) = synchronized(passStore) {
            (try { passStore.get() } catch (e: LoginBillingException) { if (e.code != "pass_store_unavailable") throw e; null }) to signIn
        }
        var result = SignOutResult.Delivered
        try {
            if (sent != null) {
                try {
                    wire.call("signout", buildJsonObject {}, JsonObject.serializer(), sent)
                } catch (e: LoginBillingException) {
                    if (!e.code.startsWith("pass_")) result = SignOutResult.NotDelivered
                }
            }
        } finally {
            // Also when the caller is cancelled mid-call: the person asked to be signed out.
            synchronized(passStore) {
                if (signIn == at) {
                    // 1.31: raised first, so a late answer of this sign-in is pass_changed even when the removal below throws.
                    signIn++
                    passStore.delete()
                    forget()
                }
            }
        }
        return result
    }
}

/**
 * Contract 1.31: whether the operator was told of a sign-out; the device is signed out either way.
 * Delivered: answered ok or pass_* (the pass was already dead), or no pass was kept, so nothing was due.
 * NotDelivered: no connection, a timeout or any other answer; the pass dies unused within 14 days, and "stop all others" ends a feared copy.
 */
enum class SignOutResult { Delivered, NotDelivered }

@Serializable
private class NonceReply(val nonce: String, val expiresAt: String? = null)

@Serializable
private class ResultItem(val result: String)

@Serializable
private class SignInReply(val pass: String, val k: String, val purchaseMark: String, val entitlements: List<Entitlement> = emptyList(), val credited: List<Credited> = emptyList(), val receiptResults: List<ResultItem> = emptyList())

@Serializable
private class ReceiptReply(val pass: String, val entitlements: List<Entitlement> = emptyList(), val credited: List<Credited> = emptyList(), val receiptResults: List<ResultItem> = emptyList())

private fun outcomes(items: List<ResultItem>) = items.map { ReceiptOutcome.fromWire(it.result) }

/** A 1.20 slot whose starter is already entitled answers { outcome: "not_needed" } and nothing else. */
@Serializable
private class SeenReply(val slotId: String = "", val deviceLabel: String = "", val checkNumber: String = "", val payload: String? = null, val tag: String? = null, val outcome: String? = null)

/** https on the provider's own host only (contract 1.22): accounts.google.com for google, appleid.apple.com for apple; no user info, default port. */
internal fun providerAddressOk(provider: String, url: String): Boolean {
    val u = try { java.net.URI(url) } catch (_: java.net.URISyntaxException) { return false }
    val host = when (provider) { "google" -> "accounts.google.com"; "apple" -> "appleid.apple.com"; else -> return false }
    return u.scheme == "https" && u.rawUserInfo == null && (u.port == -1 || u.port == 443) && u.host?.lowercase() == host
}

@Serializable
private class WebStartReply(val loginId: String, val providerUrl: String)

/** The answer of websignin/take (contract 1.20): a pass of kind signed. */
@Serializable
class WebTake(val pass: String, val k: String, val entitlements: List<Entitlement> = emptyList()) {
    // The pass and K are not printed.
    override fun toString() = "WebTake(entitlements=$entitlements)"
}

@Serializable
private class ProveReply(val code: String)

@Serializable
private class CheckReply(val k: String, val kind: String, val passId: String, val entitlements: List<Entitlement> = emptyList())

/** The public face of a pass (contract 1.18, on the wire from 1.20). K and the pass id are not printed. */
class CheckAnswer(val k: String, val kind: PassKind, val passId: String, val entitlements: List<Entitlement>) {
    override fun toString() = "CheckAnswer(kind=$kind, entitlements=$entitlements)"
}

internal fun kindOf(word: String) = when (word) { "store" -> PassKind.STORE; "signed" -> PassKind.SIGNED; else -> PassKind.HANDOFF }

/** What an approval came to (contract 1.20): the issued (or re-issued) pass id, the person declined, or nothing to hand over. */
sealed class ApproveResult {
    class Approved(val passId: String) : ApproveResult() { override fun toString() = "Approved" }
    object Declined : ApproveResult()
    /** The starting device is already entitled (an exempt account): show it as "already has access", never as a failure. */
    object NotNeeded : ApproveResult()
}

@Serializable
private class IssuedReply(val issuedPassId: String)

@Serializable
private class StartReply(val slotId: String, val qrPayload: String, val shortCode: String, val takeSecret: String, val checkNumber: String, val expiresAt: String)

@Serializable
private class TakeReply(val status: String, val pass: String? = null, val payload: String? = null, val tag: String? = null)

private fun receiptsJson(receipts: List<Receipt>) = wireJson.encodeToJsonElement(ListSerializer(Receipt.serializer()), receipts)

/** What the device holds: no pass, a store pass (native sign-in), a handoff pass (an old QR approval, 1.10) or a signed pass (web sign-in, 1.20). */
enum class PassKind { NONE, STORE, HANDOFF, SIGNED }

/** The phone side: signs in, holds the pass, approves other devices; or is itself logged in by a store device of the other store. */
class StoreDevice(
    wire: WireClient,
    passStore: PassStore,
    private val linked: LinkedDevicesStore,
    private val clock: Clock = Clock.systemUTC(),
    account: AccountStore = MemoryAccountStore(),
    pollMs: Long = 2_000,
) : PassSession(wire, passStore) {
    private val account: AccountStore = OriginAccountStore.of(account, wire.origin)

    /** The live entitlements the server last answered with (empty until sign-in or attachReceipts). */
    var entitlements: List<Entitlement> = emptyList()
        private set

    // Takes a handoff pass into the same pass store; what an earlier sign-in left goes first, so the kind reads right.
    private val receiver = OtherDevice(wire, this.passStore, pollMs, clock, beforeKeep = ::makeRoomForHandoff, storedKind = { passKind }, storedEntitlements = { entitlements })
    // Receipts go one call at a time: each carries the pass the previous answer gave, so no attached contract is lost (contract 1.15).
    private val receiptCalls = Mutex()

    /** Only a sign-in writes the account (a web sign-in with kind "signed"), so a pass without one is a handoff pass. */
    val passKind: PassKind get() {
        if (passStore.get() == null) return PassKind.NONE
        val a = account.get() ?: return PassKind.HANDOFF
        return if (a.kind == "signed") PassKind.SIGNED else PassKind.STORE
    }

    override fun knownKind() = passKind

    /** Refuses before any request what only a store pass may do (the server would answer not_store_device). */
    fun checkStoreDevice() {
        if (passKind == PassKind.HANDOFF || passKind == PassKind.SIGNED) throw LoginBillingException("not_store_device")
    }

    /** Contract 1.20: signs in with the provider this part has no sheet for (android: Apple), through [ret]. See [PassSession.webSignIn]. */
    suspend fun signInWeb(provider: String, ret: WebReturn, openBrowser: (String) -> Unit, stopOthers: Boolean = false): WebTake =
        webSignIn(provider, ret, openBrowser, stopOthers, account.get()?.k) { t ->
            if (stopOthers || account.get()?.k != t.k) linked.clear()
            account.set(Account(t.k, t.k, "signed"))
            entitlements = t.entitlements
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

    /**
     * Being logged in by a store device of the other store (QR or short code). One pass per device: refused while a store or handoff pass
     * is kept. A signed pass (1.20) receives the phone's contract into itself; null when it is already entitled (nothing to receive).
     */
    suspend fun startLogin(deviceLabel: String, payload: ByteArray? = null): LoginStart? {
        if (passStore.get() != null && passKind != PassKind.SIGNED) throw LoginBillingException("signed_in")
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
     * Contract 1.25, for a dev server only (debug builds only): asks the server's nonce, takes the id token [idToken] makes for it in place of
     * the provider's sheet, then the normal [signIn] ([provider] "google" or "apple"), so the pass is a store pass. With [stopOthers] it is the
     * stop-all-others sign-in (1.25 as amended): the kept pass goes as replaces and every older pass of the account is refused.
     */
    suspend fun signInForTesting(provider: String, idToken: suspend (String) -> String, receipts: List<Receipt> = emptyList(), deviceLabel: String? = null, stopOthers: Boolean = false, onApplied: (SignInResult) -> Unit = {}): SignInResult {
        val nonce = signInNonce()
        return signIn(provider, idToken(nonce), nonce, receipts, deviceLabel, stopOthers, onApplied)
    }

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
        replaces(stopOthers)?.let { put("replaces", it) }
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
    @Deprecated("Use approveQr, which also answers NotNeeded (contract 1.20)")
    suspend fun approve(input: String, confirm: suspend (deviceLabel: String, checkNumber: String) -> Boolean): String? =
        (approveQr(input, null) { label, number, _ -> confirm(label, number) } as? ApproveResult.Approved)?.passId

    @Deprecated("Use approveQr, which also answers NotNeeded (contract 1.20)")
    suspend fun approve(input: String, payload: ByteArray?, confirm: suspend (deviceLabel: String, checkNumber: String, starterPayload: ByteArray?) -> Boolean): String? =
        (approveQr(input, payload, confirm) as? ApproveResult.Approved)?.passId

    /**
     * [input] is a scanned QR payload or a typed code. [confirm] shows the product's own screen
     * ("Log in <label>? Number NN") and answers the user's choice; for a checked handoff (contract 1.17: "lbq2:" QR or the 24-character typed form)
     * it also gets the starting device's payload, after its tag was verified. [payload] is this phone's payload for the starting device (empty when null on a checked handoff).
     * binding_failed, before [confirm], when the starter's tag is missing or wrong, the answer names another slot than the QR, or a payload is asked for on an unchecked handoff.
     * Contract 1.20: a slot of another account is account_mismatch (thrown, nothing shown); a starter already entitled answers NotNeeded.
     * Returns Approved with the issued (1.20: the starter's own) pass id, Declined, or NotNeeded.
     */
    suspend fun approveQr(input: String, payload: ByteArray? = null, confirm: suspend (deviceLabel: String, checkNumber: String, starterPayload: ByteArray?) -> Boolean): ApproveResult {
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
            if (seen.outcome == "not_needed") return ApproveResult.NotNeeded
            var starterPayload: ByteArray? = null
            if (secret != null) {
                if (target is SlotId && seen.slotId != target.id) throw LoginBillingException("binding_failed")
                starterPayload = Binding.starterPayload(secret, seen.payload, seen.tag) ?: throw LoginBillingException("binding_failed")
            } else if (seen.payload != null || seen.tag != null) {
                throw LoginBillingException("binding_failed")
            }
            if (!confirm(seen.deviceLabel, seen.checkNumber, starterPayload)) return ApproveResult.Declined
            val confirmBody = buildJsonObject {
                put("slotId", seen.slotId)
                if (secret != null) {
                    val own = payload ?: ByteArray(0)
                    put("payload", Binding.b64u(own))
                    put("tag", Binding.b64u(Binding.tag(secret, Binding.approverInput(seen.slotId, starterPayload!!, own))))
                }
            }
            // The record goes to this account's list only while its pass is still the device's (the list is not kept per K).
            return ApproveResult.Approved(authed("handoff/confirm", confirmBody, IssuedReply.serializer()) {
                linked.add(LinkedDevice(it.issuedPassId, seen.deviceLabel, clock.instant().toString()))
            }.issuedPassId)
        } finally {
            secret?.fill(0)
        }
    }

    /** Everything of this account leaves the device: pass, k, purchase mark, linked-device list, also when the call did not reach the server (1.31). */
    override suspend fun signOut() = signOut {}

    /** [alsoForget] (the caller's own memory of this account) runs with the account's removal, and not at all when a sign-in that came in meanwhile is left in place (1.15). */
    suspend fun signOut(alsoForget: () -> Unit): SignOutResult = signOutThen { forgetAccount(); alsoForget() }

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
    private val beforeKeep: (() -> Unit)? = null,
    private val nanoTime: () -> Long = System::nanoTime,
    private val storedKind: (() -> PassKind)? = null,
    private val storedEntitlements: (() -> List<Entitlement>)? = null,
) : PassSession(wire, passStore) {
    // A plain OtherDevice (a product's own pass store) knows the kind and entitlements from the answers of this run only.
    private var memoryKind: PassKind? = null
    private var memoryK: String? = null
    private var memoryEntitlements: List<Entitlement>? = null

    override fun knownKind(): PassKind? = storedKind?.invoke() ?: if (passStore.get() == null) PassKind.NONE else memoryKind

    /** The kind of the kept pass; asks check once when this run does not know it (contract 1.20). */
    suspend fun passKind(): PassKind {
        knownKind()?.let { return it }
        val c = check()
        synchronized(passStore) { memoryKind = c.kind; memoryK = c.k; memoryEntitlements = c.entitlements }
        return c.kind
    }

    /** Contract 1.20: signs this device in with Apple or Google in the system browser (desktop: [ret] = LoopbackReturn()). See [PassSession.webSignIn]. */
    suspend fun signInWeb(provider: String, ret: WebReturn, openBrowser: (String) -> Unit, stopOthers: Boolean = false): WebTake {
        // 1.22 (F2): a stop applies to the account this device holds, so its account is asked first when this run does not know it.
        // Unreachable: the error ends the call before any sign-in. A dead pass was dropped by authed: the device holds no account, as when new.
        if (stopOthers && memoryK == null && passStore.get() != null) {
            try {
                val c = check()
                synchronized(passStore) { memoryKind = c.kind; memoryK = c.k; memoryEntitlements = c.entitlements }
            } catch (e: LoginBillingException) {
                if (e.code !in DEAD_PASS) throw e
            }
        }
        return webSignIn(provider, ret, openBrowser, stopOthers, memoryK) { t ->
            memoryKind = PassKind.SIGNED; memoryK = t.k; memoryEntitlements = t.entitlements
        }
    }
    private class Bind(val secret: ByteArray, val payload: ByteArray, val startedNs: Long)

    private var slotId: String? = null
    private var signedSlot = false // 1.20: started with this device's signed pass, taken with it
    private var takeSecret: String? = null // never leaves this object
    private var expiresAt: Instant? = null
    private var bind: Bind? = null // the checked handoff's secret and payload; memory only, dropped when the handoff ends

    /**
     * With a [payload] (at most 1024 bytes, an empty one included) the handoff is checked end to end (contract 1.17):
     * qrPayload is the "lbq2:" form and shortCode the typed form, both carrying a one-time secret the server never sees.
     */
    suspend fun startLogin(deviceLabel: String, payload: ByteArray? = null): LoginStart? {
        if (payload != null && payload.size > Binding.MAX_PAYLOAD) throw LoginBillingException("bad_request")
        // 1.20: a signed device receives the contract into its own pass; already entitled (an exempt account), there is nothing to receive.
        val signed = passStore.get() != null && passKind() == PassKind.SIGNED
        // 1.11 (as StoreDevice): one pass per device; a kept store or handoff pass is signed out first.
        if (!signed && passStore.get() != null) throw LoginBillingException("signed_in")
        if (signed) {
            val ent = storedEntitlements?.invoke() ?: memoryEntitlements ?: check().entitlements
            if (ent.isNotEmpty()) return null
        }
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
            val r = if (signed) authed("handoff/start", body, StartReply.serializer()) else wire.call("handoff/start", body, StartReply.serializer()).value
            val until = try { Instant.parse(r.expiresAt) } catch (_: DateTimeParseException) { throw LoginBillingException("internal") }
            val startedNs = nanoTime() // the 5 minutes of a checked wait count from the start answer
            forgetSlot()
            slotId = r.slotId
            signedSlot = signed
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
        val signed = signedSlot
        val body = buildJsonObject { put("slotId", id); put("takeSecret", secret); put("carrier", "bearer") }
        try {
            while (true) {
                if (b != null && nanoTime() - b.startedNs >= Binding.CHECKED_WAIT_NS) throw LoginBillingException("slot_gone")
                // 1.15 (1.34 as amended): the sign-in a signed take is made under; its re-issued pass is written only while it is still the device's.
                val at = synchronized(passStore) { signIn }
                val t = try {
                    if (signed) authed("handoff/take", body, TakeReply.serializer()) else wire.call("handoff/take", body, TakeReply.serializer()).value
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
                        if (signed) {
                            // The same login re-issued with the phone's contracts (1.20): it replaces the kept pass only while that login is still here.
                            if (signIn != at || passStore.get() == null) throw LoginBillingException("pass_changed")
                            passStore.set(pass)
                            memoryEntitlements = null
                        } else {
                            // 1.11: a pass is never replaced by a taken one; a plain device (no hook) refuses as the store device does.
                            if (beforeKeep != null) beforeKeep.invoke() else if (passStore.get() != null) throw LoginBillingException("signed_in")
                            passStore.set(pass)
                            signIn++
                            memoryKind = PassKind.HANDOFF
                            memoryK = null
                            memoryEntitlements = null
                        }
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

    override suspend fun signOut() = signOutThen { memoryKind = null; memoryK = null; memoryEntitlements = null }

    private fun forgetSlot() {
        slotId = null; signedSlot = false; takeSecret = null; expiresAt = null
        bind?.let { it.secret.fill(0); it.payload.fill(0) }
        bind = null
    }
}
