package dev.kitepon.loginbilling

import android.app.Activity
import android.content.Context
import android.os.Build
import com.android.billingclient.api.ProductDetails
import dev.kitepon.loginbilling.core.AccountStore
import dev.kitepon.loginbilling.core.Entitlement
import dev.kitepon.loginbilling.core.FileAccountStore
import dev.kitepon.loginbilling.core.FileLinkedDevicesStore
import dev.kitepon.loginbilling.core.LinkedDevice
import dev.kitepon.loginbilling.core.LinkedDevicesStore
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.LoginStart
import dev.kitepon.loginbilling.core.PassKind
import dev.kitepon.loginbilling.core.PassStore
import dev.kitepon.loginbilling.core.Receipt
import dev.kitepon.loginbilling.core.ReceiptOutcome
import dev.kitepon.loginbilling.core.ReceiptResult
import dev.kitepon.loginbilling.core.SignInResult
import dev.kitepon.loginbilling.core.StoreDevice
import dev.kitepon.loginbilling.core.WireClient

/**
 * The Android part in one object. [baseUrl] is where the product mounts the wire paths (for example "https://app.example/auth/v1"; https only,
 * http for localhost); [serverClientId] is the Google web client id the server lists as an audience.
 * Everything the library keeps on the phone (pass, k, purchase mark, linked devices) is a file under noBackupFilesDir.
 * The product calls [start] at launch and on foreground.
 */
class AndroidLoginBilling(
    context: Context,
    private val serverClientId: String,
    baseUrl: String,
    passStore: PassStore = KeystorePassStore(context),
    linked: LinkedDevicesStore = FileLinkedDevicesStore(libraryFiles(context)),
    account: AccountStore = FileAccountStore(libraryFiles(context)),
) {
    private val app = context.applicationContext
    val device = StoreDevice(WireClient(baseUrl), passStore, linked, account = account)
    val billing = PlayBilling(app, device)

    val pass: String? get() = device.pass
    val entitlements: List<Entitlement> get() = device.entitlements
    /** NONE, STORE (own Google sign-in) or HANDOFF (logged in by an iPhone's QR approval; it never buys or sends receipts). */
    val passKind: PassKind get() = device.passKind

    /** Without Play Billing (no Play Store, connection trouble) the sign-in goes on with no receipts: the pass then has no contract. */
    private suspend fun heldReceipts(all: Boolean = false): List<Receipt> =
        try { billing.receipts(all) } catch (e: LoginBillingException) { if (e.code == "billing_unavailable") emptyList() else throw e }

    /**
     * Gets a server nonce, signs in with Google (Credential Manager gets the same nonce), then the pass.
     * With [withPurchases] the purchases Play already holds go along (restore on a new install); result.receiptResults tells what the server did with each.
     */
    suspend fun signIn(activity: Activity, deviceLabel: String = Build.MODEL, withPurchases: Boolean = true, stopOthers: Boolean = false): SignInResult {
        val nonce = device.signInNonce()
        val idToken = GoogleSignIn.idToken(activity, serverClientId, nonce)
        return signedIn(withPurchases) { receipts, applied -> device.signIn("google", idToken, nonce, receipts, deviceLabel, stopOthers, applied) }
    }

    /**
     * Another account may own what was refused before, so a sign-in sends everything Play holds; afterwards the run's memory holds
     * only this sign-in's answers (an answer for the previous pass is dropped as pass_changed; contract 1.14, O1).
     */
    private suspend fun signedIn(withPurchases: Boolean, call: suspend (List<Receipt>, (SignInResult) -> Unit) -> SignInResult): SignInResult {
        // Everything Play holds, without forgetting anything first: a refused sign-in (account_mismatch, 1.16) changes nothing here.
        val receipts = if (withPurchases) heldReceipts(all = true) else emptyList()
        // Recorded under the device's sign-in guard, together with the new pass (contract 1.15, R1).
        return call(receipts) {
            billing.forget()
            billing.record(receipts, it.receiptResults)
        }
    }

    /**
     * Lost or stolen phone (contract 1.14, SEC-058): a Google sign-in that stops every other login of the account in the same call.
     * Only this phone's new pass survives. The id-only route: [signInIdOnly] with stopOthers = true.
     */
    suspend fun stopAllOthers(activity: Activity, deviceLabel: String = Build.MODEL): SignInResult {
        device.checkStoreDevice()
        return signIn(activity, deviceLabel, withPurchases = true, stopOthers = true)
    }

    /** Id-only route, step 1: [webClientId] is the dedicated web client of that route (the server's googleCode.clientId). */
    suspend fun authorizeIdOnly(activity: Activity, webClientId: String): GoogleAuthCode.Step = GoogleAuthCode.authorize(activity, webClientId)

    /** Id-only route, step 2: the code from [authorizeIdOnly] or [GoogleAuthCode.codeFrom]. Same K as [signIn] for the same Google account. */
    suspend fun signInIdOnly(serverAuthCode: String, deviceLabel: String = Build.MODEL, withPurchases: Boolean = true, stopOthers: Boolean = false): SignInResult =
        signedIn(withPurchases) { receipts, applied -> device.signInWithAuthCode(serverAuthCode, receipts, deviceLabel, stopOthers, applied) }

    suspend fun productDetails(productIds: List<String>, subscription: Boolean) = billing.productDetails(productIds, subscription)

    /**
     * Needs a sign-in first: with no pass this throws pass_invalid before the billing flow opens.
     * The server's word on that purchase (see [PlayBilling.purchase]); null: cancelled or still pending.
     */
    suspend fun purchase(activity: Activity, productDetails: ProductDetails, offerToken: String? = null): ReceiptOutcome? =
        billing.purchase(activity, productDetails, offerToken)

    /** Product ids of purchases on this device the server answered other_account in the last send (contract 1.13); empty when none. */
    val otherAccountProducts: List<String> get() = billing.otherAccountProducts

    /** Sends every purchase Play holds. With a handoff pass: nothing is sent, null. */
    suspend fun refresh(): ReceiptResult? = if (device.passKind == PassKind.HANDOFF) null else billing.refresh()

    /**
     * Call at launch and on foreground: connects Play Billing, so purchases that complete later or outside the app are heard,
     * and sends every purchase held now (refresh). Safe to repeat. Signed out or a handoff pass: does nothing and returns null.
     */
    suspend fun start(): ReceiptResult? = if (device.passKind != PassKind.STORE) null else billing.send(heldReceipts())

    /**
     * Being logged in by an iPhone of the same person (contract 1.10): show [LoginStart.qrPayload] as a QR, the short code and the check number,
     * then call [waitForPass]. Refused with signed_in while a pass is kept: sign out first.
     * With a [payload] (at most 1024 bytes) the handoff is checked end to end (contract 1.17): the QR and the typed code carry a one-time secret.
     */
    suspend fun startLogin(deviceLabel: String = Build.MODEL, payload: ByteArray? = null): LoginStart = device.startLogin(deviceLabel, payload)

    /** Polls until the other phone confirmed, then keeps the handoff pass; slot_gone when the 5 minutes ran out. A checked handoff answers the approving phone's payload (binding_failed keeps no pass), else null. */
    suspend fun waitForPass(): ByteArray? = device.waitForPass()

    suspend fun scanQr(): String? = QrScanner.scan(app)

    /** [payload] is a scanned QR payload or a typed short code; [confirm] is the product's own screen. Returns the issued pass id, or null if declined. */
    suspend fun approveQr(payload: String, confirm: suspend (deviceLabel: String, checkNumber: String) -> Boolean): String? = device.approve(payload, confirm)

    /** Checked handoff (contract 1.17): [confirm] also gets the starting device's payload after its tag was verified; [ownPayload] goes back to the starting device. */
    suspend fun approveQr(payload: String, ownPayload: ByteArray?, confirm: suspend (deviceLabel: String, checkNumber: String, starterPayload: ByteArray?) -> Boolean): String? = device.approve(payload, ownPayload, confirm)

    fun linkedDevices(): List<LinkedDevice> = device.linkedDevices()

    suspend fun stop(passId: String) = device.stop(passId)


    /** For the product's own HTTP stack (contract 1.8; docs/own-http-stack.md). */
    fun passHeader(url: String): String? = device.passHeader(url)
    fun noteResponse(url: String, status: Int, header: (String) -> String?, errorCode: String? = null, sent: String? = null) =
        device.noteResponse(url, status, header, errorCode, sent)

    /** A request to the product's own routes (base origin only) with the pass; a renewed pass is kept (contract 1.7). */
    suspend fun authorizedRequest(url: String, method: String = "GET", body: String? = null, contentType: String = "application/json") =
        device.authorizedRequest(url, method, body, contentType)

    /** Removes pass, k, purchase mark and the linked-device list. If the call did not reach the server everything stays, so it can be retried. */
    suspend fun signOut() {
        device.signOut()
        billing.forget()
    }
}
