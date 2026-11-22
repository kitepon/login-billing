package dev.kitepon.loginbilling

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.activity.result.ActivityResultCaller
import androidx.activity.result.ActivityResultLauncher
import androidx.browser.auth.AuthTabIntent
import androidx.browser.customtabs.CustomTabsClient
import androidx.browser.customtabs.CustomTabsIntent
import dev.kitepon.loginbilling.core.ApproveResult
import dev.kitepon.loginbilling.core.CheckAnswer
import dev.kitepon.loginbilling.core.WebTake
import com.android.billingclient.api.ProductDetails
import dev.kitepon.loginbilling.core.AccountStore
import dev.kitepon.loginbilling.core.Entitlement
import dev.kitepon.loginbilling.core.FileAccountStore
import dev.kitepon.loginbilling.core.FileLinkedDevicesStore
import dev.kitepon.loginbilling.core.LinkedDevice
import dev.kitepon.loginbilling.core.LinkedDevicesStore
import dev.kitepon.loginbilling.core.SignOutResult
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.LoginStart
import dev.kitepon.loginbilling.core.PassKind
import dev.kitepon.loginbilling.core.PassStore
import dev.kitepon.loginbilling.core.Receipt
import dev.kitepon.loginbilling.core.ReceiptOutcome
import dev.kitepon.loginbilling.core.ReceiptResult
import dev.kitepon.loginbilling.core.SignInResult
import dev.kitepon.loginbilling.core.HomeConnection
import dev.kitepon.loginbilling.core.StoreDevice
import dev.kitepon.loginbilling.core.WireClient

/**
 * The Android part in one object. [baseUrl] is where the product mounts the wire paths (for example "https://app.example/auth/v1"; https only,
 * http for localhost); [serverClientId] is the Google web client id the server lists as an audience.
 * Everything the library keeps on the phone (pass, k, purchase mark, linked devices) is a file under noBackupFilesDir.
 * The product calls [start] at launch and on foreground.
 * [webReturn] (contract 1.20, web sign-in with Apple): the return address the operator lists, a verified https App Link of this app
 * ("https://app.example/lb/return") or a scheme only the Auth Tab sees ("dev.example.app:/lb"); null when the app does not sign in by the web way.
 * [storageName] (contract 1.24): one instance per deployment, each with its own name ([a-z0-9_]{1,40}); the stores not given live under it.
 * The default keeps the place of every earlier version. A foreign instance (another product's deployment) only calls [signInWeb] with
 * "google" or "apple" and never [signIn] or [purchase]; its [serverClientId] is not used. Give each instance its own [webReturn], register
 * each in onCreate, and hand a verified link's intent to each instance's [onWebReturn]: only the one waiting for that address takes it.
 */
class AndroidLoginBilling(
    context: Context,
    private val serverClientId: String,
    baseUrl: String,
    passStore: PassStore? = null,
    linked: LinkedDevicesStore? = null,
    account: AccountStore? = null,
    private val webReturn: String? = null,
    storageName: String = DEFAULT_STORAGE,
) {
    private val app = context.applicationContext
    val device = StoreDevice(
        WireClient(baseUrl),
        passStore ?: KeystorePassStore(context, storageName = storageName),
        linked ?: FileLinkedDevicesStore(libraryFiles(context, storageName)),
        account = account ?: FileAccountStore(libraryFiles(context, storageName)),
    )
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
     * Contract 1.25, for a dev server only (compile the call into debug builds only): the normal sign-in, with an id token the dev server made
     * for the server's nonce in place of the Credential Manager sheet. [idToken] gets the nonce and answers the token for [provider]
     * ("google" or "apple"); with [withPurchases] what Play holds goes along as with [signIn]. The pass is a store pass. With [stopOthers]
     * it is the stop-all-others sign-in, as [stopAllOthers] without its sheet.
     */
    suspend fun signInForTesting(provider: String, idToken: suspend (String) -> String, deviceLabel: String = Build.MODEL, withPurchases: Boolean = true, stopOthers: Boolean = false): SignInResult =
        signedIn(withPurchases) { receipts, applied -> device.signInForTesting(provider, idToken, receipts, deviceLabel, stopOthers, applied) }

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

    /** Sends every purchase Play holds. With a handoff or signed pass: nothing is sent, null. */
    // A handoff or (1.20) signed pass never sends receipts: only a store pass's own purchases are this device's to send.
    suspend fun refresh(): ReceiptResult? = if (device.passKind == PassKind.HANDOFF || device.passKind == PassKind.SIGNED) null else billing.refresh()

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
    // 1.20: a signed pass (web sign-in with Apple) receives the contract of the person's iPhone into itself; null when already entitled.
    suspend fun startLogin(deviceLabel: String = Build.MODEL, payload: ByteArray? = null): LoginStart? = device.startLogin(deviceLabel, payload)

    /** Polls until the other phone confirmed, then keeps the handoff pass; slot_gone when the 5 minutes ran out. A checked handoff answers the approving phone's payload (binding_failed keeps no pass), else null. */
    suspend fun waitForPass(): ByteArray? = device.waitForPass()

    suspend fun scanQr(): String? = QrScanner.scan(app)

    /** [payload] is a scanned QR payload or a typed short code; [confirm] is the product's own screen. Returns the issued pass id, or null if declined. */
    @Deprecated("Use approve, which also answers NotNeeded (contract 1.20)")
    suspend fun approveQr(payload: String, confirm: suspend (deviceLabel: String, checkNumber: String) -> Boolean): String? =
        (device.approveQr(payload, null) { l, n, _ -> confirm(l, n) } as? ApproveResult.Approved)?.passId

    /** Checked handoff (contract 1.17): [confirm] also gets the starting device's payload after its tag was verified; [ownPayload] goes back to the starting device. */
    @Deprecated("Use approve, which also answers NotNeeded (contract 1.20)")
    suspend fun approveQr(payload: String, ownPayload: ByteArray?, confirm: suspend (deviceLabel: String, checkNumber: String, starterPayload: ByteArray?) -> Boolean): String? =
        (device.approveQr(payload, ownPayload, confirm) as? ApproveResult.Approved)?.passId

    /**
     * Contract 1.20: approves a QR or typed code. Approved (the issued pass id), Declined, or NotNeeded (the other device already has access;
     * show it so, never as a failure). A code of another account is account_mismatch. [ownPayload] and the starter's payload: contract 1.17.
     */
    suspend fun approve(payload: String, ownPayload: ByteArray? = null, confirm: suspend (deviceLabel: String, checkNumber: String, starterPayload: ByteArray?) -> Boolean): ApproveResult =
        device.approveQr(payload, ownPayload, confirm)

    /** Contract 1.20: a one-use code for the user's own server at [audience] (scheme://host[:port], the address this app connects to). */
    suspend fun proveStart(audience: String, nonce: String, ticketFor: String? = null): String = device.proveStart(audience, nonce, ticketFor)

    /** Contract 1.21: this app's session at one user's own home server ([store]: the product's, one per home server; docs/function-diagram.md "Home calls"). */
    fun homeConnection(store: PassStore, reproveEvery: java.time.Duration = java.time.Duration.ofDays(7)) = HomeConnection(store, ::proveStart, reproveEvery)

    /** Contract 1.20: the public face of the kept pass (k, kind, passId, entitlements). */
    suspend fun check(): CheckAnswer = device.check()

    private var authTab: ActivityResultLauncher<Intent>? = null
    @Volatile private var pendingReturn: AuthTabReturn? = null

    /**
     * Contract 1.20, a product duty: call in the activity's onCreate (before it is started) so the Auth Tab can hand the web sign-in's
     * return to this app.
     */
    fun registerWebReturn(activity: ActivityResultCaller) {
        authTab = AuthTabIntent.registerActivityResultLauncher(activity) { r -> pendingReturn?.let { authTabResult(it, r.resultCode, r.resultUri?.toString()) } }
    }

    /** Contract 1.20, a product duty where the browser has no Auth Tab: hand the App Link intent over. True when it was this login's return. */
    fun onWebReturn(intent: Intent?): Boolean = intent?.data?.toString()?.let { pendingReturn?.complete(it) } ?: false

    /**
     * Contract 1.20: signs in with Apple (the provider this part has no sheet for) in the Auth Tab, or a Custom Tab where the browser has none.
     * Needs [webReturn] and [registerWebReturn]. The person's cancel is signin_cancelled; no return before the login's end is return_not_received.
     */
    suspend fun signInWeb(activity: Activity, provider: String = "apple", stopOthers: Boolean = false): WebTake {
        val address = webReturn ?: throw LoginBillingException("bad_request")
        val ret = AuthTabReturn(address)
        pendingReturn = ret
        try {
            return device.signInWeb(provider, ret, { url -> openAuthTab(activity, Uri.parse(url), Uri.parse(address), ret) }, stopOthers)
        } finally {
            if (pendingReturn === ret) pendingReturn = null
        }
    }

    /**
     * t4v (BellTeam's device run on 0.11.0): with the launcher registered, the Auth Tab intent is always used. Where the browser has no Auth Tab
     * it opens a Custom Tab itself, and closing that tab still answers RESULT_CANCELED, so the login ends at once. A scheme return needs a real
     * Auth Tab (in a Custom Tab it would go through the OS, where another app could claim it; contract 1.20), so without one the login ends
     * with return_not_received at once, never opened. Only without a registered launcher does an https return go to a plain Custom Tab
     * (the App Link comes back through onWebReturn; a closed tab is then only noticed at the login's end).
     */
    private fun openAuthTab(activity: Activity, url: Uri, ret: Uri, pending: AuthTabReturn) {
        val launcher = authTab
        val https = ret.scheme == "https"
        val authTabThere = CustomTabsClient.getPackageName(activity, null)?.let { CustomTabsClient.isAuthTabSupported(activity, it) } == true
        when (webLaunch(launcherRegistered = launcher != null, https = https, authTabSupported = authTabThere)) {
            WebLaunch.AUTH_TAB -> {
                val tab = AuthTabIntent.Builder().build()
                if (https) tab.launch(launcher!!, url, ret.host!!, ret.path.takeUnless { it.isNullOrEmpty() } ?: "/") else tab.launch(launcher!!, url, ret.scheme!!)
            }
            WebLaunch.CUSTOM_TAB -> CustomTabsIntent.Builder().build().launchUrl(activity, url)
            WebLaunch.NONE -> pending.notReceived()
        }
    }

    fun linkedDevices(): List<LinkedDevice> = device.linkedDevices()

    suspend fun stop(passId: String) = device.stop(passId)


    /** For the product's own HTTP stack (contract 1.8; docs/own-http-stack.md). */
    fun passHeader(url: String): String? = device.passHeader(url)
    fun noteResponse(url: String, status: Int, header: (String) -> String?, errorCode: String? = null, sent: String? = null) =
        device.noteResponse(url, status, header, errorCode, sent)

    /** A request to the product's own routes (base origin only) with the pass; a renewed pass is kept (contract 1.7). */
    suspend fun authorizedRequest(url: String, method: String = "GET", body: String? = null, contentType: String = "application/json") =
        device.authorizedRequest(url, method, body, contentType)

    /** Removes pass, k, purchase mark and the linked-device list, also when the call did not reach the server (contract 1.31); the result says whether it did. */
    suspend fun signOut(): SignOutResult = device.signOut().also { billing.forget() }
}
