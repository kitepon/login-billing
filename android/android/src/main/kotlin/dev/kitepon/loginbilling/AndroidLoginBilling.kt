package dev.kitepon.loginbilling

import android.app.Activity
import android.content.Context
import android.os.Build
import com.android.billingclient.api.ProductDetails
import dev.kitepon.loginbilling.core.Entitlement
import dev.kitepon.loginbilling.core.LinkedDevice
import dev.kitepon.loginbilling.core.LinkedDevicesStore
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.PassStore
import dev.kitepon.loginbilling.core.ReceiptResult
import dev.kitepon.loginbilling.core.SignInResult
import dev.kitepon.loginbilling.core.StoreDevice
import dev.kitepon.loginbilling.core.WireClient
import java.security.SecureRandom
import java.util.Base64

/**
 * The Android part in one object. [baseUrl] is where the product mounts the wire paths (for example "https://app.example/auth/v1");
 * [serverClientId] is the Google web client id the server lists as an audience.
 */
class AndroidLoginBilling(
    context: Context,
    private val serverClientId: String,
    baseUrl: String,
    passStore: PassStore = KeystorePassStore(context),
    private val linked: LinkedDevicesStore = PrefsLinkedDevicesStore(context),
) {
    private val app = context.applicationContext
    // K is the purchase mark (it goes to Google with every purchase), not a secret, so plain app storage is enough.
    private val prefs = app.getSharedPreferences("login_billing", Context.MODE_PRIVATE)
    val device = StoreDevice(WireClient(baseUrl), passStore, linked)
    val billing = PlayBilling(app, device)

    val pass: String? get() = device.pass
    val entitlements: List<Entitlement> get() = device.entitlements

    /** Google sign-in, then the pass. With [withPurchases] the purchases Play already holds go along (restore on a new install). */
    suspend fun signIn(activity: Activity, deviceLabel: String = Build.MODEL, withPurchases: Boolean = true): SignInResult {
        val nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16).also { SecureRandom().nextBytes(it) })
        val idToken = GoogleSignIn.idToken(activity, serverClientId, nonce)
        val receipts = if (withPurchases) billing.receipts() else emptyList()
        val result = try {
            device.signIn("google", idToken, nonce, receipts, deviceLabel)
        } catch (e: LoginBillingException) {
            // A purchase on this Play account that belongs to another login must not block this login; sign in without it.
            if (e.code != "receipt_other_account" || receipts.isEmpty()) throw e
            device.signIn("google", idToken, nonce, emptyList(), deviceLabel)
        }
        prefs.edit().putString("k", result.k).apply()
        return result
    }

    /** Id-only route, step 1: [webClientId] is the dedicated web client of that route (the server's googleCode.clientId). */
    suspend fun authorizeIdOnly(activity: Activity, webClientId: String): GoogleAuthCode.Step = GoogleAuthCode.authorize(activity, webClientId)

    /** Id-only route, step 2: the code from [authorizeIdOnly] or [GoogleAuthCode.codeFrom]. Same K as [signIn] for the same Google account. */
    suspend fun signInIdOnly(serverAuthCode: String, deviceLabel: String = Build.MODEL, withPurchases: Boolean = true): SignInResult {
        val receipts = if (withPurchases) billing.receipts() else emptyList()
        // An auth code is single use: on receipt_other_account the caller starts again with withPurchases = false.
        val result = device.signInWithAuthCode(serverAuthCode, receipts, deviceLabel)
        prefs.edit().putString("k", result.k).apply()
        return result
    }

    suspend fun productDetails(productIds: List<String>, subscription: Boolean) = billing.productDetails(productIds, subscription)

    /** Needs a sign-in first (K is the mark). Null: cancelled or still pending. */
    suspend fun purchase(activity: Activity, productDetails: ProductDetails, offerToken: String? = null): ReceiptResult? {
        val k = prefs.getString("k", null) ?: throw LoginBillingException("pass_invalid")
        return billing.purchase(activity, productDetails, k, offerToken)
    }

    suspend fun refresh(): ReceiptResult = billing.refresh()

    suspend fun scanQr(): String? = QrScanner.scan(app)

    /** [payload] is a scanned QR payload or a typed short code; [confirm] is the product's own screen. Returns the issued pass id, or null if declined. */
    suspend fun approveQr(payload: String, confirm: suspend (deviceLabel: String, checkNumber: String) -> Boolean): String? = device.approve(payload, confirm)

    fun linkedDevices(): List<LinkedDevice> = linked.list()

    suspend fun stop(passId: String) = device.stop(passId)

    suspend fun stopAllOthers() = device.stopAllOthers()

    suspend fun signOut() {
        device.signOut()
        prefs.edit().remove("k").apply()
    }
}
