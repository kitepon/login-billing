package dev.kitepon.loginbilling

import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.activity.result.ActivityResultCaller
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.browser.customtabs.CustomTabsIntent
import com.android.billingclient.api.AcknowledgePurchaseParams
import com.android.billingclient.api.BillingClient
import com.android.billingclient.api.BillingClientStateListener
import com.android.billingclient.api.BillingFlowParams
import com.android.billingclient.api.BillingResult
import com.android.billingclient.api.PendingPurchasesParams
import com.android.billingclient.api.ProductDetails
import com.android.billingclient.api.Purchase
import com.android.billingclient.api.QueryProductDetailsParams
import com.android.billingclient.api.QueryPurchasesParams
import com.android.billingclient.api.acknowledgePurchase
import com.android.billingclient.api.queryProductDetails
import com.android.billingclient.api.queryPurchasesAsync
import dev.kitepon.loginbilling.core.AuthTabOpener
import dev.kitepon.loginbilling.core.GoogleTokenSource
import dev.kitepon.loginbilling.core.HttpJwksFetcher
import dev.kitepon.loginbilling.core.JwksFetcher
import dev.kitepon.loginbilling.core.KeyholeClient
import dev.kitepon.loginbilling.core.KeyholeEntry
import dev.kitepon.loginbilling.core.LocalAnswered
import dev.kitepon.loginbilling.core.TeamPurchase
import dev.kitepon.loginbilling.core.LocalKeyholes
import dev.kitepon.loginbilling.core.LocalConfig
import dev.kitepon.loginbilling.core.LocalForm
import dev.kitepon.loginbilling.core.LocalOutcome
import dev.kitepon.loginbilling.core.LocalPaid
import dev.kitepon.loginbilling.core.LocalSignIn
import dev.kitepon.loginbilling.core.LocalRequest
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.PassStore
import dev.kitepon.loginbilling.core.PhoneReply
import dev.kitepon.loginbilling.core.appleWebTokens
import dev.kitepon.loginbilling.core.isBrowserQR
import dev.kitepon.loginbilling.core.isCodeQR
import dev.kitepon.loginbilling.core.parseQr
import java.lang.ref.WeakReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.coroutines.resume

/** A paid Play purchase of this device, as the proof the wanting device checks (verifyPlayPurchase); token and signature stay out of toString. */
data class OwnPurchase(val originalJson: String, val signature: String, val products: List<String>, val purchaseToken: String) {
    override fun toString() = "OwnPurchase($products)"
}

/** What [ownOf] needs from a Play `Purchase`. */
internal class Held(val own: OwnPurchase, val purchased: Boolean, val acknowledged: Boolean)

internal fun Purchase.held() = Held(OwnPurchase(originalJson, signature, products, purchaseToken), purchaseState == Purchase.PurchaseState.PURCHASED, isAcknowledged)

/**
 * Only PURCHASED ones count (a pending purchase has nothing to prove yet). One PURCHASED and not acknowledged is acknowledged here
 * (1.36: there is no server to do it, and Google refunds one not acknowledged within three days); a failed
 * acknowledge leaves the purchase in the answer, and the next call tries again.
 */
internal suspend fun ownOf(held: List<Held>, acknowledge: suspend (String) -> Unit): List<OwnPurchase> =
    held.filter { it.purchased }.onEach { h ->
        if (!h.acknowledged) try { acknowledge(h.own.purchaseToken) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }.map { it.own }

/** Play reports a refused acknowledge in its result, not by throwing. */
internal fun checkAcknowledged(result: BillingResult) {
    if (result.responseCode != BillingClient.BillingResponseCode.OK) throw LoginBillingException("billing_unavailable")
}

/** The storage name of the local form's own folder and key alias (1.36). */
const val DEFAULT_LOCAL_STORAGE = "login_billing_local"

private const val ACCESS_LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK" // API 37; not in compileSdk 36

/** The purchase to send a wanting device: the first that is of a product its rules name, else none (it would refuse any other as product_unknown). */
/**
 * 0.31.7: the phone's reply by the provider it is signed in with. Google: the Play proof (or none) with a fresh Google token as before. Apple: no Play query and no Google token (a Play proof answers only a
 * Google request, 1.48): `none`, with an Apple web token when the reply will carry an add (1.48 K1; a failure of that sign-in ends the answer with its code, the add is not dropped).
 */
internal suspend fun phoneReply(provider: String, ptNeeded: Boolean, own: suspend () -> OwnPurchase?, googlePt: suspend () -> String, applePt: suspend () -> String): PhoneReply {
    if (provider == "apple") return PhoneReply("none", pt = if (ptNeeded) applePt() else null)
    val purchase = own()
    // 1.48 K1: a reply that will carry an add carries a fresh token (made with the add's nonce) also when it says none.
    // A none reply whose token cannot be made goes as a plain none (no add), as on apple.
    return if (purchase == null) PhoneReply("none", pt = if (ptNeeded) try { googlePt() } catch (_: LoginBillingException) { null } else null)
    else PhoneReply("google", data = purchase.originalJson, sig = purchase.signature, pt = googlePt())
}

internal fun forRequest(own: List<OwnPurchase>, products: List<String>?): OwnPurchase? =
    own.firstOrNull { p -> products == null || p.products.any { it in products } }

/**
 * The local form on Android (contract 1.36, docs/local-form.md): the wanting-device role (signInLocal, makeRequest, paidUntil, signOutLocal, all
 * in [LocalForm]), the phone's role (answer) and the device's own Play Billing, with no account (no obfuscated account id) and no server.
 * [config]'s audiences must include [serverClientId], the Google web client id the tokens are made for. What the device keeps (provider, subject,
 * the accepted reply) is sealed with an Android Keystore key under [storageName]. Apple (1.46): with [LocalConfig.appleWeb] given, signInLocal("apple") and
 * makeRequest("apple") sign in with Apple's web sign-in in Chrome's Auth Tab (1.76; a Custom Tab where there is none); without it they are refused (provider_unsupported). A phone signed in with either provider answers a
 * request of its own provider and subject; any other ends other_account. Not unit-testable (needs Play services and
 * Credential Manager); the acknowledge rule is tested through [ownOf], the purchase choice through [forRequest], the rest in :core.
 */
class AndroidLocal(
    context: Context,
    private val serverClientId: String,
    private val config: LocalConfig,
    store: PassStore? = null,
    storageName: String = DEFAULT_LOCAL_STORAGE,
    jwks: JwksFetcher = HttpJwksFetcher(),
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
    /** 1.46: the app's own log on this device; each Apple return writes one line (time, fields, Apple's code), never a token or subject. */
    log: (String) -> Unit = {},
    /** 1.47 (docs/keyholes.md): the keyholes of the QR exchange; null for none. As the wanting device the hello carries the key and role (1.48: the key of the sign-in's account, bound by the library), and [LocalRequest.add] holds the parent's add; as a parent phone the reply carries one. */
    keyholes: LocalKeyholes? = null,
) {
    init { require(serverClientId in config.audiences) { "serverClientId must be one of config.audiences" } }

    @Volatile private var activity = WeakReference<Activity>(null)
    private val tokens = GoogleTokenSource { nonce ->
        GoogleSignIn.idToken(activity.get() ?: throw LoginBillingException("signin_failed"), serverClientId, nonce)
    }
    private val appleTokens = config.appleWeb?.let { web ->
        appleWebTokens(web, openBrowser = { url -> CustomTabsIntent.Builder().build().launchUrl(activity.get() ?: throw LoginBillingException("signin_failed"), Uri.parse(url)) }, log = log,
            authTab = AuthTabOpener { url, host, path -> openAuthTab(activity.get() ?: throw LoginBillingException("signin_failed"), url, host, path) })
    }
    private val form = LocalForm(config, tokens, appleTokens, store ?: KeystorePassStore(context, storageName = storageName), jwks, keyholes = keyholes, log = log)
    private val permission = LocalNetworkPermission()

    /** A product duty, in the activity's onCreate (before it starts): lets the part ask for ACCESS_LOCAL_NETWORK where the platform requires it (API 37+, target 37+). */
    fun registerLocalNetwork(caller: ActivityResultCaller) = permission.register(caller)

    /** Google; Apple too when [LocalConfig.appleWeb] is given (else provider_unsupported). Keeps provider and subject. */
    suspend fun signInLocal(activity: Activity, provider: String) {
        this.activity = WeakReference(activity)
        form.signInLocal(provider)
    }

    /** Recover the same entry after checking the account bound to the original device key. */
    suspend fun recoverParent(activity: Activity, provider: String, client: KeyholeClient): KeyholeEntry {
        this.activity = WeakReference(activity)
        return form.recoverParent(provider, client)
    }

    /** Answer a pasted replacement code without opening a scanner or checking Play Billing. */
    suspend fun answerReplacementCode(activity: Activity, text: String, confirm: suspend (role: String) -> Boolean): String? {
        this.activity = WeakReference(activity)
        return form.answerReplacementCode(text, confirm)
    }

    /**
     * The wanting-device role: show [LocalRequest.qr], then [LocalRequest.awaitPaid]. "google" (or "apple", 1.46) signs in itself (a fresh token made for this request, also with
     * nothing kept: never signin_required) and a subject other than the kept one replaces it when the reply is accepted (1.38).
     */
    suspend fun makeRequest(activity: Activity, provider: String, handOver: Boolean = false, parentAppId: String? = null, wantingAppId: String? = null): LocalRequest {
        this.activity = WeakReference(activity)
        permission.ensure(activity)
        return form.makeRequest(provider, handOver, parentAppId, wantingAppId) // 1.60: [LocalRequest.code] is the join link to [parentAppId] (else this app's own id); 1.62: its return link opens [wantingAppId] (else this app)
    }

    /** Gets a sign-in for this request's bound join code using the current activity. */
    suspend fun boundCode(activity: Activity, request: LocalRequest): String {
        this.activity = WeakReference(activity)
        return request.boundCode()
    }

    /** 1.60: the wanting device takes the phone's reply from a return link (opened in this app, or pasted); the request ends as if taken over the LAN. See [LocalForm.take]. */
    suspend fun take(text: String): LocalOutcome = form.take(text)

    fun paidUntil(): LocalPaid? = form.paidUntil()

    /** 1.48 11.10: whether this device is signed in, with which provider, and the account's hash (never the subject). */
    fun keptSignIn(): LocalSignIn? = form.keptSignIn()

    fun signOutLocal() = form.signOutLocal()

    /**
     * The phone's role: reads [qr], connects to the wanting device, checks its token and that it is this phone's own account (other_account),
     * asks [confirm], then sends this phone's Play purchase with a fresh Google token (a silent sign-in, else the chooser unless it was cancelled) or says none. A request with no token
     * (no hash in the QR, no t in the hello) is request_invalid; one with an Apple token is other_account.
     */
    suspend fun answer(activity: Activity, qr: String, confirm: suspend () -> Boolean): LocalAnswered = answerWithRole(activity, qr) { confirm() }

    /** 1.54: [answer] whose confirm receives the hello's role, "parent" (a hand-over of the parent role) or "child"; null when the hello carried none. */
    suspend fun answerWithRole(activity: Activity, qr: String, confirm: suspend (role: String?) -> Boolean): LocalAnswered {
        if (isBrowserQR(qr)) return answerBrowser(qr) { confirm(it) }
        this.activity = WeakReference(activity)
        val reply: suspend (String, Boolean) -> PhoneReply = { nonce, ptNeeded ->
            phoneReply(
                provider = keptSignIn()?.provider ?: throw LoginBillingException("signin_required"), ptNeeded = ptNeeded,
                own = { forRequest(ownPurchases(), config.play?.products) },
                googlePt = { replyToken { GoogleSignIn.idToken(activity, serverClientId, nonce, it) } },
                applePt = { (appleTokens ?: throw LoginBillingException("provider_unsupported")).token(nonce) },
            )
        }
        if (isCodeQR(qr)) {
            // 1.60: a join code: the LAN is only tried, so a refused local-network permission is no error here: the answer ends with the return link
            try { permission.ensure(activity) } catch (_: LoginBillingException) {}
            return form.answerCode(qr, confirm, reply)
        }
        val parsed = parseQr(qr)
        permission.ensure(activity)
        return form.answerWithRole(parsed, confirm, reply)
    }

    /**
     * 1.57: the phone's role for a browser's QR (a join link with lbw1; [answer] and [answerWithRole] route it here): checks the browser's token and that it is this phone's own account,
     * asks [confirm] for role "child", and sends the signed add of the browser's key to the product's server through [LocalKeyholes.admit]. No local-network permission, no purchase, no Play Billing.
     * Taken once admitted; Declined when [confirm] said no. Errors carry codes only (qr_invalid, request_invalid, request_expired, other_request, signin_required, other_account, no_key, admit_missing).
     */
    suspend fun answerBrowser(qr: String, confirm: suspend (role: String) -> Boolean): LocalAnswered = form.answerBrowser(qr, confirm)

    @Volatile private var pending: CompletableDeferred<List<OwnPurchase>?>? = null
    private val connecting = Mutex()
    private val client = BillingClient.newBuilder(context.applicationContext)
        .setListener { result, purchases -> onUpdated(result, purchases.orEmpty()) }
        .enablePendingPurchases(PendingPurchasesParams.newBuilder().enableOneTimeProducts().build())
        .enableAutoServiceReconnection()
        .build()

    private suspend fun connect() = connecting.withLock {
        if (client.isReady) return@withLock
        val code = suspendCancellableCoroutine { cont ->
            client.startConnection(object : BillingClientStateListener {
                override fun onBillingSetupFinished(result: BillingResult) { if (cont.isActive) cont.resume(result.responseCode) }
                override fun onBillingServiceDisconnected() {}
            })
        }
        if (code != BillingClient.BillingResponseCode.OK) throw LoginBillingException("billing_unavailable")
    }

    private suspend fun acknowledge(token: String) {
        checkAcknowledged(client.acknowledgePurchase(AcknowledgePurchaseParams.newBuilder().setPurchaseToken(token).build()))
    }

    suspend fun productDetails(productIds: List<String>, subscription: Boolean): List<ProductDetails> {
        connect()
        val type = if (subscription) BillingClient.ProductType.SUBS else BillingClient.ProductType.INAPP
        val products = productIds.map { QueryProductDetailsParams.Product.newBuilder().setProductId(it).setProductType(type).build() }
        val r = client.queryProductDetails(QueryProductDetailsParams.newBuilder().setProductList(products).build())
        if (r.billingResult.responseCode != BillingClient.BillingResponseCode.OK) throw LoginBillingException("billing_unavailable")
        return r.productDetailsList.orEmpty()
    }

    /**
     * 0.27.2 (12.5): what the team's date needs of this device's own purchases: the token each carries (obfuscatedProfileId) and whether it renews. Only paid ones; nothing is acknowledged here.
     * Give it to `TeamClient.writeUntilIfDue(team, teamPurchases())`.
     */
    suspend fun teamPurchases(): List<TeamPurchase> {
        connect()
        return listOf(BillingClient.ProductType.SUBS, BillingClient.ProductType.INAPP).flatMap { type ->
            val r = client.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(type).build())
            if (r.billingResult.responseCode != BillingClient.BillingResponseCode.OK) throw LoginBillingException("billing_unavailable")
            r.purchasesList.filter { it.purchaseState == Purchase.PurchaseState.PURCHASED }.map { TeamPurchase(it.accountIdentifiers?.obfuscatedProfileId, it.isAutoRenewing) }
        }
    }

    /** Every paid purchase Play holds for this device (subscriptions and one-time products); the unacknowledged ones are acknowledged first. */
    suspend fun ownPurchases(): List<OwnPurchase> {
        connect()
        val held = listOf(BillingClient.ProductType.SUBS, BillingClient.ProductType.INAPP).flatMap { type ->
            val r = client.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(type).build())
            if (r.billingResult.responseCode != BillingClient.BillingResponseCode.OK) throw LoginBillingException("billing_unavailable")
            r.purchasesList.map { it.held() }
        }
        return ownOf(held, ::acknowledge)
    }

    /**
     * Opens the Play purchase screen with no account mark. Answers the paid purchase of [productDetails], acknowledged (a failed acknowledge is tried again by the next call);
     * null when nothing was bought yet (cancelled, or pending: ownPurchases() has it once it completes).
     * A subscription needs an offer; without [offerToken] the first offer is used.
     */
    suspend fun purchase(activity: Activity, productDetails: ProductDetails, offerToken: String? = null, teamToken: String? = null): OwnPurchase? {
        connect()
        val offer = offerToken ?: productDetails.subscriptionOfferDetails?.firstOrNull()?.offerToken
        val item = BillingFlowParams.ProductDetailsParams.newBuilder().setProductDetails(productDetails).apply { offer?.let { setOfferToken(it) } }.build()
        // 0.27.2 (12.5): a purchase for a team carries the team's token ([dev.kitepon.loginbilling.core.TeamClient.teamToken]) as Play's obfuscatedProfileId; one made without it pays no team
        val params = BillingFlowParams.newBuilder().setProductDetailsParamsList(listOf(item)).apply { teamToken?.let { setObfuscatedProfileId(it) } }.build()
        val waiter = CompletableDeferred<List<OwnPurchase>?>()
        pending = waiter
        if (client.launchBillingFlow(activity, params).responseCode != BillingClient.BillingResponseCode.OK) {
            pending = null
            throw LoginBillingException("purchase_failed")
        }
        return waiter.await()?.firstOrNull { productDetails.productId in it.products }
    }

    // Also runs for purchases that finish later (pending ones) or outside the app: they are acknowledged although no purchase() call waits.
    private fun onUpdated(result: BillingResult, purchases: List<Purchase>) {
        val waiter = pending
        pending = null
        val held = purchases.map { it.held() }
        scope.launch {
            try {
                when (result.responseCode) {
                    BillingClient.BillingResponseCode.OK -> waiter?.complete(ownOf(held, ::acknowledge))
                    BillingClient.BillingResponseCode.USER_CANCELED -> waiter?.complete(null)
                    else -> waiter?.completeExceptionally(LoginBillingException("purchase_failed"))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                waiter?.completeExceptionally(LoginBillingException("purchase_failed"))
            }
        }
    }
}

/** Where the platform requires it (the device runs API 37 or later and the app targets it), asks for ACCESS_LOCAL_NETWORK once; refused: local_network_denied. */
internal class LocalNetworkPermission {
    @Volatile private var launcher: ActivityResultLauncher<String>? = null
    @Volatile private var waiting: CompletableDeferred<Boolean>? = null

    fun register(caller: ActivityResultCaller) {
        launcher = caller.registerForActivityResult(ActivityResultContracts.RequestPermission()) { waiting?.complete(it) }
    }

    suspend fun ensure(activity: Activity) {
        if (Build.VERSION.SDK_INT < 37 || activity.applicationInfo.targetSdkVersion < 37) return
        if (activity.checkSelfPermission(ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED) return
        val l = launcher ?: throw LoginBillingException("local_network_denied") // no way to ask: the product did not register
        val answer = CompletableDeferred<Boolean>().also { waiting = it }
        l.launch(ACCESS_LOCAL_NETWORK)
        if (!answer.await()) throw LoginBillingException("local_network_denied")
    }
}
