package dev.kitepon.loginbilling

import android.app.Activity
import android.content.Context
import com.android.billingclient.api.BillingClient
import com.android.billingclient.api.BillingClientStateListener
import com.android.billingclient.api.BillingFlowParams
import com.android.billingclient.api.BillingResult
import com.android.billingclient.api.PendingPurchasesParams
import com.android.billingclient.api.ProductDetails
import com.android.billingclient.api.Purchase
import com.android.billingclient.api.QueryProductDetailsParams
import com.android.billingclient.api.QueryPurchasesParams
import com.android.billingclient.api.queryProductDetails
import com.android.billingclient.api.queryPurchasesAsync
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.Receipt
import dev.kitepon.loginbilling.core.ReceiptOutcome
import dev.kitepon.loginbilling.core.ReceiptResult
import dev.kitepon.loginbilling.core.StoreDevice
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

/** What the receipt mapping needs from a Play `Purchase`; the token stays out of toString. */
data class PurchaseInfo(val productIds: List<String>, val purchaseToken: String, val purchased: Boolean) {
    override fun toString() = "PurchaseInfo($productIds, purchased=$purchased)"
}

/** Only PURCHASED ones count (a pending purchase has nothing to check yet); one receipt per product id. */
fun receiptsOf(purchases: List<PurchaseInfo>): List<Receipt> =
    purchases.filter { it.purchased }
        .flatMap { p -> p.productIds.map { Receipt("google", productId = it, purchaseToken = p.purchaseToken) } }
        .distinct()

/**
 * Sends receipts and remembers, for this process run only, the ones not to send again: other_account and invalid
 * (kept for a later run) and ended (Google has nothing to finish). The server acknowledges and consumes; nothing here does.
 * Also keeps the receipts answered other_account, for otherAccountProducts (contract 1.13).
 */
internal class ReceiptDelivery(private val attach: suspend (List<Receipt>, (List<Receipt>, List<ReceiptOutcome>) -> Unit) -> ReceiptResult) {
    private val refused = HashSet<Receipt>()
    private val otherAccount = HashSet<Receipt>()

    @Synchronized fun fresh(receipts: List<Receipt>) = receipts.filter { it !in refused }

    @Synchronized fun record(sent: List<Receipt>, results: List<ReceiptOutcome>) {
        sent.zip(results).forEach { (r, o) ->
            if (o == ReceiptOutcome.OTHER_ACCOUNT || o == ReceiptOutcome.INVALID || o == ReceiptOutcome.ENDED) refused += r
            if (o == ReceiptOutcome.OTHER_ACCOUNT) otherAccount += r else otherAccount -= r
        }
    }

    /** [all] is every purchase Play holds now: an other_account purchase Play no longer lists is no longer on this device. */
    @Synchronized fun held(all: List<Receipt>) { otherAccount.retainAll(all.toSet()) }

    /** A sign-in or sign-out: another account may own what was refused. */
    @Synchronized fun reset() { refused.clear(); otherAccount.clear() }

    @Synchronized fun otherAccountProducts(): List<String> = otherAccount.mapNotNull { it.productId }.distinct().sorted()

    // The words are recorded by the device under its sign-in guard (contract 1.15, R1), never after the fact.
    suspend fun send(receipts: List<Receipt>): ReceiptResult = attach(receipts, ::record)

    /**
     * Every PURCHASED purchase not refused before goes to the server, whether or not a purchase() call is waiting.
     * Answers the server's word per product id; null: nothing to send.
     */
    suspend fun deliver(purchases: List<PurchaseInfo>): Map<String, ReceiptOutcome>? =
        fresh(receiptsOf(purchases)).takeIf { it.isNotEmpty() }?.let { sent ->
            sent.zip(send(sent).receiptResults).associate { (r, o) -> r.productId.orEmpty() to o }
        }
}

internal enum class Update { OK, CANCELED, FAILED }

/**
 * What the purchases listener does. Delivery comes first and does not depend on a waiter: a pending purchase that
 * completes later, or one made outside the app, is sent although no purchase() call waits. Pending ones are not sent
 * (receiptsOf). A failure with nobody waiting stays quiet; start() or refresh() sends the purchase again.
 */
internal suspend fun onPurchasesUpdated(update: Update, purchases: List<PurchaseInfo>, waiter: CompletableDeferred<Map<String, ReceiptOutcome>?>?, delivery: ReceiptDelivery) {
    try {
        when (update) {
            Update.OK -> {
                val result = delivery.deliver(purchases)
                waiter?.complete(result)
            }
            Update.CANCELED -> waiter?.complete(null)
            Update.FAILED -> waiter?.completeExceptionally(LoginBillingException("purchase_failed"))
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        waiter?.completeExceptionally(e as? LoginBillingException ?: LoginBillingException("purchase_failed"))
    }
}

internal fun Purchase.info() = PurchaseInfo(products, purchaseToken, purchaseState == Purchase.PurchaseState.PURCHASED)

/**
 * Play Billing with the mark. The app never acknowledges or consumes: the server does that
 * (Google refunds an unacknowledged purchase after 3 days), after it has checked the receipt.
 * Not unit-testable (needs Play services); the receipt mapping is tested through [receiptsOf].
 */
class PlayBilling(
    context: Context,
    private val device: StoreDevice,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
) {
    @Volatile private var pending: CompletableDeferred<Map<String, ReceiptOutcome>?>? = null
    private val delivery = ReceiptDelivery(device::attachReceipts)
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

    suspend fun productDetails(productIds: List<String>, subscription: Boolean): List<ProductDetails> {
        connect()
        val type = if (subscription) BillingClient.ProductType.SUBS else BillingClient.ProductType.INAPP
        val products = productIds.map { QueryProductDetailsParams.Product.newBuilder().setProductId(it).setProductType(type).build() }
        val r = client.queryProductDetails(QueryProductDetailsParams.newBuilder().setProductList(products).build())
        if (r.billingResult.responseCode != BillingClient.BillingResponseCode.OK) throw LoginBillingException("billing_unavailable")
        return r.productDetailsList.orEmpty()
    }

    /**
     * Opens the Play purchase screen with the purchase mark from sign-in as the obfuscated account id, then sends the receipt.
     * Throws pass_invalid before anything is launched when there is no pass: a purchase the server cannot acknowledge is refunded after 3 days.
     * Returns the server's word on that purchase (contract 1.13): ATTACHED, OTHER_ACCOUNT (it is shown as a failure, never as bought),
     * STORE_UNREACHABLE (not yet confirmed; sent again), INVALID or ENDED. No error is raised for a refused purchase.
     * Null when nothing was bought yet (user cancelled, or the purchase is pending: the listener sends it when it completes).
     * A subscription needs an offer; without [offerToken] the first offer is used.
     */
    suspend fun purchase(activity: Activity, productDetails: ProductDetails, offerToken: String? = null): ReceiptOutcome? {
        val mark = device.requirePurchaseMark()
        connect()
        val offer = offerToken ?: productDetails.subscriptionOfferDetails?.firstOrNull()?.offerToken
        val item = BillingFlowParams.ProductDetailsParams.newBuilder().setProductDetails(productDetails).apply { offer?.let { setOfferToken(it) } }.build()
        val params = BillingFlowParams.newBuilder().setProductDetailsParamsList(listOf(item)).setObfuscatedAccountId(mark).build()
        val waiter = CompletableDeferred<Map<String, ReceiptOutcome>?>()
        pending = waiter
        if (client.launchBillingFlow(activity, params).responseCode != BillingClient.BillingResponseCode.OK) {
            pending = null
            throw LoginBillingException("purchase_failed")
        }
        // A delivery that did not carry this product (an earlier verdict kept it back) is not confirmed for it.
        return waiter.await()?.let { it[productDetails.productId] ?: ReceiptOutcome.STORE_UNREACHABLE }
    }

    // Also runs for purchases that finish later (pending ones) or outside the app: see onPurchasesUpdated.
    private fun onUpdated(result: BillingResult, purchases: List<Purchase>) {
        val waiter = pending
        pending = null
        val update = when (result.responseCode) {
            BillingClient.BillingResponseCode.OK -> Update.OK
            BillingClient.BillingResponseCode.USER_CANCELED -> Update.CANCELED
            else -> Update.FAILED
        }
        val infos = purchases.map { it.info() }
        scope.launch { onPurchasesUpdated(update, infos, waiter, delivery) }
    }

    /** The receipts of every purchase Play still holds for this account (subscriptions and one-time products), minus those refused in this run unless [all]. */
    suspend fun receipts(all: Boolean = false): List<Receipt> {
        connect()
        val purchases = listOf(BillingClient.ProductType.SUBS, BillingClient.ProductType.INAPP).flatMap { type ->
            val r = client.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(type).build())
            if (r.billingResult.responseCode != BillingClient.BillingResponseCode.OK) throw LoginBillingException("billing_unavailable")
            r.purchasesList.map { it.info() }
        }
        val held = receiptsOf(purchases)
        delivery.held(held)
        return if (all) held else delivery.fresh(held)
    }

    /** Product ids of purchases on this device the server answered other_account (contract 1.13); empty when none. */
    val otherAccountProducts: List<String> get() = delivery.otherAccountProducts()

    /** A sign-in or sign-out sends everything Play holds again. */
    internal fun forget() = delivery.reset()

    internal suspend fun send(receipts: List<Receipt>) = delivery.send(receipts)

    /** For a sign-in that carried [sent] itself. */
    internal fun record(sent: List<Receipt>, results: List<ReceiptOutcome>) = delivery.record(sent, results)

    /** Sends every current purchase to the server (restore, renewals, pending ones that completed). Entitlements come back even with none. */
    suspend fun refresh(): ReceiptResult = send(receipts())
}
