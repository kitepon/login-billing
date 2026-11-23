package dev.kitepon.loginbilling

import android.app.Activity
import android.content.Context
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
import dev.kitepon.loginbilling.core.LoginBillingException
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
 * (1.35: there is no server of the operator to do it, and Google refunds one not acknowledged within three days); a failed
 * acknowledge leaves the purchase in the answer, and the next call tries again.
 */
internal suspend fun ownOf(held: List<Held>, acknowledge: suspend (String) -> Unit): List<OwnPurchase> =
    held.filter { it.purchased }.onEach { h ->
        if (!h.acknowledged) try { acknowledge(h.own.purchaseToken) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }.map { it.own }

/**
 * Play Billing for the local form (contract 1.35): the device's own store, with no account (no obfuscated account id) and no server
 * of the operator. Not unit-testable (needs Play services); the acknowledge rule is tested through [ownOf].
 */
class AndroidLocal(
    context: Context,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
) {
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
        client.acknowledgePurchase(AcknowledgePurchaseParams.newBuilder().setPurchaseToken(token).build())
    }

    suspend fun productDetails(productIds: List<String>, subscription: Boolean): List<ProductDetails> {
        connect()
        val type = if (subscription) BillingClient.ProductType.SUBS else BillingClient.ProductType.INAPP
        val products = productIds.map { QueryProductDetailsParams.Product.newBuilder().setProductId(it).setProductType(type).build() }
        val r = client.queryProductDetails(QueryProductDetailsParams.newBuilder().setProductList(products).build())
        if (r.billingResult.responseCode != BillingClient.BillingResponseCode.OK) throw LoginBillingException("billing_unavailable")
        return r.productDetailsList.orEmpty()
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
     * Opens the Play purchase screen with no account mark. Answers the paid purchase of [productDetails], acknowledged;
     * null when nothing was bought yet (cancelled, or pending: ownPurchases() has it once it completes).
     * A subscription needs an offer; without [offerToken] the first offer is used.
     */
    suspend fun purchase(activity: Activity, productDetails: ProductDetails, offerToken: String? = null): OwnPurchase? {
        connect()
        val offer = offerToken ?: productDetails.subscriptionOfferDetails?.firstOrNull()?.offerToken
        val item = BillingFlowParams.ProductDetailsParams.newBuilder().setProductDetails(productDetails).apply { offer?.let { setOfferToken(it) } }.build()
        val params = BillingFlowParams.newBuilder().setProductDetailsParamsList(listOf(item)).build()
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
