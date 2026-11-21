package dev.kitepon.loginbilling.dotnet

import android.app.Activity
import android.content.Context
import com.android.billingclient.api.ProductDetails
import dev.kitepon.loginbilling.AndroidLoginBilling
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.RENEWED_PASS_HEADER
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.util.concurrent.ConcurrentHashMap

/**
 * The android part for a .NET Android app (Mint's ruling on t14e): every call answers through [Callback] on the main thread.
 * Translation only: each function calls [AndroidLoginBilling] and turns its answer into JSON. The pass, k, purchase mark and
 * purchase tokens never come out, except the Authorization value of [passHeader] for the product's own HTTP stack (contract 1.8).
 * One instance per app. Handoff functions are not here yet (they wait for the Owner's word, t3k).
 * shortcut: no cancellation from .NET, a started call always answers; add a cancel handle if a product needs one.
 */
class DotnetLoginBilling(context: Context, serverClientId: String, baseUrl: String) {
    private val lb = AndroidLoginBilling(context, serverClientId, baseUrl)
    private val bridge = Bridge(CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate))
    private val products = ConcurrentHashMap<String, ProductDetails>()

    fun start(cb: Callback) = bridge.run(cb) { lb.start().json() }
    fun refresh(cb: Callback) = bridge.run(cb) { lb.refresh().json() }

    fun signIn(activity: Activity, deviceLabel: String, withPurchases: Boolean, cb: Callback) =
        bridge.run(cb) { lb.signIn(activity, deviceLabel, withPurchases).json() }

    fun stopAllOthers(activity: Activity, deviceLabel: String, cb: Callback) = bridge.run(cb) { lb.stopAllOthers(activity, deviceLabel).json() }

    /** [productIdsJson] is a JSON array of product ids. The answer lists what Play knows; the objects stay here for [purchase]. */
    fun productDetails(productIdsJson: String, subscription: Boolean, cb: Callback) = bridge.run(cb) {
        val ids = Json.parseToJsonElement(productIdsJson).jsonArray.map { it.jsonPrimitive.content }
        val found = lb.productDetails(ids, subscription)
        found.forEach { products[it.productId] = it }
        JsonArray(found.map { it.json() }).toString()
    }

    /** The server's word for that purchase, or null (cancelled or pending). product_unknown: [productDetails] did not return it. */
    fun purchase(activity: Activity, productId: String, offerToken: String?, cb: Callback) = bridge.run(cb) {
        val details = products[productId] ?: throw LoginBillingException("product_unknown")
        lb.purchase(activity, details, offerToken)?.word()
    }

    /** { status, body } of a request to the product's own routes (base origin only); a renewed pass is kept on this side. */
    fun authorizedRequest(url: String, method: String, body: String?, contentType: String, cb: Callback) = bridge.run(cb) {
        val r = lb.authorizedRequest(url, method, body, contentType)
        buildJsonObject { put("status", r.status); put("body", r.body) }.toString()
    }

    fun signOut(cb: Callback) = bridge.run(cb) { lb.signOut(); null }

    /** For the product's own HTTP stack (contract 1.8): the Authorization value for a URL of the base origin, else null. */
    fun passHeader(url: String): String? = lb.passHeader(url)

    /** After the product's own call: [renewedPass] is the Login-Billing-Pass header, [sent] the Authorization value that went out. */
    fun noteResponse(url: String, status: Int, renewedPass: String?, errorCode: String?, sent: String?) =
        lb.noteResponse(url, status, { if (it.equals(RENEWED_PASS_HEADER, ignoreCase = true)) renewedPass else null }, errorCode, sent)

    fun passKind(): String = lb.passKind.word()
    fun entitlementsJson(): String = lb.entitlements.json().toString()
    fun otherAccountProductsJson(): String = strings(lb.otherAccountProducts)
}

private fun ProductDetails.json() = buildJsonObject {
    put("productId", productId); put("name", name); put("title", title); put("description", description)
    oneTimePurchaseOfferDetails?.let { put("oneTimePrice", buildJsonObject { put("formattedPrice", it.formattedPrice); put("priceMicros", it.priceAmountMicros); put("currency", it.priceCurrencyCode) }) }
    put("offers", buildJsonArray {
        subscriptionOfferDetails.orEmpty().forEach { o ->
            add(buildJsonObject {
                put("basePlanId", o.basePlanId); put("offerId", o.offerId); put("offerToken", o.offerToken)
                put("phases", buildJsonArray {
                    o.pricingPhases.pricingPhaseList.forEach { p ->
                        add(buildJsonObject { put("formattedPrice", p.formattedPrice); put("priceMicros", p.priceAmountMicros); put("currency", p.priceCurrencyCode); put("billingPeriod", p.billingPeriod) })
                    }
                })
            })
        }
    })
}
