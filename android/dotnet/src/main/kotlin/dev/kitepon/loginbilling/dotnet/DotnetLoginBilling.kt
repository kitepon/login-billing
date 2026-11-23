package dev.kitepon.loginbilling.dotnet

import android.app.Activity
import android.content.Context
import com.android.billingclient.api.ProductDetails
import dev.kitepon.loginbilling.AndroidLoginBilling
import dev.kitepon.loginbilling.DEFAULT_STORAGE
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.Receipt
import dev.kitepon.loginbilling.core.SignOutResult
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
import android.content.Intent
import androidx.activity.result.ActivityResultCaller
import dev.kitepon.loginbilling.core.ApproveResult
import kotlinx.coroutines.CompletableDeferred

/**
 * The android part for a .NET Android app (Mint's ruling on t14e): every call answers through [Callback] on the main thread.
 * Translation only: each function calls [AndroidLoginBilling] and turns its answer into JSON. The pass, k, purchase mark and
 * purchase tokens never come out, except the Authorization value of [passHeader] for the product's own HTTP stack (contract 1.8).
 * One instance per deployment (contract 1.24). [webReturn]: contract 1.20, the web sign-in's return address (see AndroidLoginBilling); null when
 * not used. [storageName]: contract 1.24, the instance's storage name (see AndroidLoginBilling); null for the default.
 * shortcut: no cancellation from .NET, a started call always answers; add a cancel handle if a product needs one.
 */
class DotnetLoginBilling(context: Context, serverClientId: String, baseUrl: String, webReturn: String?, storageName: String?) {
    private val lb = AndroidLoginBilling(context, serverClientId, baseUrl, webReturn = webReturn, storageName = storageName ?: DEFAULT_STORAGE)
    private val bridge = Bridge(CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate))
    private val products = ConcurrentHashMap<String, ProductDetails>()

    fun start(cb: Callback) = bridge.run(cb) { lb.start().json() }
    fun refresh(cb: Callback) = bridge.run(cb) { lb.refresh().json() }

    fun signIn(activity: Activity, deviceLabel: String, withPurchases: Boolean, cb: Callback) =
        bridge.run(cb) { lb.signIn(activity, deviceLabel, withPurchases).json() }

    /** Contract 1.25, for a dev server only: [token] answers the id token for the server's nonce through TokenAnswer, once. */
    fun signInForTesting(provider: String, deviceLabel: String, withPurchases: Boolean, stopOthers: Boolean, token: TestToken, cb: Callback) = bridge.run(cb) {
        lb.signInForTesting(provider, { nonce ->
            val answer = CompletableDeferred<String>()
            token.token(nonce, TokenAnswer(answer))
            answer.await()
        }, deviceLabel, withPurchases, stopOthers).json()
    }

    /**
     * Contract 1.25 as amended (t7h), for a dev server only: Play Billing cannot be faked on a device, so the product sends a token it put into
     * the kit's fake Play through the normal receipt path (StoreDevice.attachReceipts); the pass the answer carries is kept. A signed or handoff
     * pass refuses it with not_store_device; on a deployed server Play answers a made-up token invalid.
     */
    fun attachReceiptForTesting(productId: String, purchaseToken: String, cb: Callback) =
        bridge.run(cb) { lb.device.attachReceipts(listOf(Receipt("google", productId = productId, purchaseToken = purchaseToken))).json() }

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

    /** "delivered" or "not_delivered" (contract 1.31); the device is signed out either way. */
    fun signOut(cb: Callback) = bridge.run(cb) { if (lb.signOut() == SignOutResult.NotDelivered) "not_delivered" else "delivered" }

    /** For the product's own HTTP stack (contract 1.8): the Authorization value for a URL of the base origin, else null. */
    fun passHeader(url: String): String? = lb.passHeader(url)

    /** After the product's own call: [renewedPass] is the Login-Billing-Pass header, [sent] the Authorization value that went out. */
    fun noteResponse(url: String, status: Int, renewedPass: String?, errorCode: String?, sent: String?) =
        lb.noteResponse(url, status, { if (it.equals(RENEWED_PASS_HEADER, ignoreCase = true)) renewedPass else null }, errorCode, sent)

    // ---- Contract 1.20 and the handoff (t14f left it out until the contract settled) ----

    /** A product duty: call in the activity's onCreate. The activity must be an androidx ComponentActivity (AppCompatActivity, Avalonia's). */
    fun registerWebReturn(activity: Activity) =
        lb.registerWebReturn(activity as? ActivityResultCaller ?: throw IllegalArgumentException("an androidx ComponentActivity is needed"))

    fun onWebReturn(intent: Intent?): Boolean = lb.onWebReturn(intent)

    /** Web sign-in (Apple on Android). Answers { entitlements }: the pass and K stay on this side. */
    fun signInWeb(activity: Activity, provider: String, stopOthers: Boolean, cb: Callback) = bridge.run(cb) {
        buildJsonObject { put("entitlements", lb.signInWeb(activity, provider, stopOthers).entitlements.json()) }.toString()
    }

    /** { qrPayload, shortCode, checkNumber, expiresAt } for the product to show, or null when this device already has access. */
    fun startLogin(deviceLabel: String, cb: Callback) = bridge.run(cb) {
        lb.startLogin(deviceLabel)?.let { buildJsonObject { put("qrPayload", it.qrPayload); put("shortCode", it.shortCode); put("checkNumber", it.checkNumber); put("expiresAt", it.expiresAt) }.toString() }
    }

    fun waitForPass(cb: Callback) = bridge.run(cb) { lb.waitForPass(); null }

    /** { outcome: "approved" | "declined" | "not_needed", passId? }. [confirm] is the product's screen; it answers through ConfirmAnswer. */
    fun approve(payload: String, confirm: Confirm, cb: Callback) = bridge.run(cb) {
        val r = lb.approve(payload) { label, number, _ ->
            val answer = CompletableDeferred<Boolean>()
            confirm.confirm(label, number, ConfirmAnswer(answer))
            answer.await()
        }
        buildJsonObject {
            when (r) {
                is ApproveResult.Approved -> { put("outcome", "approved"); put("passId", r.passId) }
                ApproveResult.Declined -> put("outcome", "declined")
                ApproveResult.NotNeeded -> put("outcome", "not_needed")
            }
        }.toString()
    }

    /** [{ passId, label, linkedAt }]: the devices this phone logged in (its own list, for stop). */
    fun linkedDevicesJson(): String = JsonArray(lb.linkedDevices().map { buildJsonObject { put("passId", it.passId); put("label", it.label); put("linkedAt", it.linkedAt) } }).toString()

    fun stop(passId: String, cb: Callback) = bridge.run(cb) { lb.stop(passId); null }

    /** { code }: a one-use code for the user's own server at [audience]. */
    fun proveStart(audience: String, nonce: String, ticketFor: String?, cb: Callback) = bridge.run(cb) {
        buildJsonObject { put("code", lb.proveStart(audience, nonce, ticketFor)) }.toString()
    }

    /** { kind, entitlements } of the kept pass, asked of the server; K and the pass id stay on this side. */
    fun check(cb: Callback) = bridge.run(cb) {
        val c = lb.check()
        buildJsonObject { put("kind", c.kind.word()); put("entitlements", c.entitlements.json()) }.toString()
    }

    fun passKind(): String = lb.passKind.word()
    fun entitlementsJson(): String = lb.entitlements.json().toString()
    fun otherAccountProductsJson(): String = strings(lb.otherAccountProducts)
}

internal fun ProductDetails.json() = buildJsonObject {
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

/** The product's confirm screen: show [deviceLabel] and [checkNumber], then call [ConfirmAnswer.answer] once with the person's choice. */
interface Confirm {
    fun confirm(deviceLabel: String, checkNumber: String, answer: ConfirmAnswer)
}

class ConfirmAnswer internal constructor(private val answer: CompletableDeferred<Boolean>) {
    fun answer(yes: Boolean) { answer.complete(yes) }
}

/** Contract 1.25, dev servers only: the product makes the id token for [token]'s nonce and calls [TokenAnswer.answer] (or [TokenAnswer.fail]) once. */
interface TestToken {
    fun token(nonce: String, answer: TokenAnswer)
}

class TokenAnswer internal constructor(private val answer: CompletableDeferred<String>) {
    fun answer(idToken: String) { answer.complete(idToken) }
    fun fail() { answer.completeExceptionally(LoginBillingException("signin_failed")) }
}
