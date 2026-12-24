package dev.kitepon.loginbilling.dotnet

import android.app.Activity
import android.content.Context
import androidx.activity.result.ActivityResultCaller
import com.android.billingclient.api.ProductDetails
import dev.kitepon.loginbilling.AndroidDeviceKeys
import dev.kitepon.loginbilling.AndroidLocal
import dev.kitepon.loginbilling.DEFAULT_STORAGE
import dev.kitepon.loginbilling.DEFAULT_LOCAL_STORAGE
import dev.kitepon.loginbilling.OwnPurchase
import dev.kitepon.loginbilling.core.AppleRules
import dev.kitepon.loginbilling.core.AppleWeb
import dev.kitepon.loginbilling.core.LocalAnswered
import dev.kitepon.loginbilling.core.Add
import dev.kitepon.loginbilling.core.LocalConfig
import dev.kitepon.loginbilling.core.LocalKeyholes
import dev.kitepon.loginbilling.core.LocalOutcome
import dev.kitepon.loginbilling.core.LocalPaid
import dev.kitepon.loginbilling.core.LocalRequest
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.PlayRules
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * The local form for a .NET Android app (contract 1.36): translation only; every rule stays in [AndroidLocal].
 * [configJson]: { audiences, apple?: { bundleIds, products, sandbox }, play?: { packageName, products, publicKey }, googleDays?, freeAccounts? (1.43: lowercase hex SHA-256 of provider:subject), appleWeb?: { servicesId, returnUrl } (1.46) }.
 * A request is held here under a handle; the QR is the only thing of it that crosses. Subject, tokens, proofs and keys never come out.
 * [log] (1.46): the app's own log, one line per Apple return, from any thread; null for none. [keyholesAppId] and [keyholesRole] (1.47), both given or both null: the keyholes of the QR exchange,
 * with the device key of [DotnetKeyholes] (the Android Keystore under the same [storageName], one store for both: [KeyRegistry]); the library itself binds that key to each sign-in
 * (1.48: another account's key leaves through the [DotnetKeyholes] of that name, else is deleted with no server call), so the key need not be made first; a request's [addOf] then holds the parent's add.
 * shortcut: no cancellation of a started call from .NET (closeRequest ends a request); add a cancel handle if a product needs one.
 */
class DotnetLocalForm(context: Context, serverClientId: String, configJson: String, storageName: String?, log: LocalLog?, keyholesAppId: String?) {
    private val local = run {
        // 1.48: the one store of this storage name (shared with DotnetKeyholes) and, when a DotnetKeyholes of that name exists, its client's leave.
        val keyName = storageName ?: DEFAULT_STORAGE
        val keyholes = if (keyholesAppId != null) {
            LocalKeyholes(keyholesAppId, KeyRegistry.process.keysFor(keyName) { AndroidDeviceKeys(context.applicationContext, keyName) }, admit = KeyRegistry.process.admitFor(keyName), leave = KeyRegistry.process.leaveFor(keyName))
        } else null
        AndroidLocal(context, serverClientId, parseLocalConfig(configJson), storageName = storageName ?: DEFAULT_LOCAL_STORAGE, log = { log?.line(it) }, keyholes = keyholes)
    }
    private val bridge = Bridge(CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate))
    private val requests = ConcurrentHashMap<String, LocalRequest>()
    private val products = ConcurrentHashMap<String, ProductDetails>()
    private val adds = ConcurrentHashMap<String, Add>()

    /** A product duty: call in the activity's onCreate. The activity must be an androidx ComponentActivity. */
    fun registerLocalNetwork(activity: Activity) =
        local.registerLocalNetwork(activity as? ActivityResultCaller ?: throw IllegalArgumentException("an androidx ComponentActivity is needed"))

    fun recoverParent(activity: Activity, provider: String, keys: DotnetKeyholes, cb: Callback) = bridge.run(cb) {
        val entry = local.recoverParent(activity, provider, keys.client)
        buildJsonObject { put("entry", entry.entry); put("role", entry.role) }.toString()
    }

    fun answerReplacementCode(activity: Activity, text: String, confirm: LocalRoleConfirm, cb: Callback) = bridge.run(cb) {
        local.answerReplacementCode(activity, text) { role ->
            val decision = CompletableDeferred<Boolean>()
            confirm.confirm(role, ConfirmAnswer(decision))
            decision.await()
        }
    }

    fun signInLocal(activity: Activity, provider: String, cb: Callback) = bridge.run(cb) { local.signInLocal(activity, provider); null }

    /** { handle, qr, expiresAt } (ISO-8601): show the qr, then [awaitPaid] with the handle. */
    fun makeRequest(activity: Activity, provider: String, handOver: Boolean, parentAppId: String?, wantingAppId: String?, cb: Callback) = bridge.run(cb) {
        val r = local.makeRequest(activity, provider, handOver, parentAppId, wantingAppId)
        val handle = UUID.randomUUID().toString()
        requests[handle] = r
        buildJsonObject { put("handle", handle); put("qr", r.qr); put("code", r.code); put("expiresAt", r.expiresAt.toString()) }.toString() // 1.60: code is null with no app id
    }

    fun boundCode(activity: Activity, handle: String, cb: Callback) = bridge.run(cb) {
        val request = requests[handle] ?: throw LoginBillingException("request_gone")
        local.boundCode(activity, request)
    }

    /** 1.60, 1.63: { joined, add?, paid?, refused? } once the return link's reply was taken (the request ends as if taken over the LAN); a refused store proof is `refused`, not an error; the checks before the reply are awaitOutcome's. */
    fun take(text: String, cb: Callback) = bridge.run(cb) { local.take(text).json().toString() }

    /** 1.63: { joined, add?, paid?, refused? } once a reply was taken; the request is used up either way. A refused store proof is `refused`; it throws only when no reply was taken. */
    fun awaitOutcome(handle: String, cb: Callback) = bridge.run(cb) {
        val r = requests[handle] ?: throw LoginBillingException("request_gone")
        try { r.awaitOutcome().json().toString() } finally { requests.remove(handle) }
    }

    /** { productId, until?, store } once the phone's reply was accepted; the request is used up either way. */
    fun awaitPaid(handle: String, cb: Callback) = bridge.run(cb) {
        val r = requests[handle] ?: throw LoginBillingException("request_gone")
        try { r.awaitPaid().json().toString() } finally { requests.remove(handle); r.add?.let { adds[handle] = it } }
    }

    /** 1.47: the parent's add of this device's key as { key, role, issued, signer, s }, or null; read it once after [awaitPaid] answered (a not_paid too). The product sends it (keys/accept). */
    fun addOf(handle: String): String? = adds.remove(handle)?.let { Json.encodeToString(Add.serializer(), it) }

    fun closeRequest(handle: String) { requests.remove(handle)?.close() }

    /** 1.52: keeps the request's own sign-in, then ends it (LocalRequest.keepSignIn); request_gone once it is no longer open. */
    fun keepSignIn(handle: String, cb: Callback) = bridge.run(cb) { (requests.remove(handle) ?: throw LoginBillingException("request_gone")).keepSignIn(); null }

    /** 1.48 11.10: { provider, account } (account: lowercase hex SHA-256 of provider:subject, never the subject) or null when no sign-in is kept. */
    fun keptSignInJson(): String? = local.keptSignIn()?.let { s -> buildJsonObject { put("provider", s.provider); put("account", s.account) }.toString() }

    /** { productId, until?, store } or null (none kept, or its period ended: make a new request). */
    fun paidUntilJson(): String? = local.paidUntil()?.json()?.toString()

    /** "taken", "no_purchase", "declined" or (1.60, a join code the LAN did not take) "return_link:<link>". [confirm] is the product's screen; it answers through ConfirmAnswer. 1.57: [qr] may be a browser's join link (lbw1): then "taken" is the browser admitted, no purchase is looked at. */
    fun answer(activity: Activity, qr: String, confirm: LocalConfirm, cb: Callback) = bridge.run(cb) {
        answered(local.answer(activity, qr) {
            val answer = CompletableDeferred<Boolean>()
            confirm.confirm(ConfirmAnswer(answer))
            answer.await()
        })
    }

    /** 1.54: [answer] whose screen is told the hello's role, "parent" (a hand-over) or "child"; null when the hello carried none. */
    fun answerWithRole(activity: Activity, qr: String, confirm: LocalRoleConfirm, cb: Callback) = bridge.run(cb) {
        answered(local.answerWithRole(activity, qr) { role ->
            val answer = CompletableDeferred<Boolean>()
            confirm.confirm(role, ConfirmAnswer(answer))
            answer.await()
        })
    }

    private fun answered(r: LocalAnswered) = when (r) {
        LocalAnswered.Taken -> "taken"
        LocalAnswered.NoPurchase -> "no_purchase"
        LocalAnswered.Declined -> "declined"
        is LocalAnswered.ReturnLink -> "return_link:" + r.cause.orEmpty() + ":" + r.link // 1.60: the link (a button that opens the wanting app, and a copy button); 1.61: the cause (a code of LocalWords) before it
    }

    /** [{ products }] of what Play holds for this device; tokens and signatures stay here. */
    fun ownPurchases(cb: Callback) = bridge.run(cb) { JsonArray(local.ownPurchases().map { it.json() }).toString() }

    /** [productIdsJson] is a JSON array of product ids; the objects stay here for [purchase]. */
    fun productDetails(productIdsJson: String, subscription: Boolean, cb: Callback) = bridge.run(cb) {
        val ids = Json.parseToJsonElement(productIdsJson).jsonArray.map { it.jsonPrimitive.content }
        val found = local.productDetails(ids, subscription)
        found.forEach { products[it.productId] = it }
        JsonArray(found.map { it.json() }).toString()
    }

    /** { products } of the paid purchase, or null (cancelled or pending). product_unknown: [productDetails] did not return it. */
    fun purchase(activity: Activity, productId: String, offerToken: String?, cb: Callback) = bridge.run(cb) {
        val details = products[productId] ?: throw LoginBillingException("product_unknown")
        local.purchase(activity, details, offerToken)?.json()?.toString()
    }

    fun signOutLocal() = local.signOutLocal()
}

internal fun parseLocalConfig(text: String): LocalConfig {
    val o = Json.parseToJsonElement(text).jsonObject
    fun strings(e: JsonObject, k: String) = e[k]!!.jsonArray.map { it.jsonPrimitive.content }
    return LocalConfig(
        audiences = strings(o, "audiences"),
        apple = (o["apple"] as? JsonObject)?.let { AppleRules(strings(it, "bundleIds"), strings(it, "products"), it["sandbox"]?.jsonPrimitive?.booleanOrNull ?: false) },
        play = (o["play"] as? JsonObject)?.let { PlayRules(it["packageName"]!!.jsonPrimitive.content, strings(it, "products"), it["publicKey"]!!.jsonPrimitive.content) },
        googleDays = (o["googleDays"] as? JsonPrimitive)?.longOrNull ?: 31,
        freeAccounts = (o["freeAccounts"] as? JsonArray)?.map { it.jsonPrimitive.content } ?: emptyList(), // 1.43: SHA-256 hex of provider:subject; missing or null: none
        appleWeb = (o["appleWeb"] as? JsonObject)?.let { AppleWeb(it["servicesId"]!!.jsonPrimitive.content, it["returnUrl"]!!.jsonPrimitive.content) },
        appId = (o["appId"] as? JsonPrimitive)?.contentOrNull, // 1.49: the QR's join link
    )
}

internal fun LocalOutcome.json() = buildJsonObject {
    put("joined", joined)
    add?.let { put("add", Json.encodeToJsonElement(Add.serializer(), it)) }
    paid?.let { put("paid", it.json()) }
    refused?.let { put("refused", it) }
}
private fun LocalPaid.json() = buildJsonObject { put("productId", productId); until?.let { put("until", it.toString()) }; put("store", store) }
private fun OwnPurchase.json() = buildJsonObject { put("products", buildJsonArray { products.forEach { add(JsonPrimitive(it)) } }) }

/** The app's own log: [line] gets one finished line (from any thread); never a token, a code or a subject. */
interface LocalLog {
    fun line(text: String)
}

/** The product's confirm screen: ask the person, then call [ConfirmAnswer.answer] once with the choice. */
interface LocalConfirm {
    fun confirm(answer: ConfirmAnswer)
}

/** 1.54: the confirm screen that is told the role the wanting device asks for ("parent": a hand-over; "child"; null: none in the hello). Call [ConfirmAnswer.answer] once. */
interface LocalRoleConfirm {
    fun confirm(role: String?, answer: ConfirmAnswer)
}

/** A constructor of the facade can throw the core's LoginBillingException; the C# constructors read it here and throw their own (nothing Kotlin-specific crosses). */
object DotnetErrors {
    @JvmStatic fun code(t: Throwable): String = (t as? dev.kitepon.loginbilling.core.LoginBillingException)?.code ?: "internal"
    @JvmStatic fun status(t: Throwable): Int = (t as? dev.kitepon.loginbilling.core.LoginBillingException)?.status ?: 0
}

/** 1.53, 1.57: the library's own reading of a scanned text (core isLocalFormQR: there is no team client here), for a .NET Android in-app reader. */
object DotnetQr {
    @JvmStatic fun isLibraryQR(text: String): Boolean = dev.kitepon.loginbilling.core.isLocalFormQR(text)
}

/** 1.61: the library's texts of the codes a phone gives when it cannot reach the wanting device (core [dev.kitepon.loginbilling.core.LocalWords]). */
object DotnetWords {
    @JvmStatic fun ja(code: String): String? = dev.kitepon.loginbilling.core.LocalWords.ja(code)
    @JvmStatic fun text(code: String, locale: String): String? = dev.kitepon.loginbilling.core.LocalWords.text(code, locale)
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

/** The product's answer to a confirm screen: call [answer] once with the person's choice. */
class ConfirmAnswer internal constructor(private val answer: CompletableDeferred<Boolean>) {
    fun answer(yes: Boolean) { answer.complete(yes) }
}
