package dev.kitepon.loginbilling.dotnet

import dev.kitepon.loginbilling.core.CheckAnswer
import dev.kitepon.loginbilling.core.Credited
import dev.kitepon.loginbilling.core.Entitlement
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.PassKind
import dev.kitepon.loginbilling.core.ReceiptOutcome
import dev.kitepon.loginbilling.core.ReceiptResult
import dev.kitepon.loginbilling.core.SignInResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** What a .NET caller gets back: a JSON string (null for no value) or a code and a status. Nothing Kotlin-specific crosses the binding. */
interface Callback {
    fun onResult(json: String?)
    /** [reason]: the provider's numeric reason, or -1; [detail]: the web way's reason word (1.21), or "". */
    fun onError(code: String, status: Int, reason: Int, detail: String)
}

/** Runs one call and answers [cb] exactly once. Only the code and status of a failure cross: no message, no stack. */
internal class Bridge(private val scope: CoroutineScope) {
    fun run(cb: Callback, block: suspend () -> String?) {
        scope.launch {
            val json = try {
                block()
            } catch (e: LoginBillingException) {
                return@launch cb.onError(e.code, e.status, e.reason ?: -1, e.detail ?: "")
            } catch (e: CancellationException) {
                cb.onError("cancelled", 0, -1, "")
                throw e
            } catch (_: Throwable) {
                return@launch cb.onError("internal", 0, -1, "")
            }
            cb.onResult(json)
        }
    }
}

/** The wire word of an outcome ("attached", "other_account", ...), as the server and the other parts spell it. */
internal fun ReceiptOutcome.word() = name.lowercase()

internal fun PassKind.word() = name.lowercase()

internal fun Entitlement.json() = buildJsonObject {
    put("productId", productId); put("kind", kind); put("store", store); put("expiresAt", expiresAt)
}

internal fun Credited.json() = buildJsonObject { put("purchaseId", purchaseId); put("productId", productId); put("quantity", quantity) }

internal fun List<Entitlement>.json() = JsonArray(map { it.json() })

private fun answer(entitlements: List<Entitlement>, credited: List<Credited>, outcomes: List<ReceiptOutcome>) = buildJsonObject {
    put("entitlements", entitlements.json())
    put("credited", JsonArray(credited.map { it.json() }))
    put("receiptResults", JsonArray(outcomes.map { JsonPrimitive(it.word()) }))
}

internal fun ReceiptResult?.json(): String? = this?.let { answer(entitlements, credited, receiptResults).toString() }

/** k and purchaseMark stay on the Kotlin side: a .NET product has no use for them on the device. */
internal fun SignInResult.json(): String = answer(entitlements, credited, receiptResults).toString()

/** Contract 1.39: k and passId cross, as Desktop's PassCheck has them (a product hands K to its own server, e.g. peer-channel's registry). */
internal fun CheckAnswer.json(): String = buildJsonObject { put("k", k); put("kind", kind.word()); put("passId", passId); put("entitlements", entitlements.json()) }.toString()

internal fun strings(list: List<String>): String = buildJsonArray { list.forEach { add(JsonPrimitive(it)) } }.toString()
