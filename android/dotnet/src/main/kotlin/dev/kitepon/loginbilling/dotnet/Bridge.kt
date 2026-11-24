package dev.kitepon.loginbilling.dotnet

import dev.kitepon.loginbilling.core.LoginBillingException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/** What a .NET caller gets back: a JSON string (null for no value) or a code and a status. Nothing Kotlin-specific crosses the binding. */
interface Callback {
    fun onResult(json: String?)
    /** [reason]: the provider's numeric reason, or -1; [detail]: the provider's error word, or "". */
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
