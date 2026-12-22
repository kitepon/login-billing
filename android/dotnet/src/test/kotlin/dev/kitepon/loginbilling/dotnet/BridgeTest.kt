package dev.kitepon.loginbilling.dotnet

import dev.kitepon.loginbilling.core.LoginBillingException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import org.junit.Assert.assertEquals
import org.junit.Test

class BridgeTest {
    private class Seen : Callback {
        val answers = mutableListOf<String>()
        override fun onResult(json: String?) { answers += "result:$json" }
        override fun onError(code: String, status: Int, reason: Int, detail: String) { answers += "error:$code:$status" + (if (reason >= 0) ":$reason" else "") + (if (detail.isNotEmpty()) ":$detail" else "") }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)

    private fun run(block: suspend () -> String?) = Seen().also { Bridge(scope).run(it, block) }.answers

    @Test fun theScannerRuleTakesNoTeamText() {
        val ids = "EREREREREREREREREREREQ.IiIiIiIiIiIiIiIiIiIiIg"
        assertEquals(false, DotnetQr.isLibraryQR("lbt1:$ids") || DotnetQr.isLibraryQR("lbi1:$ids"))
    }

    @Test fun resultCrossesOnce() = assertEquals(listOf("result:{}"), run { "{}" })

    @Test fun nullCrossesAsNull() = assertEquals(listOf("result:null"), run { null })

    @Test fun libraryErrorCrossesAsCodeAndStatus() = assertEquals(listOf("error:origin_refused:403"), run { throw LoginBillingException("origin_refused", 403) })

    @Test fun theProvidersErrorWordCrossesAsAWord() = assertEquals(listOf("error:signin_failed:0:access_denied"), run { throw LoginBillingException("signin_failed", 0, null, "access_denied") })

    @Test fun theProvidersReasonCrossesAsANumber() = assertEquals(listOf("error:signin_failed:0:28444"), run { throw LoginBillingException("signin_failed", 0, 28444) })

    @Test fun anyOtherFailureIsInternalWithoutItsMessage() = assertEquals(listOf("error:internal:0"), run { throw IllegalStateException("secret-key-value") })

    @Test fun cancellationAnswersCancelled() {
        val seen = Seen()
        Bridge(scope).run(seen) { awaitCancellation() }
        scope.cancel()
        assertEquals(listOf("error:cancelled:0"), seen.answers)
    }
}
