package dev.kitepon.loginbilling.dotnet

import dev.kitepon.loginbilling.core.CheckAnswer
import dev.kitepon.loginbilling.core.Credited
import dev.kitepon.loginbilling.core.Entitlement
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.PassKind
import dev.kitepon.loginbilling.core.ReceiptOutcome
import dev.kitepon.loginbilling.core.ReceiptResult
import dev.kitepon.loginbilling.core.SignInResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class BridgeTest {
    private class Seen : Callback {
        val answers = mutableListOf<String>()
        override fun onResult(json: String?) { answers += "result:$json" }
        override fun onError(code: String, status: Int, reason: Int, detail: String) { answers += "error:$code:$status" + (if (reason >= 0) ":$reason" else "") + (if (detail.isNotEmpty()) ":$detail" else "") }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)

    private fun run(block: suspend () -> String?) = Seen().also { Bridge(scope).run(it, block) }.answers

    @Test fun resultCrossesOnce() = assertEquals(listOf("result:{}"), run { "{}" })

    @Test fun nullCrossesAsNull() = assertEquals(listOf("result:null"), run { null })

    @Test fun libraryErrorCrossesAsCodeAndStatus() = assertEquals(listOf("error:pass_expired:401"), run { throw LoginBillingException("pass_expired", 401) })

    @Test fun theWebReasonCrossesAsAWord() = assertEquals(listOf("error:signin_failed:0:exchange_failed:invalid_grant"), run { throw LoginBillingException("signin_failed", 0, null, "exchange_failed:invalid_grant") })

    @Test fun theProvidersReasonCrossesAsANumber() = assertEquals(listOf("error:signin_failed:0:28444"), run { throw LoginBillingException("signin_failed", 0, 28444) })

    @Test fun anyOtherFailureIsInternalWithoutItsMessage() = assertEquals(listOf("error:internal:0"), run { throw IllegalStateException("secret-pass-value") })

    @Test fun cancellationAnswersCancelled() {
        val seen = Seen()
        Bridge(scope).run(seen) { awaitCancellation() }
        scope.cancel()
        assertEquals(listOf("error:cancelled:0"), seen.answers)
    }

    @Test fun signInAnswerLeavesKAndMarkBehind() {
        val r = SignInResult("K-SECRET", "MARK-SECRET", listOf(Entitlement("pro", "subscription", "google", "2026-12-01T00:00:00Z")), listOf(Credited("p1", "coins", 3)), listOf(ReceiptOutcome.OTHER_ACCOUNT))
        val json = r.json()
        assertFalse(json.contains("SECRET"))
        assertEquals(
            """{"entitlements":[{"productId":"pro","kind":"subscription","store":"google","expiresAt":"2026-12-01T00:00:00Z"}],"credited":[{"purchaseId":"p1","productId":"coins","quantity":3}],"receiptResults":["other_account"]}""",
            json,
        )
    }

    @Test fun receiptAnswerUsesWireWords() {
        assertEquals("""{"entitlements":[],"credited":[],"receiptResults":["attached","store_unreachable"]}""", ReceiptResult(emptyList(), emptyList(), listOf(ReceiptOutcome.ATTACHED, ReceiptOutcome.STORE_UNREACHABLE)).json())
        assertNull((null as ReceiptResult?).json())
        assertEquals("""[{"productId":"a","kind":"one_time","store":"google","expiresAt":null}]""", listOf(Entitlement("a", "one_time", "google")).json().toString())
        assertEquals("""["x","y"]""", strings(listOf("x", "y")))
    }

    // Contract 1.39: the check answer carries k and passId to .NET, as Desktop's PassCheck has them.
    @Test fun checkAnswerCarriesKAndPassId() = assertEquals(
        """{"k":"K1","kind":"store","passId":"P1","entitlements":[{"productId":"pro","kind":"subscription","store":"google","expiresAt":null}]}""",
        CheckAnswer("K1", PassKind.STORE, "P1", listOf(Entitlement("pro", "subscription", "google"))).json(),
    )
}
