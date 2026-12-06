package dev.kitepon.loginbilling

import org.junit.Assert.assertEquals
import org.junit.Test

class GoogleSignInTest {
    // 0.27.2: a team proof gives Google the team nonce exactly as the server's token check expects it
    @Test fun theTeamNonceReachesGoogleAsGiven() {
        val nonce = dev.kitepon.loginbilling.core.Keyholes.b64u(java.security.MessageDigest.getInstance("SHA-256").digest("lbt1|join|Q|D".toByteArray()))
        val option = googleIdOption("web-client.apps.googleusercontent.com", nonce, silent = false)
        assertEquals(nonce, option.nonce)
        assertEquals("web-client.apps.googleusercontent.com", option.serverClientId)
    }

    // 1.36 / 1.48 K1 (0.30.7): the reply token is silent first, the chooser when silent fails, never after a cancel
    private fun tokenWith(vararg steps: Any): Pair<List<Boolean>, Result<String>> {
        val calls = mutableListOf<Boolean>()
        val r = runCatching { kotlinx.coroutines.runBlocking { replyToken { silent -> calls += silent; val s = steps[calls.size - 1]; if (s is String) s else throw s as Throwable } } }
        return calls to r
    }
    private fun failed(code: String) = dev.kitepon.loginbilling.core.LoginBillingException(code)

    @Test fun aSilentTokenIsTakenWithoutTheChooser() = assertEquals(listOf(true) to "T", tokenWith("T").let { it.first to it.second.getOrThrow() })

    @Test fun aFailedSilentSignInFallsBackToTheChooser() = assertEquals(listOf(true, false) to "T2", tokenWith(failed("signin_failed"), "T2").let { it.first to it.second.getOrThrow() })

    @Test fun aCancelledSilentSignInIsNotAskedAgain() {
        val (calls, r) = tokenWith(failed("signin_cancelled"))
        assertEquals(listOf(true), calls)
        assertEquals("signin_cancelled", (r.exceptionOrNull() as dev.kitepon.loginbilling.core.LoginBillingException).code)
    }

    @Test fun aFailedChooserThrowsItsOwnCode() {
        val (calls, r) = tokenWith(failed("signin_failed"), failed("signin_cancelled"))
        assertEquals(listOf(true, false), calls)
        assertEquals("signin_cancelled", (r.exceptionOrNull() as dev.kitepon.loginbilling.core.LoginBillingException).code)
    }

    @Test fun theProvidersReasonIsTheNumberOnly() {
        assertEquals(28444, providerReason(Exception("[28444] Developer console is not set up correctly.")))
        assertEquals(null, providerReason(Exception("no number here")))
        assertEquals(10, providerReason(RuntimeException("wrapped", com.google.android.gms.common.api.ApiException(com.google.android.gms.common.api.Status(10)))))
    }
}
