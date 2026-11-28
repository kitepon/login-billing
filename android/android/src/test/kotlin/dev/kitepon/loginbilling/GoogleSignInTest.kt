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

    @Test fun theProvidersReasonIsTheNumberOnly() {
        assertEquals(28444, providerReason(Exception("[28444] Developer console is not set up correctly.")))
        assertEquals(null, providerReason(Exception("no number here")))
        assertEquals(10, providerReason(RuntimeException("wrapped", com.google.android.gms.common.api.ApiException(com.google.android.gms.common.api.Status(10)))))
    }
}
