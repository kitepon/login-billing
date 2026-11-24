package dev.kitepon.loginbilling

import org.junit.Assert.assertEquals
import org.junit.Test

class GoogleSignInTest {
    @Test fun theProvidersReasonIsTheNumberOnly() {
        assertEquals(28444, providerReason(Exception("[28444] Developer console is not set up correctly.")))
        assertEquals(null, providerReason(Exception("no number here")))
        assertEquals(10, providerReason(RuntimeException("wrapped", com.google.android.gms.common.api.ApiException(com.google.android.gms.common.api.Status(10)))))
    }
}
