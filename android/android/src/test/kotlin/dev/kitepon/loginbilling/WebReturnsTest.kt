package dev.kitepon.loginbilling

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WebReturnsTest {
    private val link = "https://app.example/lb/return"

    @Test fun onlyThisLoginsReturnAddressCompletesIt() = runBlocking {
        val r = AuthTabReturn(link)
        assertFalse(r.complete("https://evil.example/lb/return?result=X"))
        assertFalse(r.complete("https://app.example/lb/return/more?result=X"))
        assertTrue(r.complete("$link?result=R%2D1&state=s#frag"))
        assertEquals(mapOf("result" to "R-1", "state" to "s"), r.await(1000))
    }

    @Test fun aCancelIsSigninCancelledAndNothingIsNull() = runBlocking {
        val r = AuthTabReturn("dev.example.app:/lb")
        assertTrue(r.complete(null))
        assertEquals(mapOf("error" to "signin_cancelled"), r.await(1000))
        assertNull(AuthTabReturn(link).await(50))
    }

    @Test fun aSessionSchemeReturnParses() {
        assertEquals(mapOf("error" to "signin_failed"), returnParams("dev.example.app:/lb?error=signin_failed", "dev.example.app:/lb"))
        assertNull(returnParams("other.app:/lb?result=x", "dev.example.app:/lb"))
    }

    @Test fun aPlatformFailureCarriesItsNumber() = runBlocking {
        val r = AuthTabReturn(link)
        assertTrue(r.failed(3))
        assertEquals(mapOf("error" to "signin_failed", "lb_reason" to "3"), r.await(1000))
    }

    @Test fun theProvidersReasonIsTheNumberOnly() {
        assertEquals(28444, providerReason(Exception("[28444] Developer console is not set up correctly.")))
        assertEquals(null, providerReason(Exception("no number here")))
        assertEquals(10, providerReason(RuntimeException("wrapped", com.google.android.gms.common.api.ApiException(com.google.android.gms.common.api.Status(10)))))
    }
}
