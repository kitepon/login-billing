package dev.kitepon.loginbilling

import kotlinx.coroutines.async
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

    // Contract 1.24: two instances in one Activity, each with its own return address; a verified link's intent completes only its own.
    @Test fun twoInstancesEachTakeOnlyTheirOwnReturn() = runBlocking {
        val home = AuthTabReturn(link)
        val foreign = AuthTabReturn("https://app.example/lb/ab-return")
        val intent = "https://app.example/lb/ab-return?result=F"
        assertFalse(home.complete(intent))
        assertTrue(foreign.complete(intent))
        assertEquals(mapOf("result" to "F"), foreign.await(1000))
        assertNull(home.await(50))
    }

    @Test fun aCancelIsSigninCancelledAndNothingIsNull() = runBlocking {
        val r = AuthTabReturn("dev.example.app:/lb")
        assertTrue(r.complete(null))
        assertEquals(mapOf("error" to "signin_cancelled"), r.await(1000))
        assertNull(AuthTabReturn(link).await(50))
    }

    // Contract 1.34 (h10): a bad percent sequence in the query of this app's own address is "not ours", never a crash.
    @Test fun aMalformedReturnAddressIsNotOursAndNeverThrows() = runBlocking {
        assertNull(returnParams("$link?x=%zz", link))
        assertNull(returnParams("dev.example.app:/lb?%zz=1", "dev.example.app:/lb"))
        val r = AuthTabReturn(link)
        assertFalse(r.complete("$link?x=%zz"))
        assertNull("nothing completed", r.await(50))
        assertTrue("the real return still completes it", r.complete("$link?result=R"))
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

    @Test fun aClosedAuthTabEndsTheWaitAtOnceAsCancelled() = runBlocking {
        val r = AuthTabReturn("dev.example.app:/lb")
        val waiting = async { r.await(10 * 60_000L) }
        authTabResult(r, AUTH_TAB_CANCELED, null) // the tab (or the Custom Tab it fell back to) was closed
        assertEquals(mapOf("error" to "signin_cancelled"), kotlinx.coroutines.withTimeout(1000) { waiting.await() })
        val ok = AuthTabReturn("dev.example.app:/lb")
        authTabResult(ok, AUTH_TAB_OK, "dev.example.app:/lb?result=R")
        assertEquals(mapOf("result" to "R"), ok.await(1000))
        val failed = AuthTabReturn("dev.example.app:/lb")
        authTabResult(failed, 2, null) // RESULT_VERIFICATION_FAILED
        assertEquals(mapOf("error" to "signin_failed", "lb_reason" to "2"), failed.await(1000))
    }

    @Test fun theLaunchUsesTheAuthTabWheneverItsLauncherIsThere() {
        assertEquals(WebLaunch.AUTH_TAB, webLaunch(launcherRegistered = true, https = true, authTabSupported = false))
        assertEquals(WebLaunch.AUTH_TAB, webLaunch(launcherRegistered = true, https = false, authTabSupported = true))
        assertEquals(WebLaunch.NONE, webLaunch(launcherRegistered = true, https = false, authTabSupported = false))
        assertEquals(WebLaunch.CUSTOM_TAB, webLaunch(launcherRegistered = false, https = true, authTabSupported = false))
        assertEquals(WebLaunch.NONE, webLaunch(launcherRegistered = false, https = false, authTabSupported = true))
    }

    @Test fun noWayBackEndsAtOnce() = runBlocking {
        val r = AuthTabReturn("dev.example.app:/lb")
        assertTrue(r.notReceived())
        assertEquals(mapOf("error" to "return_not_received"), r.await(1000))
    }
}
