package dev.kitepon.loginbilling

import android.app.Activity
import dev.kitepon.loginbilling.core.AuthTabResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** Contract 1.76: how the Auth Tab's result code reads: OK is the return, CANCELED the person closing it, anything else (verification failed or timed out: 2 and 3 in androidx.browser) is a failure of the opened tab (0.31.6), never a fallback to a second tab. */
class AuthTabResultTest {
    @Test fun okCarriesTheFragmentCanceledIsTheCancelAndAnythingElseFallsBack() {
        assertEquals("a=b", (authTabResult(Activity.RESULT_OK, "a=b") as AuthTabResult.Returned).fragment)
        assertTrue(authTabResult(Activity.RESULT_OK, null) is AuthTabResult.Returned)
        assertSame(AuthTabResult.Cancelled, authTabResult(Activity.RESULT_CANCELED, "a=b"))
        for (code in listOf(2, 3, 1000)) assertEquals(code, (authTabResult(code, null) as AuthTabResult.Failed).code)
    }
}
