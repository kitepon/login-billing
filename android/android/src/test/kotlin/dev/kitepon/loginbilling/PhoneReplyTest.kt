package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.LoginBillingException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** 0.31.7: the phone's reply by its sign-in's provider (an Apple-signed Android parent answered signin_failed through a Google token before). */
class PhoneReplyTest {
    private val play = OwnPurchase("{\"p\":1}", "SIG", listOf("pro"), "tok")
    private fun boom(code: String): suspend () -> String = { throw LoginBillingException(code) }

    @Test fun appleRepliesNoneWithAnAppleTokenAndNeverTouchesPlayOrGoogle() = runBlocking {
        val r = phoneReply("apple", true, own = { throw AssertionError("no Play query") }, googlePt = { throw AssertionError("no Google token") }, applePt = { "apple.pt" })
        assertEquals("none", r.s); assertEquals("apple.pt", r.pt); assertNull(r.data); assertNull(r.sig)
    }

    @Test fun appleWithNoAddNeedsNoToken() = runBlocking {
        val r = phoneReply("apple", false, own = { play }, googlePt = boom("x"), applePt = boom("signin_failed"))
        assertEquals("none", r.s); assertNull(r.pt)
    }

    @Test fun appleSignInFailureEndsTheAnswerWithItsCode() {
        for (code in listOf("signin_cancelled", "return_not_received", "signin_failed", "provider_unsupported"))
            assertEquals(code, assertThrows(LoginBillingException::class.java) { runBlocking { phoneReply("apple", true, { null }, boom("g"), boom(code)) } }.code)
    }

    @Test fun googleKeepsItsReplies() = runBlocking {
        val paid = phoneReply("google", true, own = { play }, googlePt = { "g.pt" }, applePt = boom("no"))
        assertEquals("google", paid.s); assertEquals("SIG", paid.sig); assertEquals("{\"p\":1}", paid.data); assertEquals("g.pt", paid.pt)
        val none = phoneReply("google", true, own = { null }, googlePt = { "g.pt" }, applePt = boom("no"))
        assertEquals("none", none.s); assertEquals("g.pt", none.pt)
        val noAdd = phoneReply("google", false, own = { null }, googlePt = boom("x"), applePt = boom("no"))
        assertNull(noAdd.pt)
        // a none reply whose Google token cannot be made goes as a plain none (no add), as before
        assertNull(phoneReply("google", true, own = { null }, googlePt = boom("signin_cancelled"), applePt = boom("no")).pt)
        assertEquals("signin_failed", assertThrows(LoginBillingException::class.java) { runBlocking { phoneReply("google", true, { play }, boom("signin_failed"), boom("no")) } }.code)
    }
}
