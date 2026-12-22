package dev.kitepon.loginbilling

import com.android.billingclient.api.BillingClient
import com.android.billingclient.api.BillingResult
import dev.kitepon.loginbilling.core.LoginBillingException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class AndroidLocalTest {
    private fun held(token: String, purchased: Boolean, acknowledged: Boolean) =
        Held(OwnPurchase("{\"purchaseToken\":\"$token\"}", "SIG-$token", listOf("pro"), token), purchased, acknowledged)

    @Test fun acknowledgesOnlyPaidOnesNotYetAcknowledged() = runBlocking {
        val acked = mutableListOf<String>()
        val own = ownOf(listOf(held("A", true, false), held("B", true, true), held("C", false, false))) { acked += it }
        assertEquals(listOf("A"), acked)
        assertEquals(listOf("A", "B"), own.map { it.purchaseToken }) // the pending one is not a proof yet
    }

    @Test fun aFailedAcknowledgeKeepsThePurchaseForTheNextCall() = runBlocking {
        val own = ownOf(listOf(held("A", true, false))) { throw IllegalStateException("offline") }
        assertEquals(listOf("A"), own.map { it.purchaseToken })
    }

    @Test fun aNonOkAcknowledgeResultIsAFailure() = runBlocking {
        val refused = BillingResult.newBuilder().setResponseCode(BillingClient.BillingResponseCode.ERROR).build()
        assertThrows(LoginBillingException::class.java) { checkAcknowledged(refused) }
        checkAcknowledged(BillingResult.newBuilder().setResponseCode(BillingClient.BillingResponseCode.OK).build())
        assertEquals(listOf("A"), ownOf(listOf(held("A", true, false))) { checkAcknowledged(refused) }.map { it.purchaseToken })
    }

    @Test fun tokenAndSignatureStayOutOfToString() = assertFalse(held("TOKEN-SECRET", true, true).own.toString().let { it.contains("SECRET") || it.contains("SIG") })

    @Test fun sendsTheFirstPurchaseOfAProductTheRulesNameElseNone() {
        val a = OwnPurchase("{}", "s", listOf("other"), "tA")
        val b = OwnPurchase("{}", "s", listOf("pro"), "tB")
        assertEquals("tB", forRequest(listOf(a, b), listOf("pro"))?.purchaseToken)
        assertEquals(null, forRequest(listOf(a), listOf("pro")))
        assertEquals("tA", forRequest(listOf(a, b), null)?.purchaseToken)
    }
}
