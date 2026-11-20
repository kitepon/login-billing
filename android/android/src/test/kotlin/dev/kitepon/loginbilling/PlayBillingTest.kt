package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.Receipt
import dev.kitepon.loginbilling.core.ReceiptOutcome
import dev.kitepon.loginbilling.core.ReceiptOutcome.ATTACHED
import dev.kitepon.loginbilling.core.ReceiptOutcome.INVALID
import dev.kitepon.loginbilling.core.ReceiptOutcome.OTHER_ACCOUNT
import dev.kitepon.loginbilling.core.ReceiptOutcome.STORE_UNREACHABLE
import dev.kitepon.loginbilling.core.ReceiptResult
import dev.kitepon.loginbilling.core.LoginBillingException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class PlayBillingTest {
    @Test fun onlyPurchasedOnesBecomeReceipts() {
        val list = listOf(
            PurchaseInfo(listOf("pro"), "T1", purchased = true),
            PurchaseInfo(listOf("coins"), "T2", purchased = false), // pending
        )
        assertEquals(listOf(Receipt("google", productId = "pro", purchaseToken = "T1")), receiptsOf(list))
    }

    @Test fun oneReceiptPerProductIdWithoutDuplicates() {
        val list = listOf(
            PurchaseInfo(listOf("a", "b"), "T1", true),
            PurchaseInfo(listOf("a"), "T1", true),
        )
        assertEquals(listOf("a" to "T1", "b" to "T1"), receiptsOf(list).map { it.productId to it.purchaseToken })
        assertEquals(emptyList<Receipt>(), receiptsOf(emptyList()))
    }

    @Test fun purchaseTokenStaysOutOfToString() = assertFalse(PurchaseInfo(listOf("pro"), "TOKEN-SECRET", true).toString().contains("SECRET"))

    private fun delivery(sent: MutableList<List<Receipt>>, vararg answers: List<ReceiptOutcome>): ReceiptDelivery {
        val queue = answers.toMutableList()
        return ReceiptDelivery { receipts -> sent += receipts; ReceiptResult(emptyList(), emptyList(), queue.removeAt(0)) }
    }

    private fun r(token: String) = Receipt("google", productId = "pro", purchaseToken = token)

    @Test fun purchasedOnesAreSentAlthoughNobodyWaitsAndPendingOnesAreNot() = runBlocking {
        val sent = mutableListOf<List<Receipt>>()
        val d = delivery(sent, listOf(ATTACHED))
        assertEquals(null, d.deliver(listOf(PurchaseInfo(listOf("pro"), "T2", purchased = false))))
        assertEquals(emptyList<List<Receipt>>(), sent)
        assertEquals(listOf(ATTACHED), d.deliver(listOf(PurchaseInfo(listOf("pro"), "T1", true), PurchaseInfo(listOf("pro"), "T2", false)))!!.receiptResults)
        assertEquals(listOf(listOf(r("T1"))), sent)
    }

    @Test fun otherAccountAndInvalidAreKeptBackStoreUnreachableAndAttachedAreSentAgain() = runBlocking {
        val sent = mutableListOf<List<Receipt>>()
        val d = delivery(sent, listOf(OTHER_ACCOUNT, INVALID, STORE_UNREACHABLE, ATTACHED), listOf(STORE_UNREACHABLE, ATTACHED))
        val all = listOf(r("a"), r("b"), r("c"), r("d"))
        d.send(all)
        assertEquals(listOf(r("c"), r("d")), d.fresh(all))
        d.send(d.fresh(all))
        assertEquals(listOf(all, listOf(r("c"), r("d"))), sent)
    }

    @Test fun theListenerDeliversACompletedPurchaseWhenNobodyWaits() = runBlocking {
        val sent = mutableListOf<List<Receipt>>()
        val d = delivery(sent, listOf(ATTACHED))
        onPurchasesUpdated(Update.OK, listOf(PurchaseInfo(listOf("pro"), "LATE", purchased = true)), waiter = null, delivery = d)
        assertEquals(listOf(listOf(r("LATE"))), sent)
    }

    @Test fun theListenerDoesNotSendAPendingPurchase() = runBlocking {
        val sent = mutableListOf<List<Receipt>>()
        val waiter = CompletableDeferred<ReceiptResult?>()
        onPurchasesUpdated(Update.OK, listOf(PurchaseInfo(listOf("pro"), "PENDING", purchased = false)), waiter, delivery(sent))
        assertEquals(emptyList<List<Receipt>>(), sent)
        assertNull(waiter.await())
    }

    @Test fun theListenerDeliversFirstThenCompletesTheWaiter() = runBlocking {
        val sent = mutableListOf<List<Receipt>>()
        val waiter = CompletableDeferred<ReceiptResult?>()
        onPurchasesUpdated(Update.OK, listOf(PurchaseInfo(listOf("pro"), "NOW", true)), waiter, delivery(sent, listOf(ATTACHED)))
        assertEquals(listOf(ATTACHED), waiter.await()!!.receiptResults)
        assertEquals(1, sent.size)
    }

    @Test fun aFailedDeliveryWithNobodyWaitingIsQuietAndWithAWaiterIsReported() = runBlocking {
        val failing = ReceiptDelivery { throw LoginBillingException("unreachable") }
        onPurchasesUpdated(Update.OK, listOf(PurchaseInfo(listOf("pro"), "X", true)), null, failing)
        val waiter = CompletableDeferred<ReceiptResult?>()
        onPurchasesUpdated(Update.OK, listOf(PurchaseInfo(listOf("pro"), "X", true)), waiter, failing)
        assertEquals("unreachable", runCatching { waiter.await() }.exceptionOrNull()?.message)
    }

    @Test fun aSignInThatCarriedReceiptsRecordsTheirVerdicts() {
        val d = delivery(mutableListOf())
        d.record(listOf(r("a"), r("b")), listOf(INVALID, ATTACHED))
        assertEquals(listOf(r("b")), d.fresh(listOf(r("a"), r("b"))))
    }
}
