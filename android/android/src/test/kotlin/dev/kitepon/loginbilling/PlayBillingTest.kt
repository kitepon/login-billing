package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.Receipt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
}
