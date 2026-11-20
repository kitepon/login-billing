package dev.kitepon.loginbilling.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class StoresTest {
    @Test fun linkedDevicesRoundTripAndDamagedReadsEmpty() {
        val list = listOf(LinkedDevice("p1", "PC \"one\"", "2026-11-20T00:00:00Z"), LinkedDevice("p2", "Mac", "2026-11-20T01:00:00Z"))
        assertEquals(list, LinkedDevices.decode(LinkedDevices.encode(list)))
        assertEquals(emptyList<LinkedDevice>(), LinkedDevices.decode(null))
        assertEquals(emptyList<LinkedDevice>(), LinkedDevices.decode("{not json"))
    }

    @Test fun memoryStores() {
        val passes = MemoryPassStore()
        assertNull(passes.get())
        passes.set("P")
        assertEquals("P", passes.get())
        passes.delete()
        assertNull(passes.get())

        val linked = MemoryLinkedDevicesStore()
        linked.add(LinkedDevice("a", "one", "t1"))
        linked.add(LinkedDevice("a", "renamed", "t2"))
        linked.add(LinkedDevice("b", "two", "t3"))
        assertEquals(listOf("b", "a").sorted(), linked.list().map { it.passId }.sorted())
        assertEquals("renamed", linked.list().first { it.passId == "a" }.label)
        linked.remove("a")
        assertFalse(linked.list().any { it.passId == "a" })
    }

    @Test fun receiptToStringHidesThePurchaseToken() {
        assertFalse(Receipt("google", productId = "pro", purchaseToken = "TOKEN-SECRET").toString().contains("SECRET"))
    }
}
