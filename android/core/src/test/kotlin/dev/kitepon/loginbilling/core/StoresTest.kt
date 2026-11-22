package dev.kitepon.loginbilling.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class StoresTest {
    @Test fun linkedDevicesRoundTripAndDamagedReadsEmpty() {
        val list = listOf(LinkedDevice("p1", "PC \"one\"", "2026-11-20T00:00:00Z"), LinkedDevice("p2", "Mac", "2026-11-20T01:00:00Z"))
        assertEquals(list, LinkedDevices.decode(LinkedDevices.encode(list)))
        assertEquals(emptyList<LinkedDevice>(), LinkedDevices.decode(null))
        assertEquals(emptyList<LinkedDevice>(), LinkedDevices.decode("{not json"))
    }

    @Test fun memoryStores() {
        val passes = MemoryPassStore()
        assertNull(passes.kept())
        passes.set("P")
        assertEquals("P", passes.kept())
        passes.delete()
        assertNull(passes.kept())

        val linked = MemoryLinkedDevicesStore()
        linked.add(LinkedDevice("a", "one", "t1"))
        linked.add(LinkedDevice("a", "renamed", "t2"))
        linked.add(LinkedDevice("b", "two", "t3"))
        assertEquals(listOf("b", "a").sorted(), linked.list().map { it.passId }.sorted())
        assertEquals("renamed", linked.list().first { it.passId == "a" }.label)
        linked.remove("a")
        assertFalse(linked.list().any { it.passId == "a" })
    }

    @Test fun libraryFilesKeepAccountAndLinkedDevicesAndClearThem() {
        val dir = Files.createTempDirectory("lb").toFile().resolve("sub")
        val files = LibraryFiles(dir)
        val account = FileAccountStore(files)
        val linked = FileLinkedDevicesStore(files)
        assertNull(account.get())
        assertTrue(linked.list().isEmpty())
        account.set(Account("k1", "m1"))
        linked.add(LinkedDevice("a", "one", "t1"))
        linked.add(LinkedDevice("b", "two", "t2"))
        linked.remove("a")
        // A second object over the same directory sees the same data (it is on disk, not in memory).
        assertEquals(Account("k1", "m1"), FileAccountStore(LibraryFiles(dir)).get())
        assertEquals(listOf("b"), FileLinkedDevicesStore(LibraryFiles(dir)).list().map { it.passId })
        assertEquals(setOf("account.json", "linked.json"), dir.list()!!.toSet())
        account.delete()
        linked.clear()
        assertNull(account.get())
        assertTrue(linked.list().isEmpty())
        assertTrue(dir.list()!!.isEmpty())
        files.write("account.json", "{damaged".toByteArray())
        assertNull(FileAccountStore(files).get())
    }

    @Test fun receiptToStringHidesThePurchaseToken() {
        assertFalse(Receipt("google", productId = "pro", purchaseToken = "TOKEN-SECRET").toString().contains("SECRET"))
    }

    // Contract 1.23: each case starts from a directory that does not exist (a fresh install).
    @Test fun aStoreThatDoesNotExistYetIsNoPassAndADeleteThatFailsIsAnError() {
        val top = kotlin.io.path.createTempDirectory().toFile()
        try {
            val files = LibraryFiles(File(top, "not/made/yet"))
            assertNull(files.read("pass"))
            files.delete("pass")
            assertFalse("delete changes nothing", File(top, "not").exists())
            files.write("pass", "P".toByteArray())
            assertEquals("P", files.read("pass")!!.decodeToString())
            val dir = File(top, "not/made/yet")
            dir.setWritable(false)
            try {
                assertEquals("pass_store_unavailable", assertThrows(LoginBillingException::class.java) { files.delete("pass") }.code)
                assertEquals("the record stays and is still read", "P", files.read("pass")!!.decodeToString())
            } finally { dir.setWritable(true) }
        } finally { top.deleteRecursively() }
    }
}
