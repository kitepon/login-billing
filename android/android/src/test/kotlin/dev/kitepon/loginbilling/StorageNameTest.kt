package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.LibraryFiles
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** Contract 1.24 on android: one storage name per instance; the default name is the folder and key alias of every version before 0.18.0. */
class StorageNameTest {
    private val base = Files.createTempDirectory("nobackup").toFile()

    private class Keys : KeyProvider {
        private var key: SecretKey? = null
        override fun find() = key
        override fun create(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also { key = it }
    }

    @Test fun theDefaultNameIsTodaysPlace() {
        assertEquals(File(base, "login_billing"), storageFolder(base, DEFAULT_STORAGE))
        assertEquals("login_billing_pass_key", keyAlias(DEFAULT_STORAGE))
    }

    @Test fun aPassFromBefore018ReadsUnchangedUnderTheDefaultName() {
        val keys = Keys()
        SealedPassStore(LibraryFiles(File(base, "login_billing")), keys).set("OLD-PASS") // where 0.17 wrote it
        assertEquals("OLD-PASS", SealedPassStore(LibraryFiles(storageFolder(base, DEFAULT_STORAGE)), keys).get())
    }

    @Test fun twoNamesKeepTwoPassesAndTheirOwnFiles() {
        val home = SealedPassStore(LibraryFiles(storageFolder(base, DEFAULT_STORAGE)), Keys())
        val foreign = SealedPassStore(LibraryFiles(storageFolder(base, "approval_box")), Keys())
        home.set("HOME-PASS")
        foreign.set("FOREIGN-PASS")
        assertEquals("HOME-PASS", home.get())
        assertEquals("FOREIGN-PASS", foreign.get())
        foreign.delete()
        assertNull(foreign.get())
        assertEquals("HOME-PASS", home.get())
        assertTrue(File(base, "login_billing/pass").exists())
        assertFalse(File(base, "approval_box/pass").exists())
        assertEquals("approval_box_pass_key", keyAlias("approval_box"))
    }

    @Test fun aNameOutsideTheAlphabetIsRefused() {
        for (bad in listOf("", "../x", "Login", "a/b", "x".repeat(41))) assertThrows(bad, IllegalArgumentException::class.java) { storageFolder(base, bad) }
    }
}

/** Contract 1.29 on android: two instances of different origins on one storage name are refused when the second is made. */
class StoreInUseTest {
    private val base = java.nio.file.Files.createTempDirectory("nobackup").toFile()
    private class Keys : KeyProvider {
        override fun find(): javax.crypto.SecretKey? = null
        override fun create(): javax.crypto.SecretKey = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    }
    private fun store(name: String) = KeystorePassStore(storageFolder(base, name), Keys())
    private fun device(origin: String, s: dev.kitepon.loginbilling.core.PassStore) =
        dev.kitepon.loginbilling.core.StoreDevice(dev.kitepon.loginbilling.core.WireClient("$origin/auth/v1"), s, dev.kitepon.loginbilling.core.MemoryLinkedDevicesStore())

    @Test fun theDefaultNameTwiceForTwoOriginsIsRefusedAndOwnNamesWork() {
        val home = device("https://home.example", store(DEFAULT_STORAGE)) // held: a live instance
        val e = assertThrows(IllegalStateException::class.java) { device("https://approval.example", store(DEFAULT_STORAGE)) }
        assertEquals("store_in_use", e.message)
        device("https://approval.example", store("approval_box"))
        device("https://home.example", store(DEFAULT_STORAGE)) // the same origin again: allowed
        assertEquals(dev.kitepon.loginbilling.core.PassKind.NONE, home.passKind)
    }
}
