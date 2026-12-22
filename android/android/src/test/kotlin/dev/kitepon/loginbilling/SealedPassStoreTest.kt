package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.LibraryFiles
import dev.kitepon.loginbilling.core.LoginBillingException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.KeyStoreException
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class SealedPassStoreTest {
    private val dir = Files.createTempDirectory("lb").toFile()
    private val files = LibraryFiles(dir)

    private class Keys(var key: SecretKey? = null, var failure: Exception? = null) : KeyProvider {
        val created = AtomicInteger()
        override fun find(): SecretKey? { failure?.let { throw it }; return key }
        override fun create(): SecretKey {
            created.incrementAndGet()
            Thread.sleep(20) // widens the window in which a second creator could slip in
            return KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also { key = it }
        }
    }

    @Test fun passRoundTripsAndIsNotStoredInTheClear() {
        val store = SealedPassStore(files, Keys())
        assertNull(store.get())
        store.set("PASS-VALUE")
        assertEquals("PASS-VALUE", store.get())
        assertFalse(String(files.read("pass")!!, Charsets.ISO_8859_1).contains("PASS-VALUE"))
        store.delete()
        assertNull(store.get())
    }

    @Test fun passIsDeletedWhenItsKeyIsReallyMissing() {
        val keys = Keys()
        SealedPassStore(files, keys).set("P")
        keys.key = null
        assertNull(SealedPassStore(files, keys).get())
        assertNull(files.read("pass"))
    }

    @Test fun passIsDeletedWhenTheCiphertextFailsAuthentication() {
        val keys = Keys()
        val store = SealedPassStore(files, keys)
        store.set("P")
        files.write("pass", files.read("pass")!!.also { it[it.size - 1] = (it.last().toInt() xor 1).toByte() })
        assertNull(store.get())
        assertNull(files.read("pass"))
        files.write("pass", ByteArray(5)) // too short to be a sealed pass
        assertNull(store.get())
        assertNull(files.read("pass"))
    }

    @Test fun otherSecurityErrorsThrowAndKeepThePass() {
        val keys = Keys()
        val store = SealedPassStore(files, keys)
        store.set("P")
        keys.failure = KeyStoreException("boom") // a Keystore fault of the moment
        assertEquals("pass_store_unavailable", assertThrows(LoginBillingException::class.java) { store.get() }.code)
        assertEquals("pass_store_unavailable", assertThrows(LoginBillingException::class.java) { store.set("Q") }.code)
        assertTrue(files.read("pass") != null)
        keys.failure = null
        assertEquals("P", store.get())
    }

    @Test fun aFileFailureIsPassStoreUnavailable() {
        File(dir, "pass").mkdirs() // a folder where the file belongs: read and write throw IOException
        val store = SealedPassStore(files, Keys())
        assertEquals("pass_store_unavailable", assertThrows(LoginBillingException::class.java) { store.get() }.code)
        assertEquals("pass_store_unavailable", assertThrows(LoginBillingException::class.java) { store.set("Q") }.code)
    }

    @Test fun theKeyIsCreatedOnceEvenWithConcurrentFirstUse() {
        val keys = Keys()
        val store = SealedPassStore(files, keys)
        val threads = List(8) { n -> Thread { store.set("P$n") } }
        threads.forEach { it.start() }
        threads.forEach { it.join() }
        assertEquals(1, keys.created.get())
        assertTrue(store.get()!!.startsWith("P"))
    }
}
