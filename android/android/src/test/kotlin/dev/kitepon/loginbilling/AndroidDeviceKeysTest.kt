package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.JcaDeviceKey
import dev.kitepon.loginbilling.core.Keyholes
import dev.kitepon.loginbilling.core.LibraryFiles
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/** Contract 1.47 on android: the keep/replace rules over a software key provider (the Keystore itself needs a device); one alias per storage name. */
class AndroidDeviceKeysTest {
    private val base = Files.createTempDirectory("nobackup").toFile()

    private class SoftKeys : EcKeyProvider {
        var key: JcaDeviceKey? = null
        override fun find() = key
        override fun create() = Keyholes.newSoftwareKey().let { (priv, pub) -> JcaDeviceKey(priv, pub) }.also { key = it }
        override fun delete() { key = null }
    }

    private val soft = SoftKeys()
    private fun keys() = AndroidDeviceKeys(LibraryFiles(storageFolder(base, DEFAULT_STORAGE)), soft)

    @Test fun theAliasIsPerStorageName() {
        assertEquals("login_billing_device_key", deviceKeyAlias(DEFAULT_STORAGE))
        assertEquals("approval_box_device_key", deviceKeyAlias("approval_box"))
    }

    @Test fun theSameAccountKeepsItsKeyAcrossInstances() {
        val pub = keys().keyFor("google", "sub-1").pub()
        assertEquals(pub, keys().keyFor("google", "sub-1").pub())
        assertEquals(pub, keys().current()!!.pub())
        assertTrue(File(base, "login_billing/keyhole_account").exists())
    }

    @Test fun anotherAccountLeavesWithTheOldKeyThenGetsANewOne() = runBlocking {
        val old = keys().keyFor("google", "sub-1")
        var leftWith: String? = null
        val fresh = keys().switchTo("google", "sub-2") { leftWith = it.pub() }
        assertEquals(old.pub(), leftWith)
        assertNotEquals(old.pub(), fresh.pub())
        assertEquals(fresh.pub(), soft.key!!.pub())
        assertTrue(Keyholes.verify(fresh.pub(), "t", fresh.sign("t")))
    }

    // 1.73: an unbound key is a Keystore key whose account record says "unbound"; the first sign-in rewrites the record and keeps the key.
    @Test fun anUnboundKeyIsBoundInPlaceByTheFirstSignIn() = runBlocking {
        val unbound = keys().ensureUnboundKey().pub()
        assertEquals(unbound, keys().ensureUnboundKey().pub()) // reused across instances
        assertEquals("unbound", File(base, "login_billing/keyhole_account").readText())
        assertNull(keys().keptFor("google", "sub-1"))
        var left = 0
        assertEquals(unbound, keys().switchTo("google", "sub-1") { left++ }.pub())
        assertEquals(0, left)
        assertEquals(unbound, soft.key!!.pub())
        assertEquals(unbound, keys().keptFor("google", "sub-1")!!.pub())
        assertNotEquals("unbound", File(base, "login_billing/keyhole_account").readText())
        // bound now: another account leaves and rotates
        assertNotEquals(unbound, keys().switchTo("google", "sub-2") { left++ }.pub())
        assertEquals(1, left)
    }

    @Test fun aKeyWithNoAccountRecordBelongsToNoKnownAccount() = runBlocking {
        soft.create()
        var left = 0
        keys().switchTo("google", "sub-1") { left++ }
        assertEquals(1, left)
    }

    // 1.48: the phone signs with the kept key of its own account only; a key with no account record is no account's key.
    @Test fun keptForAnswersOnlyTheKeyOfThatAccount() {
        val k = keys()
        assertNull(k.keptFor("google", "sub-1"))
        val pub = k.keyFor("google", "sub-1").pub()
        assertEquals(pub, keys().keptFor("google", "sub-1")!!.pub())
        assertNull(k.keptFor("google", "sub-2"))
        File(base, "login_billing/keyhole_account").delete()
        assertNull(k.keptFor("google", "sub-1"))
        assertEquals(pub, k.current()!!.pub())
    }

    // 1.48: every signature of the Keystore-backed path goes through the one r||s conversion, which makes s low.
    @Test fun aKeysSignaturesAreLowS() {
        val key = keys().keyFor("google", "sub-1")
        repeat(100) {
            val s = java.math.BigInteger(1, Keyholes.unb64u(key.sign("t$it"))!!.copyOfRange(32, 64))
            assertTrue(s <= java.math.BigInteger("7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8", 16))
        }
    }

    @Test fun aFileFailureIsKeyStoreUnavailable() {
        soft.create()
        File(base, "login_billing/keyhole_account").mkdirs() // a folder where the file belongs
        for (call in listOf<() -> Any?>({ keys().current() }, { keys().keyFor("google", "sub-1") }))
            assertEquals("key_store_unavailable", try { call(); "none" } catch (e: dev.kitepon.loginbilling.core.LoginBillingException) { e.code })
    }

    @Test fun deleteKeyRemovesTheKeyAndTheAccountRecord() {
        val k = keys()
        k.keyFor("google", "sub-1")
        k.deleteKey()
        assertNull(k.current())
        assertNull(soft.key)
        assertTrue(!File(base, "login_billing/keyhole_account").exists())
        k.deleteKey()
    }
}
