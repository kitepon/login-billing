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

    @Test fun aKeyWithNoAccountRecordBelongsToNoKnownAccount() = runBlocking {
        soft.create()
        var left = 0
        keys().switchTo("google", "sub-1") { left++ }
        assertEquals(1, left)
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
