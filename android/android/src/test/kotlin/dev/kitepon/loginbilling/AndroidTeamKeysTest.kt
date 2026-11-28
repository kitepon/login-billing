package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.JcaDeviceKey
import dev.kitepon.loginbilling.core.Keyholes
import dev.kitepon.loginbilling.core.LibraryFiles
import dev.kitepon.loginbilling.core.LoginBillingException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/** Contract 1.64 on android: the pending slot and the adopted keys over a software key provider (the Keystore itself needs a device). */
class AndroidTeamKeysTest {
    private val base = Files.createTempDirectory("nobackup").toFile()
    private val store = HashMap<String, JcaDeviceKey>()
    private val team = Keyholes.b64u(ByteArray(16) { 0x11 })
    private val team2 = Keyholes.b64u(ByteArray(16) { 0x12 })

    private fun provider(alias: String) = object : EcKeyProvider {
        override fun find() = store[alias]
        override fun create() = Keyholes.newSoftwareKey().let { (priv, pub) -> JcaDeviceKey(priv, pub) }.also { store[alias] = it }
        override fun delete() { store.remove(alias) }
    }

    private fun keys(name: String = DEFAULT_STORAGE) = AndroidTeamKeys(LibraryFiles(storageFolder(base, name)), name, ::provider)

    @Test fun aKeyIsPendingThenAdoptedUnderItsTeamAndSurvivesANewInstance() {
        val k = keys()
        val pending = k.makePending()
        assertNull(k.keyOf(team))
        k.adopt(team, "E1", "label-1", "hash-1")
        assertEquals(pending.pub(), keys().keyOf(team)!!.pub())
        assertEquals("hash-1", keys().nameHashOf(team))
        assertEquals(1, store.size)
        assertTrue(File(base, "login_billing/lbt1_t_$team").readText().startsWith("label-1\n"))
        assertTrue(!File(base, "login_billing/lbt1_pending").exists())
        assertTrue(Keyholes.verify(pending.pub(), "t", keys().keyOf(team)!!.sign("t")))
    }

    @Test fun aNewPendingKeyReplacesAnOldOneAndDropPendingLeavesNothing() {
        val k = keys()
        k.makePending(); k.makePending()
        assertEquals(1, store.size)
        k.dropPending()
        assertEquals(0, store.size)
        k.dropPending() // nothing pending is deleted already
        assertEquals(0, store.size)
    }

    @Test fun adoptingAgainReplacesTheTeamsOldKeyAndDeleteRemovesIt() {
        val k = keys()
        val first = k.makePending(); k.adopt(team, "E1", "l1", "h1")
        val second = k.makePending(); k.adopt(team, "E2", "l2", "h2")
        assertNotEquals(first.pub(), second.pub())
        assertEquals(second.pub(), k.keyOf(team)!!.pub())
        assertEquals(1, store.size)
        k.makePending(); k.adopt(team2, "E3", "l3", "h3")
        assertEquals(2, store.size)
        k.delete(team)
        assertNull(k.keyOf(team)); assertNull(k.nameHashOf(team))
        assertEquals(1, store.size)
        k.delete(team) // deleted already
    }

    @Test fun adoptingWithNothingPendingAndATeamThatIsNoFileNameAreRefused() {
        val k = keys()
        assertEquals("key_store_unavailable", try { k.adopt(team, "E1", "l", "h"); "none" } catch (e: LoginBillingException) { e.code })
        assertEquals("bad_request", try { k.keyOf("../x"); "none" } catch (e: LoginBillingException) { e.code })
    }

    @Test fun aliasesArePerStorageName() {
        assertTrue(teamKeyAlias("approval_box", "ab").startsWith("approval_box_lbt1-"))
        keys("approval_box").makePending()
        assertTrue(store.keys.single().startsWith("approval_box_lbt1-"))
    }
}
