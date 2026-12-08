package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions

/** Contract 1.47: one key per account; the same account goes on with it, another account leaves first, then a new key. The rules run on both stores. */
class DeviceKeysTest {
    private val base = Files.createTempDirectory("keyholes").toFile()
    private val dir = File(base, "not/made/yet")

    private fun stores(): Map<String, () -> DeviceKeys> {
        val memory = MemoryDeviceKeys()
        val file = FileDeviceKeys(dir)
        return mapOf("memory" to { memory }, "file" to { file })
    }

    private fun each(check: (DeviceKeys) -> Unit) {
        val made = stores()
        for ((name, store) in made) {
            try { check(store()) } catch (e: AssertionError) { throw AssertionError("$name: ${e.message}", e) }
            File(dir, "device-key").delete()
        }
    }

    // 1.73 (11.2): a store-capable parent has a key before any sign-in; the first sign-in binds that very key in place.
    @Test fun anUnboundKeyIsMadeOnceAndReused() {
        val keys = MemoryDeviceKeys(storeCapable = true)
        assertNull(keys.current())
        val first = keys.ensureUnboundKey()
        assertEquals(first.pub(), keys.ensureUnboundKey().pub())
        assertEquals(first.pub(), keys.current()!!.pub())
        assertNull("no account owns it yet", keys.keptFor("google", "sub-1"))
        val text = "hello"
        assertTrue(Keyholes.verify(first.pub(), text, first.sign(text)))
    }

    @Test fun aKeyStoreThatCannotBeAParentMakesNoUnboundKey() {
        assertEquals("parent_unsupported", try { MemoryDeviceKeys().ensureUnboundKey(); "none" } catch (e: LoginBillingException) { e.code })
        assertEquals("parent_unsupported", try { FileDeviceKeys(dir).ensureUnboundKey(); "none" } catch (e: LoginBillingException) { e.code })
    }

    @Test fun theFirstSignInBindsTheUnboundKeyInPlaceWithoutLeaving() {
        val keys = MemoryDeviceKeys(storeCapable = true)
        val unbound = keys.ensureUnboundKey().pub()
        var left = 0
        val bound = runBlocking { keys.switchTo("google", "sub-1") { left++ } }
        assertEquals("the same key, not a new one", unbound, bound.pub())
        assertEquals(0, left)
        assertEquals(unbound, keys.keptFor("google", "sub-1")!!.pub())
        // keyFor binds the same way
        val other = MemoryDeviceKeys(storeCapable = true)
        val u2 = other.ensureUnboundKey().pub()
        assertEquals(u2, other.keyFor("apple", "p").pub())
        assertEquals(u2, other.keptFor("apple", "p")!!.pub())
    }

    @Test fun aBoundKeyStillLeavesAndRotatesOnAnotherAccount() {
        val keys = MemoryDeviceKeys(storeCapable = true)
        val unbound = keys.ensureUnboundKey().pub()
        runBlocking { keys.switchTo("google", "sub-1") { } } // bound
        assertEquals("same account: same key", unbound, runBlocking { keys.switchTo("google", "sub-1") { error("no leave") } }.pub())
        assertEquals("ensure reuses the bound key", unbound, keys.ensureUnboundKey().pub())
        var leftWith: String? = null
        val fresh = runBlocking { keys.switchTo("google", "sub-2") { leftWith = it.pub() } }
        assertEquals(unbound, leftWith)
        assertNotEquals(unbound, fresh.pub())
    }

    @Test fun aFileKeyBindsInPlaceToo() {
        // the file store never makes an unbound key (not a parent), but a file that holds one (written by a store-capable build) binds the same way
        val keys = FileDeviceKeys(dir)
        val k = keys.keyFor("google", "sub-1")
        val file = File(dir, "device-key")
        file.writeText(file.readLines().let { listOf(UNBOUND_ACCOUNT) + it.drop(1) }.joinToString("\n") + "\n")
        assertNull(keys.keptFor("google", "sub-1"))
        assertEquals(k.pub(), keys.keyFor("apple", "p").pub())
        assertEquals(k.pub(), FileDeviceKeys(dir).keptFor("apple", "p")!!.pub())
    }

    @Test fun theSameAccountGetsTheSameKey() = each { keys ->
        assertNull(keys.current())
        val first = keys.keyFor("google", "sub-1")
        assertEquals(first.pub(), keys.keyFor("google", "sub-1").pub())
        assertEquals(first.pub(), keys.current()!!.pub())
        val text = "hello"
        assertTrue(Keyholes.verify(first.pub(), text, keys.keyFor("google", "sub-1").sign(text)))
        // The same account again through switchTo: no leave.
        var left = 0
        val again = runBlocking { keys.switchTo("google", "sub-1") { left++ } }
        assertEquals(first.pub(), again.pub())
        assertEquals(0, left)
    }

    @Test fun anotherAccountIsRefusedByKeyForAndLeavesBySwitchTo() = each { keys ->
        val old = keys.keyFor("google", "sub-1")
        assertEquals("account_changed", try { keys.keyFor("google", "sub-2"); "none" } catch (e: LoginBillingException) { e.code })
        assertEquals(old.pub(), keys.current()!!.pub()) // refused: nothing deleted

        var leftWith: String? = null
        var keptWhileLeaving: String? = null
        val fresh = runBlocking {
            keys.switchTo("google", "sub-2") { k -> leftWith = k.pub(); keptWhileLeaving = keys.current()?.pub() }
        }
        assertEquals(old.pub(), leftWith)
        assertEquals("the old key still exists while leave runs", old.pub(), keptWhileLeaving)
        assertNotEquals(old.pub(), fresh.pub())
        assertEquals(fresh.pub(), keys.current()!!.pub())
        assertEquals(fresh.pub(), keys.keyFor("google", "sub-2").pub())
        // The old account is another account now, too.
        assertEquals("account_changed", try { keys.keyFor("google", "sub-1"); "none" } catch (e: LoginBillingException) { e.code })
    }

    @Test fun aFailedLeaveStillDeletesTheOldKeyAndPassesTheFailureOn() = each { keys ->
        val old = keys.keyFor("google", "sub-1")
        val failed = try { runBlocking { keys.switchTo("google", "sub-2") { throw LoginBillingException("unreachable") } }; "none" } catch (e: LoginBillingException) { e.code }
        assertEquals("unreachable", failed)
        assertNull(keys.current())
        val fresh = keys.keyFor("google", "sub-2")
        assertNotEquals(old.pub(), fresh.pub())
    }

    @Test fun signingInAsAnotherProviderWithTheSameSubjectIsAnotherAccount() = each { keys ->
        keys.keyFor("google", "sub-1")
        var left = 0
        runBlocking { keys.switchTo("apple", "sub-1") { left++ } }
        assertEquals(1, left)
    }

    @Test fun deleteKeyRemovesItAndIsRepeatable() = each { keys ->
        val old = keys.keyFor("google", "sub-1")
        keys.deleteKey()
        assertNull(keys.current())
        keys.deleteKey()
        assertNotEquals(old.pub(), keys.keyFor("google", "sub-1").pub())
    }

    @Test fun theFileStoreKeepsTheKeyAcrossInstancesWith0600In0700() {
        assumeTrue(Files.getFileStore(base.toPath()).supportsFileAttributeView("posix"))
        val pub = FileDeviceKeys(dir).keyFor("google", "sub-1").pub()
        val again = FileDeviceKeys(dir)
        assertEquals(pub, again.current()!!.pub())
        assertEquals(pub, again.keyFor("google", "sub-1").pub())
        assertTrue(Keyholes.verify(pub, "x", again.current()!!.sign("x")))
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(File(dir, "device-key").toPath()))
        assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(dir.toPath()))
        assertEquals(listOf("device-key"), dir.list()!!.toList())
        // A key made again over the old one keeps 0600 and leaves no aside file.
        runBlocking { again.switchTo("google", "sub-2") {} }
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(File(dir, "device-key").toPath()))
        assertEquals(listOf("device-key"), dir.list()!!.toList())
        assertFalse(Files.getPosixFilePermissions(File(dir, "device-key").toPath()).contains(PosixFilePermission.GROUP_READ))
    }

    // 1.48: a missing file is no key; a file that exists but cannot be read, is short or is malformed is key_store_unavailable, never "no key".
    @Test fun aMissingFileIsNoKeyButADamagedOneIsKeyStoreUnavailable() {
        val keys = FileDeviceKeys(dir)
        assertNull(keys.current())
        assertNull(keys.keptFor("google", "sub-1"))
        val good = keys.keyFor("google", "sub-1").pub()
        val text = File(dir, "device-key").readLines()
        for ((name, damaged) in mapOf(
            "garbage" to "garbage\n", "empty" to "", "short" to text.take(2).joinToString("\n") + "\n",
            "private key not base64" to "${text[0]}\n${text[1]}\n%%%\n", "private key not a key" to "${text[0]}\n${text[1]}\nAAAA\n",
            "public point not a point" to "${text[0]}\nAAAA\n${text[2]}\n",
        )) {
            File(dir, "device-key").writeText(damaged)
            for (call in listOf<() -> Unit>({ keys.current() }, { keys.keyFor("google", "sub-1") }, { keys.keptFor("google", "sub-1") }, { runBlocking { keys.switchTo("google", "sub-1") {} } }))
                assertEquals(name, "key_store_unavailable", try { call(); "none" } catch (e: LoginBillingException) { e.code })
        }
        // The way out is deleteKey (it never reads the file): then a new key is made.
        keys.deleteKey()
        assertNull(keys.current())
        assertNotEquals(good, keys.keyFor("google", "sub-1").pub())
    }

    @Test fun aFileThatCannotBeReadIsKeyStoreUnavailable() {
        assumeTrue(Files.getFileStore(base.toPath()).supportsFileAttributeView("posix"))
        val keys = FileDeviceKeys(dir)
        keys.keyFor("google", "sub-1")
        val file = File(dir, "device-key")
        Files.setPosixFilePermissions(file.toPath(), emptySet())
        try {
            assumeTrue("running as a user that ignores file modes", !file.canRead())
            assertEquals("key_store_unavailable", try { keys.current(); "none" } catch (e: LoginBillingException) { e.code })
        } finally { Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------")) }
    }

    // 1.48: the phone signs only with the kept key whose account is its own kept sign-in.
    @Test fun keptForAnswersOnlyTheKeyOfThatAccount() = each { keys ->
        assertNull(keys.keptFor("google", "sub-1"))
        val k = keys.keyFor("google", "sub-1")
        assertEquals(k.pub(), keys.keptFor("google", "sub-1")!!.pub())
        assertNull(keys.keptFor("google", "sub-2"))
        assertNull(keys.keptFor("apple", "sub-1"))
        assertEquals(k.pub(), keys.current()!!.pub()) // asking never changes what is kept
    }
}
