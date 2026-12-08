package dev.kitepon.loginbilling.dotnet

import dev.kitepon.loginbilling.core.Add
import dev.kitepon.loginbilling.core.AdmitConsent
import dev.kitepon.loginbilling.core.BrowserAdmit
import dev.kitepon.loginbilling.core.Keyholes
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.MemoryDeviceKeys
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors

/** 1.48: one DeviceKeys per storage name for DotnetKeyholes and DotnetLocalForm together, and the leave of the client under that name; 1.57: and its admit. */
class KeyRegistryTest {
    @Test fun oneStoreForOneName() {
        val r = KeyRegistry()
        var made = 0
        val a = r.keysFor("shop") { made++; MemoryDeviceKeys() }
        assertSame(a, r.keysFor("shop") { made++; MemoryDeviceKeys() })
        assertNotSame(a, r.keysFor("other") { made++; MemoryDeviceKeys() })
        assertEquals(2, made)
    }

    // 1.73: the unbound key made through one facade is the key the other facade's first sign-in binds in place (one store for the name).
    @Test fun theUnboundKeyIsBoundInPlaceInTheSharedStore() = runBlocking {
        val r = KeyRegistry()
        val a = r.keysFor("shop") { MemoryDeviceKeys(storeCapable = true) }
        val unbound = a.ensureUnboundKey().pub()
        val b = r.keysFor("shop") { MemoryDeviceKeys(storeCapable = true) }
        assertEquals(unbound, b.switchTo("google", "sub-1", r.leaveFor("shop")).pub())
        assertEquals(unbound, a.keptFor("google", "sub-1")!!.pub())
    }

    @Test fun parallelAskersGetTheSameStore() {
        val r = KeyRegistry()
        val pool = Executors.newFixedThreadPool(8)
        val go = CountDownLatch(1)
        val got = (1..8).map { pool.submit<Any> { go.await(); r.keysFor("shop") { MemoryDeviceKeys() } } }
        go.countDown()
        assertEquals(1, got.map { System.identityHashCode(it.get()) }.toSet().size)
        pool.shutdown()
    }

    @Test fun theAdmitIsTheOneRegisteredUnderTheNameAndWithoutOneItIsAdmitMissing() = runBlocking {
        val r = KeyRegistry()
        val key = MemoryDeviceKeys().keyFor("google", "s")
        val add = Keyholes.signAdd("dev.example.app", key, Keyholes.newSoftwareKey().second, "child", 1L)
        val admit = r.admitFor("shop") // asked for before any client exists
        val consent = AdmitConsent("id", 1L, "s")
        assertEquals("admit_missing", try { admit.admit(add, consent); "none" } catch (e: LoginBillingException) { e.code })
        val sent = mutableListOf<String>()
        r.registerAdmit("shop", object : BrowserAdmit { override suspend fun admit(add: Add, consent: AdmitConsent) { sent += add.key } })
        admit.admit(add, consent)
        assertEquals("admit_missing", try { r.admitFor("other").admit(add, consent); "none" } catch (e: LoginBillingException) { e.code })
        assertEquals(listOf(add.key), sent)
    }

    @Test fun theLeaveIsTheOneRegisteredUnderTheNameWhenItWasRegistered() = runBlocking {
        val r = KeyRegistry()
        val key = MemoryDeviceKeys().keyFor("google", "s")
        val leave = r.leaveFor("shop") // asked for before any client exists: a no-op for now
        leave(key)
        val left = mutableListOf<String>()
        r.registerLeave("shop") { left += it.pub() }
        leave(key)
        r.leaveFor("other")(key)
        assertEquals(listOf(key.pub()), left)
    }
}
