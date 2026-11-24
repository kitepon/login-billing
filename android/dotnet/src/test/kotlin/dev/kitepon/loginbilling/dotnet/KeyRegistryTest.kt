package dev.kitepon.loginbilling.dotnet

import dev.kitepon.loginbilling.core.MemoryDeviceKeys
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors

/** 1.48: one DeviceKeys per storage name for DotnetKeyholes and DotnetLocalForm together, and the leave of the client under that name. */
class KeyRegistryTest {
    @Test fun oneStoreForOneName() {
        val r = KeyRegistry()
        var made = 0
        val a = r.keysFor("shop") { made++; MemoryDeviceKeys() }
        assertSame(a, r.keysFor("shop") { made++; MemoryDeviceKeys() })
        assertNotSame(a, r.keysFor("other") { made++; MemoryDeviceKeys() })
        assertEquals(2, made)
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
