package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import mockwebserver3.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Contract 1.29 in the JVM core (android and the .NET binding run on it): the library keeps two instances apart itself. */
class InstancesKeptApartTest {
    private val a = MockWebServer().apply { start() }
    private val b = MockWebServer().apply { start() }
    @After fun stop() { a.close(); b.close() }
    private fun wire(s: MockWebServer) = WireClient(s.url("/auth/v1").toString().trimEnd('/'))
    private fun originOf(s: MockWebServer) = "http://${s.hostName}:${s.port}"
    private val k = "11111111-1111-4111-8111-111111111111"

    @Test fun aSecondInstanceOfAnotherOriginOnAStoreInUseIsRefusedWhenItIsMade() {
        val shared = MemoryPassStore()
        val home = StoreDevice(wire(a), shared, MemoryLinkedDevicesStore())
        val e = assertThrows(IllegalStateException::class.java) { StoreDevice(wire(b), shared, MemoryLinkedDevicesStore()) }
        assertEquals("store_in_use", e.message)
        assertThrows(IllegalStateException::class.java) { OtherDevice(wire(b), shared) }
        // The same origin may make its instance again (an app that re-creates it).
        StoreDevice(wire(a), shared, MemoryLinkedDevicesStore())
        assertTrue(home.passKind == PassKind.NONE)
    }

    @Test fun aRecordOfAnotherOriginIsNeitherSentNorOverwritten() = runBlocking {
        val store = MemoryPassStore()
        val written = "o1 ${originOf(b)} PASS-OF-B"
        store.set(written) // as another process's instance of origin b left it
        val device = StoreDevice(wire(a), store, MemoryLinkedDevicesStore())
        assertEquals("pass_store_unavailable", failure { device.passHeader(a.url("/api/x").toString()) }.code)
        assertEquals("pass_store_unavailable", failure { device.check() }.code)
        assertEquals("pass_store_unavailable", failure { device.signIn("google", "ID-TOKEN", "NONCE") }.code)
        assertEquals("pass_store_unavailable", failure { device.signOut() }.code)
        assertEquals(0, a.requestCount)
        assertEquals(written, store.get())
    }

    @Test fun anAccountRecordOfAnotherOriginIsNotUsed() = runBlocking {
        val passes = MemoryPassStore().apply { set("o1 ${originOf(a)} PASS-A") }
        val account = MemoryAccountStore().apply { set(Account(k, k, origin = originOf(b))) }
        val device = StoreDevice(wire(a), passes, MemoryLinkedDevicesStore(), account = account)
        assertEquals("pass_store_unavailable", failure { device.requirePurchaseMark() }.code)
        assertEquals(0, a.requestCount)
        assertEquals(originOf(b), account.get()!!.origin)
    }

    @Test fun aRecordFromBefore0186IsReadAsBeforeAndGetsTheOriginAtItsNextWrite() = runBlocking {
        val passes = MemoryPassStore().apply { set("OLD-PASS") }
        val account = MemoryAccountStore().apply { set(Account(k, k)) }
        val device = StoreDevice(wire(a), passes, MemoryLinkedDevicesStore(), account = account)
        assertEquals(PassKind.STORE, device.passKind)
        assertEquals("Bearer OLD-PASS", device.passHeader(a.url("/api/x").toString()))
        a.enqueue(reply(200, """{"pass":"NEW-PASS","k":"$k","purchaseMark":"$k","entitlements":[],"credited":[],"receiptResults":[]}"""))
        device.signIn("google", "ID-TOKEN", "NONCE")
        assertEquals("OLD-PASS", a.takeRequest().json()["replaces"].toString().trim('"'))
        assertEquals("o1 ${originOf(a)} NEW-PASS", passes.get())
        assertEquals(originOf(a), account.get()!!.origin)
        assertNull(MemoryPassStore().kept())
    }
}
