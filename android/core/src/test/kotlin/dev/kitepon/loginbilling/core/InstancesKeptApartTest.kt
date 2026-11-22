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

    // 1.30: another origin's record (another process, an earlier build of the app) is no pass to this instance, never sent, replaced whole at sign-in.
    @Test fun aRecordOfAnotherOriginIsNoPassIsNeverSentAndIsReplacedWholeAtSignIn() = runBlocking {
        val store = MemoryPassStore().apply { set("o1 ${originOf(b)} PASS-OF-B") }
        val account = MemoryAccountStore().apply { set(Account("22222222-2222-4222-8222-222222222222", "MARK-OF-B", "signed", originOf(b))) }
        val linked = MemoryLinkedDevicesStore().apply { add(LinkedDevice("pid-b", "B's PC", "2026-11-22T00:00:00Z")) }
        val device = StoreDevice(wire(a), store, linked, account = account)
        assertNull(device.pass)
        assertEquals(PassKind.NONE, device.passKind)
        assertNull(device.passHeader(a.url("/api/x").toString()))
        assertEquals("pass_invalid", failure { device.check() }.code)
        assertEquals("pass_invalid", failure { device.requirePurchaseMark() }.code)
        assertEquals(0, a.requestCount)
        a.enqueue(reply(200, """{"pass":"PASS-A","k":"$k","purchaseMark":"$k","entitlements":[],"credited":[],"receiptResults":[]}"""))
        device.signIn("google", "ID-TOKEN", "NONCE")
        val sent = a.takeRequest().json()
        assertEquals("nothing of b's record goes out", null, sent["replaces"])
        assertEquals("o1 ${originOf(a)} PASS-A", store.get())
        assertEquals(Account(k, k, null, originOf(a)), account.get())
        assertEquals("nothing of b's left under it", emptyList<LinkedDevice>(), linked.list())
    }

    // 1.30: a sign-out over another origin's record has nothing to end at this server; the stale record is removed, nothing is sent.
    @Test fun aSignOutOverAnotherOriginsRecordSendsNothingAndRemovesIt() = runBlocking {
        val store = MemoryPassStore().apply { set("o1 ${originOf(b)} PASS-OF-B") }
        val account = MemoryAccountStore().apply { set(Account(k, k, origin = originOf(b))) }
        val device = StoreDevice(wire(a), store, MemoryLinkedDevicesStore(), account = account)
        device.signOut()
        assertEquals(0, a.requestCount)
        assertNull(store.get())
        assertNull(account.get())
    }

    @Test fun anAccountRecordOfAnotherOriginIsNotUsed() = runBlocking {
        val passes = MemoryPassStore().apply { set("o1 ${originOf(a)} PASS-A") }
        val account = MemoryAccountStore().apply { set(Account(k, k, origin = originOf(b))) }
        val device = StoreDevice(wire(a), passes, MemoryLinkedDevicesStore(), account = account)
        assertEquals(PassKind.HANDOFF, device.passKind)
        assertEquals("not_store_device", failure { device.requirePurchaseMark() }.code)
        assertEquals(0, a.requestCount)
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
