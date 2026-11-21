package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/** Contract 1.10: a phone logged in by a store device of the other store holds a handoff pass and never buys with it. */
class HandoffPassTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val linked = MemoryLinkedDevicesStore()
    private val account = MemoryAccountStore()
    private val device = StoreDevice(wire, passes, linked, Clock.fixed(Instant.parse("2026-11-20T00:00:00Z"), ZoneOffset.UTC), account, pollMs = 1)
    private val started = """{"slotId":"$SLOT","qrPayload":"lbq1:$SLOT","shortCode":"ABCD-2345","takeSecret":"SECRET-TAKE","checkNumber":"42","expiresAt":"2026-11-20T00:05:00.000Z"}"""

    private suspend fun takeHandoffPass() {
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, """{"status":"pending"}"""))
        server.enqueue(reply(200, """{"status":"ready","pass":"HANDOFF-PASS"}"""))
        val s = device.startLogin("Pixel")
        assertEquals("lbq1:$SLOT", s.qrPayload)
        assertEquals("42", s.checkNumber)
        device.waitForPass()
        assertEquals("/auth/v1/handoff/start", server.takeRequest().url.encodedPath)
        repeat(2) {
            val take = server.takeRequest()
            assertEquals("/auth/v1/handoff/take", take.url.encodedPath)
            assertEquals("bearer", take.json()["carrier"]!!.jsonPrimitive.content)
        }
    }

    @Test fun kindFollowsWhatThePhoneHolds() = runBlocking {
        assertEquals(PassKind.NONE, device.passKind)
        takeHandoffPass()
        assertEquals("HANDOFF-PASS", device.pass)
        assertEquals(PassKind.HANDOFF, device.passKind)
        server.enqueue(reply(200, """{"ok":true}"""))
        device.signOut()
        assertEquals(PassKind.NONE, device.passKind)
        assertNull(device.pass)
        passes.set("STORE-PASS")
        account.set(Account("k", "m"))
        assertEquals(PassKind.STORE, device.passKind)
    }

    @Test fun takingAPassFirstForgetsWhatAnEarlierSignInLeft() = runBlocking {
        account.set(Account("old-k", "old-mark")) // its pass died; the account stayed for a later sign-in
        linked.add(LinkedDevice("p1", "PC", "t"))
        takeHandoffPass()
        assertNull(account.get())
        assertTrue(linked.list().isEmpty())
        assertEquals(PassKind.HANDOFF, device.passKind)
    }

    @Test fun onePassPerDeviceStartLoginIsRefusedWhileAPassIsKept() = runBlocking {
        passes.set("STORE-PASS")
        account.set(Account("k", "m"))
        assertEquals("signed_in", failure { device.startLogin("Pixel") }.code)
        passes.set("HANDOFF-PASS")
        account.delete()
        assertEquals("signed_in", failure { device.startLogin("Pixel") }.code)
        assertEquals(0, server.requestCount)
        assertEquals("HANDOFF-PASS", passes.get())
    }

    @Test fun aHandoffPassNeverBuysNorSendsReceiptsNorActsAsAStoreDevice() = runBlocking {
        takeHandoffPass()
        val before = server.requestCount
        assertEquals("not_store_device", failure { device.requirePurchaseMark() }.code)
        assertEquals("not_store_device", failure { device.attachReceipts(listOf(Receipt("google", productId = "pro", purchaseToken = "T"))) }.code)
        assertEquals("not_store_device", failure { device.approve("lbq1:$SLOT") { _, _ -> true } }.code)
        assertEquals("not_store_device", failure { device.linkedDevices() }.code)
        assertEquals("not_store_device", failure { device.stop("pid") }.code)
        assertEquals("not_store_device", failure { device.stopAllOthers() }.code)
        assertEquals(before, server.requestCount)
        assertEquals("HANDOFF-PASS", passes.get())
    }

    @Test fun aHandoffPassStillCarriesRequestsAndRenews() = runBlocking {
        takeHandoffPass()
        server.enqueue(reply(200, "{}", RENEWED_PASS_HEADER to "HANDOFF-RENEWED"))
        device.authorizedRequest(server.url("/api/me").toString())
        assertEquals("Bearer HANDOFF-PASS", server.takeRequest().headers["Authorization"])
        assertEquals("HANDOFF-RENEWED", passes.get())
        assertEquals(PassKind.HANDOFF, device.passKind)
        assertEquals("Bearer HANDOFF-RENEWED", device.passHeader(server.url("/api/x").toString()))
    }

    @Test fun aSignInWhileTheQrWasOpenIsKeptAndTheTakenPassDropped() = runBlocking {
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, """{"status":"ready","pass":"HANDOFF-PASS"}"""))
        device.startLogin("Pixel")
        passes.set("STORE-PASS") // the person signed in on this phone meanwhile
        account.set(Account("k", "m"))
        linked.add(LinkedDevice("p1", "PC", "t"))
        assertEquals("signed_in", failure { device.waitForPass() }.code)
        assertEquals("STORE-PASS", passes.get())
        assertEquals(Account("k", "m"), account.get())
        assertEquals(1, linked.list().size)
        assertEquals(PassKind.STORE, device.passKind)
        assertEquals("bad_request", failure { device.waitForPass() }.code) // the slot is gone
        assertEquals(2, server.requestCount)
    }

    @Test fun anInterruptedSignInWriteNeverLeavesAPassThatReadsAsHandoff() = runBlocking {
        val brokenAccount = object : AccountStore {
            override fun get(): Account? = null
            override fun set(account: Account) = throw java.io.IOException("disk full")
            override fun delete() {}
        }
        val d = StoreDevice(wire, passes, linked, account = brokenAccount)
        server.enqueue(reply(200, """{"pass":"STORE-PASS","k":"k1","purchaseMark":"m1","entitlements":[]}"""))
        try { d.signIn("google", "ID", "N"); throw AssertionError("expected the write to fail") } catch (_: java.io.IOException) {}
        assertNull(passes.get())
        assertEquals(PassKind.NONE, d.passKind)
    }

    @Test fun signInOverAHandoffPassMakesItAStorePass() = runBlocking {
        takeHandoffPass()
        server.enqueue(reply(200, """{"pass":"STORE-PASS","k":"k1","purchaseMark":"m1","entitlements":[]}"""))
        device.signIn("google", "ID", "N")
        assertEquals(PassKind.STORE, device.passKind)
        assertEquals("m1", device.requirePurchaseMark())
    }
}
