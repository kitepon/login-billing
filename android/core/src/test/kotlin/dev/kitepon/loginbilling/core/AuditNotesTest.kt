package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/** Contract 1.34: the hardening notes of the audit of 0.19.1 that contradict a line of the contract (h10, h13, h15). */
class AuditNotesTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val linked = MemoryLinkedDevicesStore()
    private val account = MemoryAccountStore()
    private val device = StoreDevice(wire, passes, linked, account = account)
    private val k = "11111111-1111-4111-8111-111111111111"
    private val signInAnswer = """{"pass":"PASS-NEW","k":"$k","purchaseMark":"m"}"""
    private val started = """{"loginId":"LOGIN-ID-0000000000000","providerUrl":"https://appleid.apple.com/auth/authorize?x=1"}"""
    private val taken = """{"pass":"PASS-SIGNED","k":"$k","entitlements":[]}"""
    private val slotStart = """{"slotId":"$SLOT","qrPayload":"lbq1:$SLOT","shortCode":"ABCD-2345","takeSecret":"T","checkNumber":"42","expiresAt":"2026-11-20T00:05:00.000Z"}"""
    private val clock = Clock.fixed(Instant.parse("2026-11-20T00:00:00Z"), ZoneOffset.UTC)

    private class FakeReturn : WebReturn {
        override val address = "http://127.0.0.1:5000/Qm9vdHN0cmFwUmV0dXJuUGF0aA"
        override suspend fun await(timeoutMs: Long) = mapOf("result" to "R")
        override fun close() {}
    }

    /** A pass record the part cannot read: malformed ("o1 " with no origin) as after a damaged write. */
    private fun unreadable() = passes.set("o1 broken")

    // ---- 1.22: a plain sign-in goes through over an unreadable pass record (h10) ----
    @Test fun aPlainSignInGoesThroughOverAnUnreadableRecord() = runBlocking {
        unreadable()
        server.enqueue(reply(200, signInAnswer))
        device.signIn(idToken = "T", nonce = "N")
        assertNull("nothing is sent as replaces", server.takeRequest().json()["replaces"])
        assertEquals("PASS-NEW", passes.kept())
    }

    @Test fun aPlainAuthCodeSignInGoesThroughOverAnUnreadableRecord() = runBlocking {
        unreadable()
        server.enqueue(reply(200, signInAnswer))
        device.signInWithAuthCode("CODE")
        assertNull(server.takeRequest().json()["replaces"])
        assertEquals("PASS-NEW", passes.kept())
    }

    @Test fun aReadFailureOfTheStoreDoesNotStopAPlainSignInEither() = runBlocking {
        val failing = object : PassStore by passes { override fun get(): String? = throw LoginBillingException("pass_store_unavailable") }
        server.enqueue(reply(200, signInAnswer))
        StoreDevice(wire, failing, linked, account = account).signIn(idToken = "T", nonce = "N")
        assertNull(server.takeRequest().json()["replaces"])
        assertEquals("PASS-NEW", passes.kept())
    }

    @Test fun aPlainWebSignInGoesThroughOverAnUnreadableRecord() = runBlocking {
        for (make in listOf<() -> PassSession>({ device }, { OtherDevice(wire, passes) })) {
            unreadable()
            server.enqueue(reply(200, started))
            server.enqueue(reply(200, taken))
            val session = make()
            if (session is StoreDevice) session.signInWeb("apple", FakeReturn(), {}) else (session as OtherDevice).signInWeb("apple", FakeReturn(), {})
            server.takeRequest()
            assertNull(server.takeRequest().json()["replaces"])
            assertEquals("PASS-SIGNED", passes.kept())
        }
    }

    @Test fun aStopOthersSignInOverAnUnreadableRecordKeepsItsRefusal() = runBlocking {
        unreadable()
        assertEquals("pass_store_unavailable", failure { device.signIn(idToken = "T", nonce = "N", stopOthers = true) }.code)
        assertEquals("pass_store_unavailable", failure { device.signInWithAuthCode("CODE", stopOthers = true) }.code)
        assertEquals("before any request", 0, server.requestCount)
        server.enqueue(reply(200, started))
        assertEquals("pass_store_unavailable", failure { device.signInWeb("apple", FakeReturn(), {}, stopOthers = true) }.code)
        assertEquals("only the start of the web sign-in went out, never a take", 1, server.requestCount)
    }

    // ---- 1.31 / 1.15: the counter is raised before the account is forgotten (h15) ----
    @Test fun aFailedForgetStillEndsTheSignInSoALateAnswerChangesNothing() = runBlocking {
        val stuck = object : AccountStore by account { override fun delete() = throw LoginBillingException("pass_store_unavailable") }
        val device = StoreDevice(wire, passes, linked, account = stuck)
        account.set(Account(k, k))
        passes.set("o1 ${wire.origin} PASS-A")
        var signOutCode: String? = null
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.url.encodedPath) {
                "/auth/v1/receipt" -> {
                    // the person signs out while this receipt call is in flight
                    signOutCode = runBlocking { failure { device.signOut() }.code }
                    reply(200, """{"pass":"PASS-A2","entitlements":[]}""")
                }
                else -> reply(200, """{"ok":true}""")
            }
        }
        assertEquals("pass_changed", failure { device.attachReceipts(emptyList()) }.code)
        assertEquals("pass_store_unavailable", signOutCode)
        assertNull("the old sign-in's answer wrote no pass", passes.get())
    }

    // ---- 1.11 (h15): a plain OtherDevice keeps a taken pass only if none is kept at that moment ----
    @Test fun aPlainOtherDeviceDoesNotReplaceAPassThatAppearedDuringTheWait() = runBlocking {
        val other = OtherDevice(wire, passes, pollMs = 1, clock = clock)
        server.enqueue(reply(200, slotStart))
        other.startLogin("Linux PC")
        passes.set("o1 ${wire.origin} PASS-SIGNED-IN-MEANWHILE")
        server.enqueue(reply(200, """{"status":"ready","pass":"PASS-HANDOFF"}"""))
        assertEquals("signed_in", failure { other.waitForPass() }.code)
        assertEquals("PASS-SIGNED-IN-MEANWHILE", passes.kept())
    }

    @Test fun aPlainOtherDeviceStillKeepsATakenPassWhenNoneIsKept() = runBlocking {
        val other = OtherDevice(wire, passes, pollMs = 1, clock = clock)
        server.enqueue(reply(200, slotStart))
        other.startLogin("Linux PC")
        server.enqueue(reply(200, """{"status":"ready","pass":"PASS-HANDOFF"}"""))
        other.waitForPass()
        assertEquals("PASS-HANDOFF", passes.kept())
        assertEquals(PassKind.HANDOFF, other.passKind())
    }

    @Test fun aPlainOtherDeviceRefusesToStartWhileANonSignedPassIsKept() = runBlocking {
        for (kind in listOf("store", "handoff")) {
            val other = OtherDevice(wire, MemoryPassStore().apply { set("P-KEPT") }, clock = clock)
            val before = server.requestCount
            server.enqueue(reply(200, """{"k":"$k","kind":"$kind","passId":"PID","entitlements":[]}"""))
            assertEquals(kind, "signed_in", failure { other.startLogin("Linux PC") }.code)
            assertEquals("only check was asked", before + 1, server.requestCount)
        }
    }
}
