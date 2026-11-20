package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class OtherDeviceTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val device = OtherDevice(wire, passes, pollMs = 1)
    private val started = """{"slotId":"$SLOT","qrPayload":"lbq1:$SLOT","shortCode":"ABCD-2345","takeSecret":"SECRET-TAKE","checkNumber":"42","expiresAt":"2026-11-20T00:05:00.000Z"}"""

    @Test fun startLoginSendsTheLabelAndHidesTheTakeSecret() = runBlocking {
        server.enqueue(reply(200, started))
        val s = device.startLogin("Linux PC")
        val req = server.takeRequest()
        assertEquals("/auth/v1/handoff/start", req.url.encodedPath)
        assertEquals("Linux PC", req.json()["deviceLabel"]!!.jsonPrimitive.content)
        assertEquals("lbq1:$SLOT", s.qrPayload)
        assertEquals("ABCD-2345", s.shortCode)
        assertEquals("42", s.checkNumber)
        assertEquals("2026-11-20T00:05:00.000Z", s.expiresAt)
    }

    @Test fun waitPollsPendingThenKeepsThePass() = runBlocking {
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, """{"status":"pending"}"""))
        server.enqueue(reply(200, """{"status":"pending"}"""))
        server.enqueue(reply(200, """{"status":"ready","pass":"PASS-NEW"}"""))
        device.startLogin("Linux PC")
        server.takeRequest()
        device.waitForPass()
        repeat(3) {
            val take = server.takeRequest()
            assertEquals("/auth/v1/handoff/take", take.url.encodedPath)
            assertNull(take.headers["Authorization"])
            val b = take.json()
            assertEquals(SLOT, b["slotId"]!!.jsonPrimitive.content)
            assertEquals("SECRET-TAKE", b["takeSecret"]!!.jsonPrimitive.content)
            assertEquals("bearer", b["carrier"]!!.jsonPrimitive.content)
        }
        assertEquals("PASS-NEW", passes.get())
        assertEquals("PASS-NEW", device.pass)
    }

    @Test fun slotGoneEndsTheWait() = runBlocking {
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, """{"status":"pending"}"""))
        server.enqueue(reply(410, """{"error":"slot_gone"}"""))
        device.startLogin("Linux PC")
        assertEquals("slot_gone", failure { device.waitForPass() }.code)
        assertNull(passes.get())
        assertEquals("bad_request", failure { device.waitForPass() }.code)
    }

    @Test fun waitBeforeStartIsRefused() = runBlocking {
        assertEquals("bad_request", failure { device.waitForPass() }.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun authorizedRequestAttachesBearerAndKeepsRenewals() = runBlocking {
        passes.set("PASS1")
        server.enqueue(reply(200, """{"hello":1}""", "Login-Billing-Pass" to "PASS2"))
        val r = device.authorizedRequest(server.url("/api/things").toString(), "POST", """{"a":1}""")
        val req = server.takeRequest()
        assertEquals("POST", req.method)
        assertEquals("/api/things", req.url.encodedPath)
        assertEquals("Bearer PASS1", req.headers["Authorization"])
        assertEquals("""{"a":1}""", req.body!!.utf8())
        assertEquals(200, r.status)
        assertEquals("""{"hello":1}""", r.body)
        assertEquals("PASS2", passes.get())
    }

    @Test fun authorizedRequestReturnsErrorAnswersAsTheyAre() = runBlocking {
        passes.set("PASS1")
        server.enqueue(reply(404, "nope"))
        val r = device.authorizedRequest(server.url("/api/x").toString())
        assertEquals("GET", server.takeRequest().method)
        assertEquals(404, r.status)
        assertEquals("nope", r.body)
    }

    @Test fun authorizedRequestWithoutAPassIsRefused() = runBlocking {
        assertEquals("pass_invalid", failure { device.authorizedRequest(server.url("/api/x").toString()) }.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun signOutSendsBearerAndClears() = runBlocking {
        passes.set("PASS1")
        server.enqueue(reply(200, """{"ok":true}"""))
        device.signOut()
        assertEquals("Bearer PASS1", server.takeRequest().headers["Authorization"])
        assertNull(passes.get())
    }
}
