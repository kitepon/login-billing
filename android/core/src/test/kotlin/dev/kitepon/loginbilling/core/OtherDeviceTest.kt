package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId

class OtherDeviceTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val now = Instant.parse("2026-11-20T00:00:00Z")
    private val device = OtherDevice(wire, passes, pollMs = 1, clock = Clock.fixed(now, ZoneId.of("UTC")))
    private val started = """{"slotId":"$SLOT","qrPayload":"lbq1:$SLOT","shortCode":"ABCD-2345","takeSecret":"SECRET-TAKE","checkNumber":"42","expiresAt":"2026-11-20T00:05:00.000Z"}"""

    @Test fun startLoginSendsTheLabelAndHidesTheTakeSecret() = runBlocking {
        server.enqueue(reply(200, started))
        val s = device.startLogin("Linux PC")!!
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
        device.startLogin("Linux PC")!!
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
        assertEquals("PASS-NEW", passes.kept())
        assertEquals("PASS-NEW", device.pass)
    }

    @Test fun transientErrorsKeepPollingAndOtherErrorsStop() = runBlocking {
        server.enqueue(reply(200, started))
        server.enqueue(reply(503, """{"error":"internal"}"""))
        server.enqueue(reply(429, """{"error":"rate_limited"}"""))
        server.enqueue(reply(502, "<html>"))
        server.enqueue(reply(200, """{"status":"ready","pass":"PASS-NEW"}"""))
        device.startLogin("Linux PC")!!
        device.waitForPass()
        assertEquals("PASS-NEW", passes.kept())
        assertEquals(5, server.requestCount)

        passes.delete() // 1.11: a kept pass refuses a new handoff start
        server.enqueue(reply(200, started))
        server.enqueue(reply(403, """{"error":"origin_refused"}"""))
        device.startLogin("Linux PC")!!
        assertEquals("origin_refused", failure { device.waitForPass() }.code)
    }

    @Test fun waitEndsAtExpiresAtWhenTheServerNeverAnswers() = runBlocking {
        // The clock moves 1 minute with every look, so the 5-minute slot runs out after a few polls.
        val ticking = object : Clock() {
            private var t = now
            override fun getZone() = ZoneId.of("UTC")
            override fun withZone(zone: ZoneId?) = this
            override fun instant(): Instant { t = t.plus(Duration.ofMinutes(1)); return t }
        }
        val d = OtherDevice(wire, passes, pollMs = 1, clock = ticking)
        server.enqueue(reply(200, started))
        repeat(10) { server.enqueue(reply(503, """{"error":"internal"}""")) }
        d.startLogin("Linux PC")!!
        assertEquals("slot_gone", failure { d.waitForPass() }.code)
        assertEquals(1 + 5, server.requestCount)
        assertEquals("bad_request", failure { d.waitForPass() }.code)
    }

    @Test fun slotGoneEndsTheWait() = runBlocking {
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, """{"status":"pending"}"""))
        server.enqueue(reply(410, """{"error":"slot_gone"}"""))
        device.startLogin("Linux PC")!!
        assertEquals("slot_gone", failure { device.waitForPass() }.code)
        assertNull(passes.kept())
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
        assertEquals("PASS2", passes.kept())
    }

    @Test fun authorizedRequestReturnsErrorAnswersAsTheyAre() = runBlocking {
        passes.set("PASS1")
        server.enqueue(reply(404, "nope"))
        val r = device.authorizedRequest(server.url("/api/x").toString())
        assertEquals("GET", server.takeRequest().method)
        assertEquals(404, r.status)
        assertEquals("nope", r.body)
    }

    @Test fun authorizedRequestDropsAPassTheProductRoutesRefuse() = runBlocking {
        passes.set("PASS1")
        server.enqueue(reply(401, """{"error":"pass_refused"}"""))
        assertEquals(401, device.authorizedRequest(server.url("/api/x").toString()).status)
        assertNull(passes.kept())
        passes.set("PASS1")
        server.enqueue(reply(401, """{"error":"login_needed"}"""))
        device.authorizedRequest(server.url("/api/x").toString())
        assertEquals("PASS1", passes.kept())
    }

    @Test fun authorizedRequestToAnotherOriginSendsNothing() = runBlocking {
        passes.set("PASS1")
        assertEquals("bad_request", failure { device.authorizedRequest("https://elsewhere.example/api/x") }.code)
        assertEquals(0, server.requestCount)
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
        assertNull(passes.kept())
    }
}
