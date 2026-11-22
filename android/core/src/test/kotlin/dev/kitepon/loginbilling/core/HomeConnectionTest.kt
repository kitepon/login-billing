package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import mockwebserver3.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset

/** The home calls (contract 1.21 section 9) against the shapes of vectors/home/sequence.json. */
class HomeConnectionTest {
    private val server = MockWebServer().apply { start() }
    private val base = server.url("/home/v1").toString().trimEnd('/')
    private val audience = homeAudienceOf(base)!!
    private val store = MemoryPassStore()
    private var at = Instant.parse("2026-11-22T00:00:00Z")
    private val clock = object : Clock() {
        override fun instant() = at
        override fun getZone() = ZoneOffset.UTC
        override fun withZone(zone: java.time.ZoneId?) = this
    }
    private val proofs = mutableListOf<Triple<String, String, String?>>()
    private var nextCode = "CODE"
    private val home = HomeConnection(store, { a, n, t -> proofs.add(Triple(a, n, t)); nextCode }, Duration.ofDays(7), clock)
    @After fun stop() { server.close() }

    private val steps = run {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "vectors/home/sequence.json").exists()) dir = dir.parentFile
        Json.parseToJsonElement(File(dir ?: throw AssertionError("vectors/home/sequence.json not found"), "vectors/home/sequence.json").readText())
            .jsonObject["steps"]!!.jsonArray.map { it.jsonObject }
    }
    private fun step(i: Int) = steps[i]
    private fun JsonObject.req() = this["request"]!!.jsonObject
    private fun JsonObject.res() = this["response"]!!.jsonObject
    private fun answer(i: Int) = reply(step(i).res()["status"]!!.jsonPrimitive.content.toInt(), step(i).res()["body"].toString())
    private fun str(o: JsonObject?, k: String) = o?.get(k)?.jsonPrimitive?.content

    /** The request the part sent matches the vector's method, path and body keys. */
    private fun sameAs(i: Int): JsonObject? {
        val r = server.takeRequest()
        val want = step(i).req()
        assertEquals(want["method"]!!.jsonPrimitive.content, r.method)
        assertEquals("/home/v1/" + want["path"]!!.jsonPrimitive.content, r.url.encodedPath)
        val body = r.body?.utf8()?.takeIf { it.isNotEmpty() }?.let { Json.parseToJsonElement(it).jsonObject }
        // ticketFor is optional on session/prove (docs/home-wire-v1.md); the part always sends it.
        assertEquals(want["body"]?.jsonObject?.keys, body?.keys?.minus(if (want["body"]?.jsonObject?.containsKey("ticketFor") == false) setOf("ticketFor") else emptySet()))
        val auth = want["headers"]!!.jsonObject["authorization"]?.jsonPrimitive?.content
        assertEquals(auth, r.headers["Authorization"])
        return body
    }

    private fun connect() = runBlocking {
        nextCode = str(step(2).req()["body"]!!.jsonObject, "code")!!
        server.enqueue(answer(1)); server.enqueue(answer(2))
        home.connectHome(base, "android", setupCode = "swKIxK-8epw", ticketFor = "push-hash-1")
    }

    @Test fun firstBindingThenReproveWhenDueThenA401DeletesTheRecord() = runBlocking {
        val s = connect()
        assertEquals(str(step(2).res()["body"]!!.jsonObject, "sessionId"), s.sessionId)
        sameAs(1)
        val prove = sameAs(2)!!
        assertEquals(audience, str(prove, "audience"))
        assertEquals("android", str(prove, "kind"))
        assertEquals("swKIxK-8epw", str(prove, "setupCode"))
        val nonce = str(step(1).res()["body"]!!.jsonObject, "nonce")
        assertEquals(Triple(audience, nonce, "push-hash-1"), proofs.single())
        val token = str(step(2).res()["body"]!!.jsonObject, "token")
        assertEquals("Bearer $token", home.homeHeader("$base/api/chat"))

        at = at.plus(Duration.ofDays(6))
        assertNull("not due before 7 days", home.reproveIfDue())
        at = at.plus(Duration.ofDays(1))
        nextCode = str(step(8).req()["body"]!!.jsonObject, "code")!!
        server.enqueue(answer(7)); server.enqueue(answer(8))
        val again = home.reproveIfDue()!!
        assertEquals("active", again.state)
        sameAs(7)
        sameAs(8)
        assertEquals("push-hash-1", proofs.last().third)
        assertNull("proved now: not due", home.reproveIfDue())

        // The stop reached the home server (step 10); its next answer is 401 (step 11): the record goes.
        server.enqueue(answer(11))
        val e = failure { home.endHomeSession() }
        assertEquals(401, e.status)
        assertEquals("UNAUTHORIZED", e.code)
        assertNull(store.kept())
        assertNull(home.homeHeader(base))
    }

    @Test fun theTokenGoesOnlyToTheHomeOrigin() {
        connect()
        assertNotNull(home.homeHeader(base.replace("/home/v1", "/other")))
        assertNull(home.homeHeader("https://evil.example/home/v1"))
        assertNull(home.homeHeader(base.replace("http://", "https://")))
        assertNull(home.homeHeader(base.replace(":${server.port}", ":${server.port + 1}")))
        assertFalse("never printed", HomeSession("id", "active", emptyList()).toString().contains("id"))
    }

    @Test fun cannotJudgeKeepsTheRecordAndANewTicketForIsDue() = runBlocking {
        connect()
        val kept = store.kept()
        server.enqueue(answer(7))
        server.enqueue(reply(503, """{"error":"LOGIN_OPERATOR_UNREACHABLE"}"""))
        val e = failure { home.reproveIfDue("push-hash-2") }
        assertEquals("LOGIN_OPERATOR_UNREACHABLE", e.code)
        assertEquals(kept, store.kept())
        assertEquals("push-hash-2", proofs.last().third)
        server.enqueue(reply(500, "{}"))
        assertEquals(500, failure { home.endHomeSession() }.status)
        assertEquals("a failed end keeps the record for a retry", kept, store.kept())
    }

    @Test fun withoutTicketForARandomValueIsKeptAndEndClears() = runBlocking {
        server.enqueue(answer(1)); server.enqueue(answer(2))
        home.connectHome("$base/", "android")
        val tv = proofs.single().third!!
        assertTrue(tv, Regex("[A-Za-z0-9_-]{22}").matches(tv))
        at = at.plus(Duration.ofDays(8))
        server.enqueue(answer(7)); server.enqueue(answer(8))
        home.reproveIfDue()
        assertEquals("the same kept value", tv, proofs.last().third)
        server.enqueue(reply(200, """{"ok":true}"""))
        home.endHomeSession()
        repeat(4) { server.takeRequest() }
        assertEquals("DELETE", server.takeRequest().method)
        assertNull(store.kept())
    }

    @Test fun refusedInputSendsNothing() = runBlocking {
        assertEquals("bad_request", failure { home.connectHome("ftp://home.example", "android") }.code)
        assertEquals("bad_request", failure { home.connectHome(base, "android", ticketFor = "x".repeat(65)) }.code)
        assertEquals(0, server.requestCount)
        assertEquals("https://home.example:8443", homeAudienceOf("https://Home.Example:8443/home/v1"))
        assertEquals("https://home.example", homeAudienceOf("https://home.example:443/x"))
        assertEquals("http://192.168.1.5:4180", homeAudienceOf("http://192.168.1.5:4180/"))
    }

    @Test fun aRefusedProofKeepsNoRecord() = runBlocking {
        server.enqueue(answer(5)); server.enqueue(answer(6))
        assertEquals("NOT_OWNER_ACCOUNT", failure { home.connectHome(base, "android") }.code)
        assertNull(store.kept())
    }

    @Test fun aForbiddenActionKeepsTheToken() = runBlocking {
        connect()
        val kept = store.kept()
        server.enqueue(reply(403, """{"error":"FORBIDDEN"}"""))
        assertEquals("FORBIDDEN", failure { home.endHomeSession() }.code)
        assertEquals(kept, store.kept())
    }
}
