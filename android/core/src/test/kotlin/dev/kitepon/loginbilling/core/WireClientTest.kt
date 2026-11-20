package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WireClientTest : ServerTest() {
    private val none = buildJsonObject {}

    @Test fun postsJsonWithBearer() = runBlocking {
        server.enqueue(reply(200, """{"ok":true}"""))
        wire.call("signout", none, JsonObject.serializer(), pass = "P1")
        val r = server.takeRequest()
        assertEquals("POST", r.method)
        assertEquals("/auth/v1/signout", r.url.encodedPath)
        assertEquals("Bearer P1", r.headers["Authorization"])
        assertTrue(r.headers["Content-Type"]!!.startsWith("application/json"))
        assertEquals("{}", r.body!!.utf8())
    }

    @Test fun noBearerWithoutPass() = runBlocking {
        server.enqueue(reply(200, "{}"))
        wire.call("handoff/start", none, JsonObject.serializer())
        assertNull(server.takeRequest().headers["Authorization"])
    }

    @Test fun renewedPassComesFromHeader() = runBlocking {
        server.enqueue(reply(200, "{}", "Login-Billing-Pass" to "NEW"))
        assertEquals("NEW", wire.call("refuse", none, JsonObject.serializer(), pass = "OLD").renewedPass)
        server.enqueue(reply(200, "{}"))
        assertNull(wire.call("refuse", none, JsonObject.serializer(), pass = "OLD").renewedPass)
    }

    @Test fun everyWireCodeMapsToItsCodeAndStatus() = runBlocking {
        val table = listOf(
            "bad_request" to 400, "receipt_invalid" to 400, "signin_invalid" to 401, "pass_invalid" to 401, "pass_expired" to 401,
            "pass_refused" to 401, "no_entitlement" to 402, "origin_refused" to 403, "receipt_other_account" to 409,
            "slot_gone" to 410, "rate_limited" to 429, "internal" to 500,
        )
        for ((code, status) in table) {
            server.enqueue(reply(status, """{"error":"$code"}"""))
            val e = failure { wire.call("receipt", none, JsonObject.serializer(), pass = "P") }
            assertEquals(code, e.code)
            assertEquals(status, e.status)
            assertEquals(code, e.message)
        }
    }

    @Test fun unknownErrorBodyIsInternalAndNeverEchoed() = runBlocking {
        for (body in listOf("<html>boom boom@example.com</html>", """{"error":"Please sign in as boom@example.com"}""", "")) {
            server.enqueue(reply(502, body))
            val e = failure { wire.call("signin", none, JsonObject.serializer()) }
            assertEquals("internal", e.code)
            assertEquals(502, e.status)
            assertFalse(e.toString().contains("example.com"))
        }
    }

    @Test fun errorsNeverCarryTheRequestData() = runBlocking {
        val body = buildJsonObject { put("idToken", "TOKEN-SECRET-XYZ") }
        server.enqueue(reply(401, """{"error":"signin_invalid"}"""))
        assertFalse(failure { wire.call("signin", body, JsonObject.serializer()) }.toString().contains("SECRET"))
        server.close()
        val e = failure { wire.call("signin", body, JsonObject.serializer()) }
        assertEquals("unreachable", e.code)
        assertEquals("unreachable", e.message)
    }

    @Test fun redirectIsNotFollowed() = runBlocking {
        server.enqueue(reply(302, "", "Location" to server.url("/elsewhere").toString()))
        val e = failure { wire.call("signout", none, JsonObject.serializer(), pass = "P") }
        assertEquals(302, e.status)
        assertEquals(1, server.requestCount)
    }

    @Test fun baseUrlMustBeHttpsExceptForLocalHosts() {
        for (bad in listOf("http://app.example/auth/v1", "ftp://app.example", "app.example/auth", "https:///x", "http://localhost.evil.example/a", "")) {
            assertEquals(bad, "bad_request", try { WireClient(bad); "accepted" } catch (e: LoginBillingException) { e.code })
        }
        for (ok in listOf("https://app.example/auth/v1", "http://localhost:8080/a", "http://127.0.0.1/a", "http://[::1]:3000/a", "HTTPS://App.Example")) WireClient(ok)
    }

    @Test fun aPassGoesOnlyToTheBaseOrigin() = runBlocking {
        val base = server.url("/").toString().trimEnd('/')
        val elsewhere = listOf(
            "https://elsewhere.example/x", "http://localhost:1/x", base.replace("localhost", "127.0.0.1") + "/x",
            "http://localhost@evil.example/x", "not a url", "/relative", "file:///etc/passwd",
        )
        for (url in elsewhere) assertEquals(url, "bad_request", failure { wire.request(url, "GET", null, "P") }.code)
        assertEquals(0, server.requestCount)
        server.enqueue(reply(200, "{}"))
        wire.request("$base/anything?x=1", "GET", null, "P")
        assertEquals("Bearer P", server.takeRequest().headers["Authorization"])
    }

    @Test fun bodiesOver64KbAreRefused() = runBlocking {
        server.enqueue(reply(200, "x".repeat(64 * 1024)))
        assertEquals(64 * 1024, wire.request(server.url("/a").toString()).body.length)
        server.enqueue(reply(200, "x".repeat(64 * 1024 + 1)))
        assertEquals("response_too_large", failure { wire.request(server.url("/a").toString()) }.code)
        server.enqueue(reply(500, "x".repeat(70_000)))
        assertEquals("response_too_large", failure { wire.call("signin", none, JsonObject.serializer()) }.code)
    }

    @Test fun badAnswerBodyIsInternal() = runBlocking {
        server.enqueue(reply(200, "not json"))
        assertEquals("internal", failure { wire.call("signout", none, JsonObject.serializer()) }.code)
    }
}
