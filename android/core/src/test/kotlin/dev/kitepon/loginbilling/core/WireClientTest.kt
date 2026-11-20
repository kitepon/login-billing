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

    @Test fun badAnswerBodyIsInternal() = runBlocking {
        server.enqueue(reply(200, "not json"))
        assertEquals("internal", failure { wire.call("signout", none, JsonObject.serializer()) }.code)
    }
}
