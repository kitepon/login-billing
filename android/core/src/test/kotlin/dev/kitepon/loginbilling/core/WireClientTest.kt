package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class WireClientTest : ServerTest() {
    @Test fun everyWireCodeMapsToItsCodeAndStatus() = runBlocking {
        val table = listOf(
            "bad_request" to 400, "signin_invalid" to 401, "origin_refused" to 403, "rate_limited" to 429, "internal" to 500,
        )
        for ((code, status) in table) {
            server.enqueue(reply(status, """{"error":"$code"}"""))
            val r = wire.request(server.url("/a").toString())
            assertEquals(status, r.status)
            assertEquals(code, errorCodeOf(r.body))
        }
    }

    @Test fun unknownErrorBodyIsInternalAndNeverEchoed() {
        for (body in listOf("<html>boom boom@example.com</html>", """{"error":"Please sign in as boom@example.com"}""", "")) {
            assertEquals("internal", errorCodeOf(body))
        }
    }

    @Test fun anUnreachableHostIsOnlyACode() = runBlocking {
        server.close()
        val e = failure { wire.request("http://127.0.0.1:1/a") }
        assertEquals("unreachable", e.code)
        assertEquals("unreachable", e.message)
        assertFalse(e.toString().contains("127.0.0.1"))
    }

    @Test fun redirectIsNotFollowed() = runBlocking {
        server.enqueue(reply(302, "", "Location" to server.url("/elsewhere").toString()))
        assertEquals(302, wire.request(server.url("/a").toString()).status)
        assertEquals(1, server.requestCount)
    }

    @Test fun baseUrlMustBeHttpsExceptForLocalHosts() {
        for (bad in listOf("http://app.example/auth/v1", "ftp://app.example", "app.example/auth", "https:///x", "http://localhost.evil.example/a", "")) {
            assertEquals(bad, "bad_request", try { WireClient(bad); "accepted" } catch (e: LoginBillingException) { e.code })
        }
        for (ok in listOf("https://app.example/auth/v1", "http://localhost:8080/a", "http://127.0.0.1/a", "http://[::1]:3000/a", "HTTPS://App.Example")) WireClient(ok)
    }

    @Test fun noAuthorizationHeaderIsEverSentAndExtraHeadersGo() = runBlocking {
        server.enqueue(reply(200, "{}"))
        wire.request(server.url("/a").toString(), "POST", "{}", headers = mapOf("X-Test" to "1"))
        val r = server.takeRequest()
        assertNull(r.headers["Authorization"])
        assertEquals("1", r.headers["X-Test"])
        assertEquals("{}", r.body!!.utf8())
    }

    @Test fun bodiesOver64KbAreRefused() = runBlocking {
        server.enqueue(reply(200, "x".repeat(64 * 1024)))
        assertEquals(64 * 1024, wire.request(server.url("/a").toString()).body.length)
        server.enqueue(reply(200, "x".repeat(64 * 1024 + 1)))
        assertEquals("response_too_large", failure { wire.request(server.url("/a").toString()) }.code)
        server.enqueue(reply(500, "x".repeat(70_000)))
        assertEquals("response_too_large", failure { wire.request(server.url("/a").toString()) }.code)
    }
}
