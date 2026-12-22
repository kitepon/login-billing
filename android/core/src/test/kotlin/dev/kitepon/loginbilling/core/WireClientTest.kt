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
        val url = server.url("/a").toString()
        server.close()
        val e = failure { wire.request(url) }
        assertEquals("request_failed", e.code)
        assertEquals("request_failed", e.message)
        assertFalse(e.toString().contains("127.0.0.1"))
    }

    @Test fun aDirectCallGoesOnlyToTheClientsOwnOrigin() = runBlocking {
        for (other in listOf("https://other.example/a", "http://127.0.0.1:1/a", "http://localhost.evil.example/a", "not a url")) {
            assertEquals(other, "bad_request", failure { wire.request(other) }.code)
        }
        assertEquals(0, server.requestCount)
    }

    @Test fun aBodyWithNonAsciiTextIsSentAsUtf8() = runBlocking {
        server.enqueue(reply(200, "{}"))
        wire.request(server.url("/a").toString(), "POST", "{\"name\":\"日本語é\"}")
        assertEquals("{\"name\":\"日本語é\"}", server.takeRequest().body!!.utf8())
    }

    @Test fun redirectIsNotFollowed() = runBlocking {
        server.enqueue(reply(302, "", "Location" to server.url("/elsewhere").toString()))
        assertEquals(302, wire.request(server.url("/a").toString()).status)
        assertEquals(1, server.requestCount)
    }

    @Test fun baseUrlMustBeHttpsExceptForLocalHosts() {
        for (bad in listOf("http://app.example/auth/v1", "ftp://app.example", "app.example/auth", "https:///x", "http://localhost.evil.example/a", "ftp://localhost/a", "file://localhost/a", "",
            "http://example.com", "http://8.8.8.8:18891", "http://172.15.0.1", "http://172.32.0.1", "http://192.169.1.1", "http://169.255.1.1", "http://11.0.0.1", "http://010.0.0.5", "http://300.1.1.1",
            "http://[2001:db8::1]", "http://[fec0::1]", "http://[::ffff:8.8.8.8]", "http://local", "http://x.local.evil.example", "http://mybox.locale")) {
            assertEquals(bad, "bad_request", try { WireClient(bad); "accepted" } catch (e: LoginBillingException) { e.code })
        }
        for (ok in listOf("https://app.example/auth/v1", "http://localhost:8080/a", "http://127.0.0.1/a", "http://[::1]:3000/a", "HTTPS://App.Example",
            "http://192.168.1.10:18891", "http://10.0.0.5:8080", "http://172.16.0.1", "http://172.31.255.254", "http://169.254.7.7", "http://mybox.local:18891", "http://MyBox.LOCAL",
            "http://[fd12:3456::1]:18891", "http://[fe80::1]", "http://[::ffff:192.168.1.10]")) WireClient(ok)
    }

    @Test fun delegatedTransportReceivesTheOriginalRequestOnlyOnItsHttpsOrigin() = runBlocking {
        var calls = 0
        val origin = "https://app.example:4043"
        val url = "$origin/p/keys/accept?q=a%2Fb"
        var status = 200
        var response = "{}"
        val custom = WireClient("$origin/p", WireTransport { seenUrl, method, body, headers ->
            calls++
            assertEquals(url, seenUrl)
            assertEquals("POST", method)
            assertEquals("""{"body":"日本語"}""", body!!.toString(Charsets.UTF_8))
            assertEquals(mapOf(KEYHOLE_HEADER to "signed by client"), headers)
            WireClient.HttpResult(status, response)
        })
        val body = """{"body":"日本語"}"""
        val headers = mapOf(KEYHOLE_HEADER to "signed by client")
        assertEquals(200, custom.request(url, "POST", body, headers).status)
        for (untrusted in listOf("https://other.example:4043/p", "http://app.example:4043/p", "https://app.example/p",
            "https://user@app.example:4043/p", "$url#fragment")) {
            assertEquals("bad_request", failure { custom.request(untrusted, "POST", body, headers) }.code)
        }
        assertEquals(1, calls)
        status = 302
        assertEquals("bad_response", failure { custom.request(url, "POST", body, headers) }.code)
        status = 200
        response = "界".repeat(22_000)
        assertEquals("response_too_large", failure { custom.request(url, "POST", body, headers) }.code)
    }

    // 0.31.11: the transport path follows the direct path's rule (https, or http on a loopback or private-LAN host), and each url keeps the base's scheme, host and port.
    @Test fun delegatedTransportAcceptsPrivateLanHttpAndRefusesPublicHttp() = runBlocking {
        var calls = 0
        val send = WireTransport { _, _, _, _ -> calls++; WireClient.HttpResult(200, "{}") }
        for (ok in listOf("http://192.168.1.10:18891/x", "http://127.0.0.1:18891/api/device-roles", "http://10.0.0.5", "http://mybox.local:18891/p", "http://[fd12::1]:8080/p")) {
            val c = WireClient(ok, send)
            assertEquals(ok, 200, c.request("${ok.trimEnd('/')}/keys/me", "POST", "{}", mapOf(KEYHOLE_HEADER to "k")).status)
        }
        assertEquals(5, calls)
        for (bad in listOf("http://app.example/p", "http://8.8.8.8:18891/p", "http://172.32.0.1/p", "http://localhost.evil.example/p", "http://192.168.1.10:18891/p?q=1", "http://u@192.168.1.10/p", "ftp://192.168.1.10/p")) {
            assertEquals(bad, "bad_request", failure { WireClient(bad, send) }.code)
        }
        val lan = WireClient("http://192.168.1.10:18891/x", send)
        for (other in listOf("http://192.168.1.11:18891/x/a", "http://192.168.1.10:18892/x/a", "https://192.168.1.10:18891/x/a", "http://app.example/x/a", "http://192.168.1.10:18891/x/a#f", "http://u@192.168.1.10:18891/x/a")) {
            assertEquals(other, "bad_request", failure { lan.request(other, "POST", "{}", mapOf(KEYHOLE_HEADER to "k")) }.code)
        }
        assertEquals(5, calls)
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
