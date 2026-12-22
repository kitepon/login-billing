package dev.kitepon.loginbilling.core

import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import mockwebserver3.MockResponse
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/** Contract 1.47: the signed calls to a product's keys routes, against a server that checks every header the way the real one rebuilds it. */
class KeyholeClientTest : ServerTest() {
    private val appId = "dev.example.app"
    private val now = 1_795_000_000_000L
    private val clock = Clock.fixed(Instant.ofEpochMilli(now), ZoneOffset.UTC)
    private val origin = Keyholes.origin(server.url("/").toString())!!
    private val keys = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "sub-1") }
    private val client = KeyholeClient(origin, appId, keys, wire, clock)
    private val pub = keys.current()!!.pub()

    /** What the server does with a header: parse, rebuild the text from the request received and its own origin, verify. Returns t and the nonce. */
    private fun signed(req: RecordedRequest): Pair<Long, String> {
        val m = Regex("^v1 k=(\\S+) t=(\\d+) n=(\\S+) s=(\\S+)$").matchEntire(req.headers[KEYHOLE_HEADER]!!)!!
        val (k, t, n, s) = m.destructured
        assertEquals(pub, k)
        val path = req.url.encodedPath + (req.url.encodedQuery?.let { "?$it" } ?: "")
        val text = Keyholes.reqText(appId, k, req.method!!, path, req.body!!.toByteArray(), origin, t.toLong(), n)
        assertTrue(Keyholes.verify(k, text, s))
        assertEquals(86, s.length)
        assertEquals(16, Keyholes.unb64u(n)!!.size)
        return t.toLong() to n
    }

    // 0.31.11: Keyholes(..., http://<LAN>/api/device-roles, ..., cookies) is a KeyholeClient over WireClient(base, transport). It constructs and a signed keys/me reaches a loopback http server through the transport, the way the .NET session sender does.
    @Test fun aSignedCallGoesThroughTheTransportOnPrivateHttp() = runBlocking {
        val base = server.url("/api/device-roles").toString().trimEnd('/')
        val sender = WireTransport { url, method, body, headers ->
            val c = java.net.URI.create(url).toURL().openConnection() as java.net.HttpURLConnection
            try {
                c.requestMethod = method
                c.instanceFollowRedirects = false
                c.setRequestProperty(KEYHOLE_HEADER, headers[KEYHOLE_HEADER])
                c.doOutput = body != null
                body?.let { c.outputStream.use { o -> o.write(it) } }
                WireClient.HttpResult(c.responseCode, c.inputStream.use { it.readBytes().toString(Charsets.UTF_8) })
            } finally { c.disconnect() }
        }
        val viaTransport = KeyholeClient(Keyholes.origin(base)!!, appId, keys, WireClient(base, sender), clock)
        server.enqueue(reply(200, """{"entry":"ENTRY-2","role":"child"}"""))
        assertEquals(KeyholeEntry("ENTRY-2", "child"), viaTransport.me())
        val req = server.takeRequest()
        assertEquals("/api/device-roles/keys/me", req.url.encodedPath)
        assertEquals(now, signed(req).first)
        assertEquals("bad_request", failure { WireClient("http://example.com/api/device-roles", sender) }.code)
    }

    @Test fun startPostsTheRoleSignedAndReadsTheEntry() = runBlocking {
        server.enqueue(reply(200, """{"entry":"ENTRY-1","role":"parent"}"""))
        assertEquals(KeyholeEntry("ENTRY-1", "parent"), client.start())
        val req = server.takeRequest()
        assertEquals("POST", req.method)
        assertEquals("/auth/v1/keys/start", req.url.encodedPath)
        assertEquals("parent", req.json()["role"]!!.jsonPrimitive.content)
        assertEquals(now, signed(req).first)
    }

    // 1.73: start and a signed request with a key that has no account yet; the server sees the same key after the first sign-in binds it.
    @Test fun anUnboundParentKeyStartsAndSignsAndKeepsItsKeyAfterBinding() = runBlocking {
        val unboundKeys = MemoryDeviceKeys(storeCapable = true)
        val unboundPub = unboundKeys.ensureUnboundKey().pub()
        val c = KeyholeClient(origin, appId, unboundKeys, wire, clock)
        server.enqueue(reply(200, """{"entry":"ENTRY-9","role":"parent"}"""))
        assertEquals(KeyholeEntry("ENTRY-9", "parent"), c.start())
        val startReq = server.takeRequest()
        assertEquals(unboundPub, Regex("k=(\\S+)").find(startReq.headers[KEYHOLE_HEADER]!!)!!.groupValues[1])
        server.enqueue(reply(200, """{"entry":"ENTRY-9","role":"parent"}"""))
        c.me()
        assertEquals(unboundPub, Regex("k=(\\S+)").find(server.takeRequest().headers[KEYHOLE_HEADER]!!)!!.groupValues[1])
        unboundKeys.switchTo("google", "sub-1") { error("no leave") }
        server.enqueue(reply(200, """{"entry":"ENTRY-9","role":"parent"}"""))
        c.me()
        assertEquals("the same key after binding", unboundPub, Regex("k=(\\S+)").find(server.takeRequest().headers[KEYHOLE_HEADER]!!)!!.groupValues[1])
    }

    @Test fun sendAddPostsTheAddAsItIs() = runBlocking {
        val parent = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("apple", "p") }.current()!!
        val add = Keyholes.signAdd(appId, parent, pub, "child", now)
        server.enqueue(reply(200, """{"entry":"E","role":"child"}"""))
        assertEquals(KeyholeEntry("E", "child"), client.sendAdd(add))
        val req = server.takeRequest()
        assertEquals("/auth/v1/keys/accept", req.url.encodedPath)
        val sent = req.json()["add"]!!.jsonObject
        assertEquals(listOf("key", "role", "issued", "signer", "s"), sent.keys.toList())
        assertEquals(pub, sent["key"]!!.jsonPrimitive.content)
        assertEquals(now, sent["issued"]!!.jsonPrimitive.long)
        assertTrue(Keyholes.verifyAdd(appId, Add(sent["key"]!!.jsonPrimitive.content, sent["role"]!!.jsonPrimitive.content, sent["issued"]!!.jsonPrimitive.long, sent["signer"]!!.jsonPrimitive.content, sent["s"]!!.jsonPrimitive.content)))
        signed(req)
        Unit
    }

    @Test fun admitPostsTheAddToTheAdmitRoute() = runBlocking {
        val browser = Keyholes.newSoftwareKey().second
        val add = Keyholes.signAdd(appId, keys.current()!!, browser, "child", now)
        server.enqueue(reply(200, """{"entry":"E","role":"child"}"""))
        val consent = AdmitConsent(Binding.b64u(randomBytes(16)), now + 600_000, Binding.b64u(randomBytes(64)))
        client.admit(add, consent)
        val req = server.takeRequest()
        assertEquals("POST", req.method)
        assertEquals("/auth/v1/keys/admit", req.url.encodedPath)
        val sent = req.json()["add"]!!.jsonObject
        assertEquals(listOf("key", "role", "issued", "signer", "s"), sent.keys.toList())
        assertEquals(browser, sent["key"]!!.jsonPrimitive.content)
        assertEquals("child", sent["role"]!!.jsonPrimitive.content)
        // 1.59: the browser's consent, as its QR carried it
        val c = req.json()["consent"]!!.jsonObject
        assertEquals(listOf("id", "exp", "s"), c.keys.toList())
        assertEquals(consent.id, c["id"]!!.jsonPrimitive.content); assertEquals(consent.exp, c["exp"]!!.jsonPrimitive.long); assertEquals(consent.s, c["s"]!!.jsonPrimitive.content)
        signed(req)
        Unit
    }

    @Test fun signOutOthersAnswersTheCount() = runBlocking {
        server.enqueue(reply(200, """{"removed":3}"""))
        assertEquals(3, client.signOutOthers())
        val req = server.takeRequest()
        assertEquals("/auth/v1/keys/others", req.url.encodedPath)
        assertEquals("{}", req.body!!.utf8())
        signed(req)
        Unit
    }

    @Test fun anErrorWordBecomesTheCodeWithItsStatus() = runBlocking {
        server.enqueue(reply(403, """{"error":"not_parent"}"""))
        val e = failure { client.signOutOthers() }
        assertEquals("not_parent", e.code)
        assertEquals(403, e.status)
        server.enqueue(reply(409, """{"error":"already_in_entry"}"""))
        assertEquals("already_in_entry", failure { client.start() }.code)
        server.enqueue(reply(502, "<html>"))
        assertEquals("internal", failure { client.start() }.code)
        server.enqueue(reply(200, "[]"))
        assertEquals("bad_response", failure { client.start() }.code)
    }

    @Test fun timeOffRetriesOnceWithTheServersClockAndANewNonce() = runBlocking {
        val serverNow = now + 900_000
        server.enqueue(reply(401, """{"error":"time_off","now":$serverNow}"""))
        server.enqueue(reply(200, """{"entry":"E","role":"parent"}"""))
        assertEquals("E", client.start().entry)
        val (t1, n1) = signed(server.takeRequest())
        val (t2, n2) = signed(server.takeRequest())
        assertEquals(now, t1)
        assertEquals(serverNow, t2)
        assertNotEquals(n1, n2)
        // The offset stays: the next call is signed with the corrected time at once.
        server.enqueue(reply(200, """{"removed":0}"""))
        client.signOutOthers()
        assertEquals(serverNow, signed(server.takeRequest()).first)
        assertTrue(client.header("GET", "${origin}/x")!!.contains(" t=$serverNow "))
    }

    @Test fun aSecondTimeOffGivesUp() = runBlocking {
        server.enqueue(reply(401, """{"error":"time_off","now":${now + 900_000}}"""))
        server.enqueue(reply(401, """{"error":"time_off","now":${now + 900_000}}"""))
        val e = failure { client.start() }
        assertEquals("time_off", e.code)
        assertEquals(401, e.status)
        assertEquals(2, server.requestCount)
    }

    @Test fun aTimeOffWithoutAUsableNowIsNotRetried() = runBlocking {
        server.enqueue(reply(401, """{"error":"time_off"}"""))
        assertEquals("time_off", failure { client.start() }.code)
        assertEquals(1, server.requestCount)
    }

    @Test fun withoutAKeyNothingIsSent() = runBlocking {
        keys.deleteKey()
        assertEquals("not_signed_in", failure { client.start() }.code)
        assertNull(client.header("GET", "$origin/x"))
        assertEquals(0, server.requestCount)
    }

    @Test fun leaveDeletesTheKeyAfterTheServerTookItOut() = runBlocking {
        server.enqueue(reply(200, "{}"))
        assertTrue(client.leave())
        assertEquals("/auth/v1/keys/leave", server.takeRequest().url.encodedPath)
        assertNull(keys.current())
    }

    @Test fun leaveDeletesTheKeyWhenTheServerRefuses() = runBlocking {
        server.enqueue(reply(401, """{"error":"not_signed_in"}"""))
        assertEquals(false, client.leave())
        assertNull(keys.current())
    }

    @Test fun leaveDeletesTheKeyWhenTheServerCannotBeReached() = runBlocking {
        server.close()
        assertEquals(false, client.leave())
        assertNull(keys.current())
    }

    @Test fun headerIsGivenOnlyForTheConfiguredOrigin() {
        val h = client.header("post", "$origin/api/v1/items?x=1&y=%20z", "{\"a\":1}".toByteArray())!!
        val m = Regex("^v1 k=(\\S+) t=(\\d+) n=(\\S+) s=(\\S+)$").matchEntire(h)!!
        val (k, t, n, s) = m.destructured
        assertEquals(pub, k)
        assertEquals(now.toString(), t)
        val text = Keyholes.reqText(appId, k, "POST", "/api/v1/items?x=1&y=%20z", "{\"a\":1}".toByteArray(), origin, now, n)
        assertTrue(Keyholes.verify(k, text, s))
        // A GET with no body hashes the empty string.
        val g = client.header("GET", "$origin/ws")!!
        val (_, _, gn, gs) = Regex("^v1 k=(\\S+) t=(\\d+) n=(\\S+) s=(\\S+)$").matchEntire(g)!!.destructured
        assertTrue(Keyholes.verify(pub, Keyholes.reqText(appId, pub, "GET", "/ws", ByteArray(0), origin, now, gn), gs))
        for (other in listOf("https://evil.example/x", origin.replace("localhost", "evil.example") + "/x", "http://localhost:1/x", "mailto:a@b", "garbage")) {
            assertNull(other, client.header("GET", other))
        }
    }

    @Test fun theClientRefusesAWireOfAnotherOrigin() {
        assertEquals("bad_request", try { KeyholeClient("https://api.example.com", appId, keys, wire, clock); "none" } catch (e: LoginBillingException) { e.code })
        assertEquals("bad_request", try { KeyholeClient(origin, "a\nb", keys, wire, clock); "none" } catch (e: LoginBillingException) { e.code })
        assertEquals("bad_request", try { KeyholeClient("nonsense", appId, keys, wire, clock); "none" } catch (e: LoginBillingException) { e.code })
    }

    @Test fun switchingAccountLeavesWithTheOldKeyThenAFreshKeySigns() = runBlocking {
        server.enqueue(reply(200, "{}"))
        val fresh = keys.switchTo("google", "sub-2") { client.leave() }
        assertNotEquals(pub, fresh.pub())
        val leaveReq = server.takeRequest()
        assertEquals("/auth/v1/keys/leave", leaveReq.url.encodedPath)
        signed(leaveReq) // signed by the old key
        server.enqueue(reply(200, """{"entry":"E2","role":"parent"}"""))
        client.start()
        val m = Regex("k=(\\S+)").find(server.takeRequest().headers[KEYHOLE_HEADER]!!)!!
        assertEquals(fresh.pub(), m.groupValues[1])
    }

    // F10: the switch pre-signs the old key's leave and does not wait for its answer.
    @Test fun switchingAccountDoesNotWaitForTheOldKeysLeave() = runBlocking {
        server.enqueue(MockResponse.Builder().code(200).body("{}").headersDelay(4, TimeUnit.SECONDS).build())
        val started = System.nanoTime()
        val fresh = keys.switchTo("google", "sub-2") { client.leave() }
        val ms = (System.nanoTime() - started) / 1_000_000
        assertTrue("waited $ms ms for the leave", ms < 2_000)
        assertEquals(fresh.pub(), keys.current()!!.pub()) // the background leave deletes nothing of the new account
        val req = server.takeRequest(10, TimeUnit.SECONDS)!!
        assertEquals("/auth/v1/keys/leave", req.url.encodedPath)
        signed(req) // the old key
        assertEquals("{}", req.body!!.utf8())
        assertNull(server.takeRequest(500, TimeUnit.MILLISECONDS)) // sent once: the nonce is never reused
    }

    @Test fun aLeaveThatNeverAnswersDoesNotHoldTheSwitch() = runBlocking {
        val hung = KeyholeClient(origin, appId, keys, WireClient(server.url("/auth/v1").toString(), WireTransport { _, _, _, _ -> awaitCancellation() }), clock)
        val fresh = withTimeout(2_000) { keys.switchTo("google", "sub-2") { hung.leave() } }
        assertNotEquals(pub, fresh.pub())
    }

    @Test fun aProductsOwnCallRefusedForTheTimeGivesTheServerTimeBackAndTheNextHeaderIsSignedWithIt() {
        // 1.48 11.10: the product read "now" from its own call's 401 time_off answer
        val serverNow = now + 300_000
        assertTrue(client.header("GET", "$origin/x")!!.contains(" t=$now "))
        client.useServerTime(serverNow)
        assertTrue(client.header("GET", "$origin/x")!!.contains(" t=$serverNow "))
    }
}
