package dev.kitepon.loginbilling.core

import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.HttpURLConnection
import java.net.Socket
import java.net.URI
import java.security.MessageDigest
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/** Contract 1.20 in the JVM core: the loopback return, web sign-in, the signed kind, proof, check, the signed-device handoff, approve outcomes. */
class WebSignInTest : ServerTest() {
    private val k = "11111111-1111-4111-8111-111111111111"
    private val entitlement = """{"productId":"pro","kind":"subscription","store":"apple"}"""
    private val started = """{"loginId":"LOGIN-ID-0000000000000","providerUrl":"https://appleid.apple.com/auth/authorize?x=1"}"""
    private val taken = """{"pass":"PASS-SIGNED","k":"$k","entitlements":[]}"""

    private class FakeReturn(private val answer: Map<String, String>?) : WebReturn {
        override val address = "http://127.0.0.1:5000/Qm9vdHN0cmFwUmV0dXJuUGF0aA"
        var closed = false
        override suspend fun await(timeoutMs: Long) = answer
        override fun close() { closed = true }
    }

    private fun sha256Hex(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }

    private fun get(url: String): HttpURLConnection = (URI(url).toURL().openConnection() as HttpURLConnection).apply { connectTimeout = 2000; readTimeout = 2000 }

    @Test fun loopbackAnswersOneMatchingGetWithASelfContainedPageAndCloses() = runBlocking {
        val ret = LoopbackReturn()
        assertTrue(ret.address, Regex("^http://127\\.0\\.0\\.1:\\d+/[A-Za-z0-9_-]{22}$").matches(ret.address))
        val waiting = async(kotlinx.coroutines.Dispatchers.IO) { ret.await(10_000) }
        val base = ret.address.substringBeforeLast('/')
        assertEquals(404, get("$base/favicon.ico").responseCode)
        val hit = get(ret.address + "?result=R%2D1&state=x")
        assertEquals(200, hit.responseCode)
        assertEquals("no-referrer", hit.getHeaderField("Referrer-Policy"))
        assertEquals("no-store", hit.getHeaderField("Cache-Control"))
        val page = hit.inputStream.readBytes().decodeToString()
        assertFalse("the page loads nothing from outside", page.contains("http"))
        assertEquals(mapOf("result" to "R-1", "state" to "x"), waiting.await())
        assertTrue("closed after the hit", runCatching<Int> { get(ret.address).responseCode }.isFailure)
    }

    private val browserHead = "\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: ja\r\n\r\n"

    private fun request(ret: LoopbackReturn, result: String): Socket {
        val u = URI(ret.address)
        return Socket("127.0.0.1", u.port).apply {
            soTimeout = 10_000
            getOutputStream().write("GET ${u.path}?result=$result HTTP/1.1\r\nHost: ${u.authority}$browserHead".toByteArray())
        }
    }

    // t5d: a browser sends a whole head; a close with part of it unread resets the connection, which can take the page from the browser.
    @Test fun loopbackReadsTheWholeHeadAndClosesWithoutAReset() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(kotlinx.coroutines.Dispatchers.IO) { ret.await(10_000) }
        request(ret, "R-2").use { s ->
            val page = s.getInputStream().readBytes().decodeToString()
            assertEquals(mapOf("result" to "R-2"), waiting.await())
            assertTrue(page, page.startsWith("HTTP/1.1 200 "))
            Thread.sleep(200)
            // A reset already received makes this write fail; after a plain close it is accepted.
            assertTrue("closed without a reset", runCatching { s.getOutputStream().write(1); s.getOutputStream().flush() }.isSuccess)
            assertTrue("the icon is named inline, so the browser asks for nothing more", page.contains("<link rel=\"icon\" href=\"data:,\">"))
        }
    }

    @Test fun aSilentConnectionFirstIsDroppedAndTheWaitGoesOn() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(kotlinx.coroutines.Dispatchers.IO) { ret.await(20_000) }
        Socket("127.0.0.1", URI(ret.address).port).use { // a browser's preconnected socket: open, silent
            request(ret, "R-3").use { assertEquals(mapOf("result" to "R-3"), waiting.await()) }
        }
    }

    @Test fun loopbackGivesNullWhenNothingComes() = runBlocking {
        assertNull(LoopbackReturn().await(300))
    }

    @Test fun signInWebSendsHashThenSecretAndKeepsASignedPass() = runBlocking {
        val device = OtherDevice(wire, MemoryPassStore())
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, taken))
        val ret = FakeReturn(mapOf("result" to "RESULT-CODE"))
        var opened: String? = null
        device.signInWeb("apple", ret, { opened = it })
        val start = server.takeRequest().json()
        val take = server.takeRequest().json()
        assertEquals("apple", start["provider"]!!.jsonPrimitive.content)
        assertEquals(ret.address, start["return"]!!.jsonPrimitive.content)
        assertEquals(start["secretHash"]!!.jsonPrimitive.content, sha256Hex(take["secret"]!!.jsonPrimitive.content))
        assertEquals("LOGIN-ID-0000000000000", take["loginId"]!!.jsonPrimitive.content)
        assertEquals("RESULT-CODE", take["resultCode"]!!.jsonPrimitive.content)
        assertEquals("https://appleid.apple.com/auth/authorize?x=1", opened)
        assertTrue(ret.closed)
        assertEquals("PASS-SIGNED", device.pass)
        assertEquals(PassKind.SIGNED, device.passKind())
        assertEquals("the kind is known without asking", 2, server.requestCount)
    }

    @Test fun theReturnDecidesTheErrorAndNoTakeIsMade() = runBlocking {
        for ((answer, code) in listOf(mapOf("error" to "signin_cancelled") to "signin_cancelled", mapOf("error" to "signin_failed") to "signin_failed", null to "return_not_received")) {
            val device = OtherDevice(wire, MemoryPassStore())
            server.enqueue(reply(200, started))
            val before = server.requestCount
            assertEquals(code, failure { device.signInWeb("apple", FakeReturn(answer), {}) }.code)
            assertEquals(before + 1, server.requestCount)
            server.takeRequest()
            assertNull(device.pass)
        }
    }

    @Test fun storeDeviceWebSignInStoresTheKindAndIsNoStoreDevice() = runBlocking {
        val passes = MemoryPassStore()
        val account = MemoryAccountStore()
        val device = StoreDevice(wire, passes, MemoryLinkedDevicesStore(), Clock.systemUTC(), account)
        passes.set("OLD-PASS")
        account.set(Account(k, k))
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, taken))
        device.signInWeb("apple", FakeReturn(mapOf("result" to "R")), {}, stopOthers = true)
        val start = server.takeRequest().json()
        assertEquals(k, start["heldK"]!!.jsonPrimitive.content)
        assertEquals("OLD-PASS", server.takeRequest().json()["replaces"]!!.jsonPrimitive.content)
        assertEquals("signed", account.get()!!.kind)
        assertEquals(PassKind.SIGNED, device.passKind)
        assertEquals("not_store_device", failure { device.checkStoreDevice() }.code)
        assertEquals("not_store_device", failure { device.requirePurchaseMark() }.code)
    }

    @Test fun anAccountFileFromBefore120ReadsAsStore() {
        val dir = kotlin.io.path.createTempDirectory().toFile()
        try {
            File(dir, "account.json").writeText("""{"k":"$k","purchaseMark":"$k"}""")
            val passes = MemoryPassStore().apply { set("P") }
            val device = StoreDevice(wire, passes, MemoryLinkedDevicesStore(), Clock.systemUTC(), FileAccountStore(LibraryFiles(dir)))
            assertEquals(PassKind.STORE, device.passKind)
        } finally { dir.deleteRecursively() }
    }

    @Test fun proveStartSendsThePassAndAHandoffPassIsRefusedFirst() = runBlocking {
        val passes = MemoryPassStore().apply { set("P-STORE") }
        val account = MemoryAccountStore().apply { set(Account(k, k)) }
        val device = StoreDevice(wire, passes, MemoryLinkedDevicesStore(), Clock.systemUTC(), account)
        server.enqueue(reply(200, """{"code":"PROOF-CODE"}"""))
        assertEquals("PROOF-CODE", device.proveStart("https://home.example:8443", "nonce-123", "push"))
        val r = server.takeRequest()
        assertEquals("Bearer P-STORE", r.headers["Authorization"])
        assertEquals("https://home.example:8443", r.json()["audience"]!!.jsonPrimitive.content)
        assertEquals("push", r.json()["ticketFor"]!!.jsonPrimitive.content)
        account.delete() // a pass without an account is a handoff pass
        val before = server.requestCount
        assertEquals("not_store_device", failure { device.proveStart("https://home.example", "nonce-123") }.code)
        assertEquals(before, server.requestCount)
    }

    @Test fun approveAnswersNotNeededWithoutTheConfirmScreen() = runBlocking {
        val passes = MemoryPassStore().apply { set("P-STORE") }
        val device = StoreDevice(wire, passes, MemoryLinkedDevicesStore(), Clock.systemUTC(), MemoryAccountStore().apply { set(Account(k, k)) })
        server.enqueue(reply(200, """{"outcome":"not_needed"}"""))
        var asked = false
        assertEquals(ApproveResult.NotNeeded, device.approveQr("lbq1:$SLOT") { _, _, _ -> asked = true; true })
        assertFalse(asked)
        server.enqueue(reply(200, """{"outcome":"not_needed"}"""))
        @Suppress("DEPRECATION")
        assertNull(device.approve("lbq1:$SLOT") { _, _ -> true })
    }

    @Test fun aSignedDeviceReceivesTheContractIntoItsOwnPass() = runBlocking {
        val passes = MemoryPassStore()
        val device = OtherDevice(wire, passes, pollMs = 1, clock = Clock.fixed(Instant.parse("2026-11-20T00:00:00Z"), ZoneOffset.UTC))
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, taken))
        device.signInWeb("apple", FakeReturn(mapOf("result" to "R")), {})
        server.takeRequest(); server.takeRequest()
        server.enqueue(reply(200, """{"slotId":"$SLOT","qrPayload":"lbq1:$SLOT","shortCode":"ABCD-2345","takeSecret":"T","checkNumber":"07","expiresAt":"2026-11-20T00:05:00.000Z"}"""))
        server.enqueue(reply(200, """{"status":"pending"}"""))
        server.enqueue(reply(200, """{"status":"ready","pass":"PASS-REISSUED"}"""))
        assertEquals("07", device.startLogin("Linux PC")!!.checkNumber)
        assertEquals("Bearer PASS-SIGNED", server.takeRequest().headers["Authorization"])
        device.waitForPass()
        assertEquals("Bearer PASS-SIGNED", server.takeRequest().headers["Authorization"])
        assertEquals("Bearer PASS-SIGNED", server.takeRequest().headers["Authorization"])
        assertEquals("PASS-REISSUED", passes.kept())
        assertEquals(PassKind.SIGNED, device.passKind())
    }

    @Test fun anEntitledSignedDeviceOffersNoHandoff() = runBlocking {
        val device = OtherDevice(wire, MemoryPassStore())
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, """{"pass":"PASS-SIGNED","k":"$k","entitlements":[$entitlement]}"""))
        device.signInWeb("apple", FakeReturn(mapOf("result" to "R")), {})
        val before = server.requestCount
        assertNull(device.startLogin("Linux PC"))
        assertEquals(before, server.requestCount)
    }

    @Test fun anUnknownKindIsAskedOncePerRun() = runBlocking {
        val device = OtherDevice(wire, MemoryPassStore().apply { set("P-KEPT") })
        server.enqueue(reply(200, """{"k":"$k","kind":"signed","passId":"PID","entitlements":[]}"""))
        assertEquals(PassKind.SIGNED, device.passKind())
        assertEquals(PassKind.SIGNED, device.passKind())
        val r = server.takeRequest()
        assertEquals("/auth/v1/check", r.url.encodedPath)
        assertEquals("Bearer P-KEPT", r.headers["Authorization"])
        assertEquals(1, server.requestCount)
    }

    @Test fun theWebReasonComesBackAsTheDetailAndReturnNotReceivedStaysItself() = runBlocking {
        val cases = listOf(
            mapOf("error" to "signin_failed", "reason" to "exchange_failed:invalid_grant") to ("signin_failed" to "exchange_failed:invalid_grant"),
            mapOf("error" to "signin_failed", "reason" to "token_invalid:audience") to ("signin_failed" to "token_invalid:audience"),
            mapOf("error" to "signin_failed", "reason" to "free text <b>") to ("signin_failed" to null),
            mapOf("error" to "return_not_received") to ("return_not_received" to null),
        )
        for ((answer, expected) in cases) {
            server.enqueue(reply(200, started))
            val e = failure { OtherDevice(wire, MemoryPassStore()).signInWeb("apple", FakeReturn(answer), {}) }
            server.takeRequest()
            assertEquals(expected.first, e.code)
            assertEquals(expected.second, e.detail)
        }
    }

    // ---- 1.22 ----
    @Test fun onlyTheProvidersOwnHttpsAddressIsOpened() = runBlocking {
        for (url in listOf("http://appleid.apple.com/auth/authorize", "https://evil.example/auth", "https://appleid.apple.com.evil.example/x",
            "https://accounts.google.com/o/oauth2/v2/auth", "https://user@appleid.apple.com/x", "https://appleid.apple.com:8443/x")) {
            server.enqueue(reply(200, """{"loginId":"LOGIN-ID-0000000000000","providerUrl":"$url"}"""))
            var opened = false
            val e = failure { OtherDevice(wire, MemoryPassStore()).signInWeb("apple", FakeReturn(mapOf("result" to "R")), { opened = true }) }
            server.takeRequest()
            assertEquals(url, "signin_failed", e.code)
            assertFalse(url, opened)
        }
        assertTrue(providerAddressOk("google", "https://accounts.google.com/o/oauth2/v2/auth?x=1"))
    }

    @Test fun aFreshOtherDeviceOverAKeptPassAsksCheckAndSendsHeldKWithStopOthers() = runBlocking {
        val device = OtherDevice(wire, MemoryPassStore().apply { set("P-KEPT") })
        server.enqueue(reply(200, """{"k":"$k","kind":"signed","passId":"PID","entitlements":[]}"""))
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, taken))
        device.signInWeb("apple", FakeReturn(mapOf("result" to "R")), {}, stopOthers = true)
        assertEquals("/auth/v1/check", server.takeRequest().url.encodedPath)
        val start = server.takeRequest().json()
        assertEquals(k, start["heldK"]!!.jsonPrimitive.content)
        assertEquals("P-KEPT", server.takeRequest().json()["replaces"]!!.jsonPrimitive.content)
    }

    @Test fun aPlainSignInSendsNoHeldKAndAsksNoCheck() = runBlocking {
        val device = OtherDevice(wire, MemoryPassStore().apply { set("P-KEPT") })
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, taken))
        device.signInWeb("apple", FakeReturn(mapOf("result" to "R")), {})
        val start = server.takeRequest()
        assertEquals("/auth/v1/websignin/start", start.url.encodedPath)
        assertNull(start.json()["heldK"])
    }

    @Test fun anUnansweredCheckStartsNoStopOthersSignInAndADeadPassGoesOnAsNew() = runBlocking {
        val passes = MemoryPassStore().apply { set("P-KEPT") }
        server.enqueue(reply(503, """{"error":"internal"}"""))
        assertEquals(503, failure { OtherDevice(wire, passes).signInWeb("apple", FakeReturn(mapOf("result" to "R")), {}, stopOthers = true) }.status)
        server.takeRequest()
        assertEquals("nothing else was sent", 1, server.requestCount)
        assertEquals("P-KEPT", passes.kept())
        server.enqueue(reply(401, """{"error":"pass_expired"}"""))
        server.enqueue(reply(200, started))
        server.enqueue(reply(200, taken))
        OtherDevice(wire, passes).signInWeb("apple", FakeReturn(mapOf("result" to "R")), {}, stopOthers = true)
        server.takeRequest()
        val start = server.takeRequest().json()
        assertNull("a device that holds no account", start["heldK"])
        assertEquals("PASS-SIGNED", passes.kept())
    }
}
