package dev.kitepon.loginbilling.core

import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.io.IOException
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Contract 1.36: the direct path over real sockets on 127.0.0.1 (through the injectable address source), with the vectors' store proofs. */
class LocalDirectTest {
    private val cases: JsonObject = run {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "vectors/local/cases.json").exists()) dir = dir.parentFile
        Json.parseToJsonElement(File(dir!!, "vectors/local/cases.json").readText()).jsonObject
    }
    private val now0 = Instant.ofEpochMilli(cases["apple"]!!.jsonObject["now"]!!.jsonPrimitive.content.toLong())
    private val appleCfg = cases["apple"]!!.jsonObject["config"]!!.jsonObject
    private val playCfg = cases["play"]!!.jsonObject["config"]!!.jsonObject
    private fun strings(o: JsonObject, k: String) = o[k]!!.jsonArray.map { it.jsonPrimitive.content }
    private val appleJws = cases["apple"]!!.jsonObject["cases"]!!.jsonArray[0].jsonObject["jws"]!!.jsonPrimitive.content
    private val playOk = cases["play"]!!.jsonObject["cases"]!!.jsonArray[0].jsonObject
    private val playOther = cases["play"]!!.jsonObject["cases"]!!.jsonArray.first { it.jsonObject["name"]!!.jsonPrimitive.content == "another app" }.jsonObject
    private val aud = "desktop-client.apps.googleusercontent.com"

    private class TestClock(var t: Instant) : Clock() {
        override fun getZone() = ZoneOffset.UTC
        override fun withZone(zone: java.time.ZoneId?) = this
        override fun instant() = t
    }

    private val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    private val jwks = JwksFetcher {
        val pub = keys.public as RSAPublicKey
        fun b(n: java.math.BigInteger) = Binding.b64u(n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray())
        listOf(Jwk("k1", b(pub.modulus), b(pub.publicExponent)))
    }

    private fun jwt(iss: String, sub: String, nonce: String, now: Instant, audience: String = aud): String {
        fun enc(s: String) = Binding.b64u(s.toByteArray())
        val head = enc("""{"alg":"RS256","kid":"k1"}""")
        val body = enc("""{"iss":"$iss","aud":"$audience","sub":"$sub","iat":${now.epochSecond - 60},"exp":${now.epochSecond + 3000},"nonce":"$nonce"}""")
        val sig = Signature.getInstance("SHA256withRSA").apply { initSign(keys.private); update("$head.$body".toByteArray()) }.sign()
        return "$head.$body.${Binding.b64u(sig)}"
    }

    private fun google(sub: String, nonce: String, now: Instant = now0) = jwt("https://accounts.google.com", sub, nonce, now)
    private fun apple(sub: String, nonce: String, now: Instant = now0) = jwt("https://appleid.apple.com", sub, nonce, now, "dev.example.app")

    private val loopback = AddressSource { listOf(InetAddress.getByName("127.0.0.1")) }

    private fun config(days: Long = 31, free: List<String> = emptyList()) = LocalConfig(
        audiences = listOf(aud, "dev.example.app"),
        apple = AppleRules(strings(appleCfg, "bundleIds"), strings(appleCfg, "products"), false, listOf(cases["apple"]!!.jsonObject["testRoot"]!!.jsonPrimitive.content)),
        play = PlayRules(playCfg["packageName"]!!.jsonPrimitive.content, strings(playCfg, "products"), playCfg["publicKey"]!!.jsonPrimitive.content),
        googleDays = days,
        freeAccounts = free,
    )

    private fun form(clock: Clock = TestClock(now0), addresses: AddressSource = loopback, store: PassStore = MemoryPassStore(), subject: String = "subject-A", days: Long = 31, openMs: Int = 5_000, free: List<String> = emptyList(), appleSubject: String = "apple-subject", keyholes: LocalKeyholes? = null) =
        LocalForm(config(days, free), GoogleTokenSource { nonce -> google(subject, nonce, clock.instant()) }, AppleTokenSource { nonce -> apple(appleSubject, nonce, clock.instant()) }, store, jwks, addresses, clock, pollMs = 20, openMs = openMs, keyholes = keyholes)

    private fun phone(clock: Clock = TestClock(now0), keyholes: LocalKeyholes? = null) = LocalPhone(listOf(aud, "dev.example.app"), jwks, clock, LocalConnector(connectTimeoutMs = 2_000, readTimeoutMs = 5_000), keyholes)

    // The QR as the phone reads it; 127.0.0.1 passes only here, through the test's own address rule.
    private fun readQr(r: LocalRequest) = parseQr(r.qr) { true }

    private fun playReply(nonce: String, sub: String = "subject-A", data: JsonObject = playOk) =
        PhoneReply("google", data = data["data"]!!.jsonPrimitive.content, sig = data["sig"]!!.jsonPrimitive.content, pt = google(sub, nonce))

    private fun blocking(block: suspend kotlinx.coroutines.CoroutineScope.() -> Any?) { runBlocking { withTimeout(20_000) { block() } } }

    @Test fun goodPathGoogleEndToEnd() = blocking {
        val store = MemoryPassStore()
        val f = form(store = store)
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        assertEquals(listOf("127.0.0.1"), qr.addresses)
        assertNotNull(qr.hash)
        val paid = async { req.awaitPaid() }
        var sawHello = false
        val answered = phone().answer(qr, "subject-A", { true }) { nonce, hadToken -> sawHello = hadToken; playReply(nonce) }
        assertEquals(LocalAnswered.Taken, answered)
        assertTrue(sawHello)
        val p = paid.await()
        assertEquals("monthly", p.productId)
        assertEquals(now0.minusSeconds(60).plus(Duration.ofDays(31)), p.until)
        assertEquals("google", p.store)
        assertEquals(p.until, f.paidUntil()!!.until)
        assertTrue(store.get()!!.contains("\"sig\"")) // the reply is kept, so the next opening checks it again
    }

    // 1.46: a device that is not Apple's signs in with Apple itself; the hello carries its token, the QR its hash, and the reply's pt must be the same account.
    @Test fun goodPathAppleOnADeviceThatIsNotApples() = blocking {
        val store = MemoryPassStore()
        val f = form(store = store)
        val req = f.makeRequest("apple")
        val qr = readQr(req)
        assertNotNull(qr.hash)
        val paid = async { req.awaitPaid() }
        Socket("127.0.0.1", qr.port).use { sock ->
            sock.soTimeout = 5_000
            sock.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "open", "{\"v\":1}")); flush() }
            val hello = Json.parseToJsonElement(LocalFrames.read(sock.getInputStream(), qr.key, qr.id, "hello")).jsonObject
            val t = hello["t"]!!.jsonPrimitive.content
            assertEquals(qr.hash, Binding.b64u(java.security.MessageDigest.getInstance("SHA-256").digest(t.toByteArray())))
            assertTrue(t.contains(".")) // a token, checked below as Apple's, for this request
            sock.sendReply(qr, reply(qr.id, "apple", "jws" to appleJws, "pt" to apple("apple-subject", localNonce("lbp2", qr.id))))
            assertTrue(LocalFrames.read(sock.getInputStream(), qr.key, qr.id, "taken").contains("true"))
        }
        val p = paid.await()
        assertEquals("monthly", p.productId)
        assertEquals("apple", p.store)
        assertEquals(1797552000000, p.until!!.toEpochMilli())
        assertEquals("monthly", f.paidUntil()!!.productId)
        assertTrue(store.get()!!.contains("\"p\":\"apple\"") && store.get()!!.contains("apple-subject"))
    }

    // 1.46: the hello of an Apple request carries t (the device's own Apple token for nonce lbl2) and the QR its hash.
    @Test fun anAppleRequestsHelloCarriesTheDevicesOwnTokenAndTheQrItsHash() = blocking {
        val f = form()
        val req = f.makeRequest("apple")
        val qr = readQr(req)
        try {
            Socket("127.0.0.1", qr.port).use { sock ->
                sock.soTimeout = 5_000
                sock.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "open", "{\"v\":1}")); flush() }
                val t = Json.parseToJsonElement(LocalFrames.read(sock.getInputStream(), qr.key, qr.id, "hello")).jsonObject["t"]!!.jsonPrimitive.content
                val claims = verifyIdentityToken(t, "apple", jwks.keys("apple"), listOf("dev.example.app"), localNonce("lbl2", qr.id), now0)
                assertEquals("apple-subject", claims.sub)
                assertEquals(qr.hash, Binding.b64u(java.security.MessageDigest.getInstance("SHA-256").digest(t.toByteArray())))
            }
        } finally { req.close() }
    }

    // 1.46: an Android phone stays Google-only: an Apple token in the hello ends other_account.
    @Test fun aPhoneThatIsGoogleOnlyRefusesAnAppleRequestAsAnotherAccount() = blocking {
        val f = form()
        val req = f.makeRequest("apple")
        val qr = readQr(req)
        try { assertEquals("other_account", failure { phone().answer(qr, "subject-A", { true }) { n, _ -> playReply(n) } }.code) } finally { req.close() }
    }

    // 1.46: without an Apple token source the Apple choices are provider_unsupported, as before.
    @Test fun appleWithoutATokenSourceIsProviderUnsupported() = blocking {
        val f = LocalForm(config(), GoogleTokenSource { n -> google("subject-A", n) }, null, MemoryPassStore(), jwks, loopback, TestClock(now0), pollMs = 20)
        assertEquals("provider_unsupported", failure { f.signInLocal("apple") }.code)
        assertEquals("provider_unsupported", failure { f.makeRequest("apple") }.code)
        assertEquals("provider_unsupported", failure { f.signInLocal("samsung") }.code)
    }

    // 1.46: signInLocal("apple") keeps apple and the subject; the same account again keeps what was paid for, another ends the open request.
    @Test fun signInLocalAppleKeepsAppleAndTheSubject() = blocking {
        val store = MemoryPassStore()
        val who = arrayOf("apple-A")
        val f = LocalForm(config(), GoogleTokenSource { n -> google("subject-A", n) }, AppleTokenSource { n -> apple(who[0], n) }, store, jwks, loopback, TestClock(now0), pollMs = 20)
        f.signInLocal("apple")
        assertEquals("""{"p":"apple","sub":"apple-A"}""", store.get())
        val req = f.makeRequest("apple")
        val id = readQr(req).id
        f.accept(reply(id, "apple", "jws" to appleJws, "pt" to apple("apple-A", localNonce("lbp2", id))))
        val paidRecord = store.get()
        f.signInLocal("apple") // the same account again: the paid record stays
        assertEquals(paidRecord, store.get())
        who[0] = "apple-B"
        val second = f.makeRequest("apple") // the open request of apple-B
        f.signInLocal("apple") // another account: starts clean and ends the open request
        assertEquals("""{"p":"apple","sub":"apple-B"}""", store.get())
        assertEquals("request_gone", failure { second.awaitPaid() }.code)
        assertNull(f.paidUntil())
        req.close()
    }

    @Test fun signInLocalAppleChecksTheToken() = blocking {
        val store = MemoryPassStore()
        val bad = listOf<Pair<String, (String) -> String>>(
            "other_request" to { _ -> apple("apple-A", "another-nonce") },
            "request_invalid" to { n -> google("apple-A", n) }, // Google's issuer is not Apple's
            "request_invalid" to { n -> jwt("https://appleid.apple.com", "apple-A", n, now0, "someone.else") },
        )
        for ((code, token) in bad) {
            val f = LocalForm(config(), null, AppleTokenSource(token), store, jwks, loopback, TestClock(now0), pollMs = 20)
            assertEquals(code, failure { f.signInLocal("apple") }.code)
            assertNull(store.get())
        }
    }

    // 1.46: no phone of the library sends a request without a token: a hello without t, or a QR without its hash, is request_invalid.
    @Test fun aRequestWithNoTokenInTheHelloOrNoHashInTheQrIsRequestInvalid() = blocking {
        for ((token, hash) in listOf(false to false, false to true, true to false)) {
            val qr = fakeWanting(sendTaken = true, helloToken = token, qrHash = hash)
            assertEquals("hello token $token, QR hash $hash", "request_invalid", failure { phone().answer(qr, "subject-A", { true }) { _, _ -> error("not asked") } }.code)
        }
    }

    @Test fun aConnectionThatDoesNotOpenUnderTheKeyIsDroppedAndTheListenerWaitsOn() = blocking {
        val f = form()
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val paid = async { req.awaitPaid() }
        Socket("127.0.0.1", qr.port).use { s -> // an open that does not open under the key: dropped, no hello
            s.soTimeout = 5_000
            s.getOutputStream().apply { write(LocalFrames.seal(ByteArray(16) { 9 }, qr.id, "open", "{\"v\":1}")); flush() }
            assertEquals(-1, s.getInputStream().read())
        }
        Socket("127.0.0.1", qr.port).use { s -> // a reply sent in place of the open: another direction, dropped
            s.soTimeout = 5_000
            s.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "reply", "{}")); flush() }
            assertEquals(-1, s.getInputStream().read())
        }
        Socket("127.0.0.1", qr.port).use { s -> // a good open, then a reply sealed with another key: dropped after the hello
            s.soTimeout = 5_000
            s.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "open", "{\"v\":1}")); write(LocalFrames.seal(ByteArray(16) { 9 }, qr.id, "reply", "{}")); flush() }
            s.getInputStream().readNBytes(4096)
            assertEquals(-1, s.getInputStream().read())
        }
        Socket("127.0.0.1", qr.port).use { s -> // a length over 16 KiB is dropped too
            s.soTimeout = 5_000
            s.getOutputStream().apply { write(byteArrayOf(0, 0, 0x40, 1)); flush() }
            assertEquals(-1, s.getInputStream().read())
        }
        assertFalse(paid.isCompleted)
        assertEquals(LocalAnswered.Taken, phone().answer(qr, "subject-A", { true }) { n, _ -> playReply(n) })
        assertEquals("monthly", paid.await().productId)
    }

    @Test fun aSecondReplyIsRefused() = blocking {
        val f = form()
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val paid = async { req.awaitPaid() }
        val first = phone().answer(qr, "subject-A", { true }) { n, _ -> playReply(n) }
        paid.await()
        assertEquals(LocalAnswered.Taken, first)
        assertEquals("unreachable_same_wifi", failure { phone().answer(qr, "subject-A", { true }) { n, _ -> playReply(n) } }.code)
        assertEquals("request_gone", failure { f.accept("""{"v":1,"id":"${qr.id}","s":"none"}""") }.code)
    }

    @Test fun theListenerClosesAfterTenMinutes() = blocking {
        val clock = TestClock(now0)
        val f = form(clock)
        f.signInLocal("google")
        val req = f.makeRequest("google")
        assertEquals(now0.plus(Duration.ofMinutes(10)), req.expiresAt)
        val qr = readQr(req)
        val paid = async { runCatching { req.awaitPaid() } }
        clock.t = now0.plus(Duration.ofMinutes(10))
        assertEquals("request_expired", (paid.await().exceptionOrNull() as LoginBillingException).code)
        assertEquals("unreachable_same_wifi", failure { LocalConnector(500, 500).connect(qr) }.code)
    }

    @Test fun noPrivateAddressFailsAtOnceBeforeAnySignIn() = blocking {
        var asked = false
        val f = LocalForm(config(), GoogleTokenSource { asked = true; "x" }, AppleTokenSource { asked = true; "x" }, MemoryPassStore(), jwks, AddressSource { emptyList() }, TestClock(now0))
        assertEquals("unreachable_same_wifi", failure { f.makeRequest("apple") }.code)
        val g = form(addresses = AddressSource { emptyList() }).also { it.signInLocal("google") }
        assertEquals("unreachable_same_wifi", failure { g.makeRequest("google") }.code)
        assertFalse(asked)
    }

    @Test fun theAddressRuleNeverYieldsAPublicSharedLinkLocalOrLoopbackAddress() {
        for (a in listOf("8.8.8.8", "100.64.0.1", "169.254.1.1", "127.0.0.1", "172.32.0.1", "172.15.0.1", "0.0.0.0", "::1", "::", "fe80::1", "2001:db8::5")) assertFalse(a, isPrivateAddress(InetAddress.getByName(a)))
        for (a in listOf("10.1.1.1", "172.16.0.1", "172.31.255.255", "192.168.0.1", "fd00::1", "fc00::1")) assertTrue(a, isPrivateAddress(InetAddress.getByName(a)))
        assertTrue(PrivateAddresses.addresses().all(::isPrivateAddress))
    }

    @Test fun atMostEightConnectionsAtOnce() = blocking {
        val f = form(openMs = 60_000)
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val held = (1..8).map { Socket("127.0.0.1", qr.port) } // eight silent connections fill the slots
        try {
            val ninth = Socket("127.0.0.1", qr.port).apply { soTimeout = 5_000 }
            ninth.use { assertEquals(-1, it.getInputStream().read()) } // closed at once
        } finally { held.forEach { it.close() }; req.close() }
    }

    @Test fun eightSilentConnectionsDoNotKeepTheGoodPhoneOut() = blocking {
        val f = form(openMs = 300) // 5 s in production
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val paid = async { req.awaitPaid() }
        val held = (1..8).map { Socket("127.0.0.1", qr.port).apply { soTimeout = 5_000 } }
        try {
            held.forEach { assertEquals(-1, it.getInputStream().read()) } // each silent one is dropped when the time is up
            assertEquals(LocalAnswered.Taken, phone().answer(qr, "subject-A", { true }) { n, _ -> playReply(n) })
            assertEquals("monthly", paid.await().productId)
        } finally { held.forEach { it.close() }; req.close() }
    }

    @Test fun thePhoneRefusesAnotherAccountAndAHelloThatDoesNotMatchTheQr() = blocking {
        val f = form()
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        assertEquals("other_account", failure { phone().answer(qr, "subject-B", { true }) { n, _ -> playReply(n) } }.code)
        assertEquals("signin_required", failure { phone().answer(qr, null, { true }) { n, _ -> playReply(n) } }.code)
        // a QR whose hash is not the hello's token's
        val wrongHash = LocalQr(qr.id, qr.key, qr.addresses, qr.port, Binding.b64u(ByteArray(32)))
        assertEquals("request_invalid", failure { phone().answer(wrongHash, "subject-A", { true }) { n, _ -> playReply(n) } }.code)
        // declined on the phone: nothing is sent and the listener waits on
        assertEquals(LocalAnswered.Declined, phone().answer(qr, "subject-A", { false }) { _, _ -> error("not asked") })
        val paid = async { req.awaitPaid() }
        assertEquals(LocalAnswered.Taken, phone().answer(qr, "subject-A", { true }) { n, _ -> playReply(n) })
        paid.await()
    }

    @Test fun aPhoneWithNoPurchaseSendsNoneAndTheRequestEndsNotPaid() = blocking {
        val f = form()
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val paid = async { runCatching { req.awaitPaid() } }
        assertEquals(LocalAnswered.NoPurchase, phone().answer(qr, "subject-A", { true }) { _, _ -> PhoneReply("none") })
        assertEquals("not_paid", (paid.await().exceptionOrNull() as LoginBillingException).code)
    }

    // ---- accept's refusals, on the open request without a socket ----

    private suspend fun open(f: LocalForm, provider: String = "google"): Pair<String, LocalRequest> {
        if (provider == "google") f.signInLocal("google")
        val r = f.makeRequest(provider)
        return readQr(r).id to r
    }

    private fun reply(id: String, s: String, vararg more: Pair<String, String>) =
        "{\"v\":1,\"id\":\"$id\",\"s\":\"$s\"" + more.joinToString("") { ",\"${it.first}\":${Json.encodeToString(kotlinx.serialization.serializer<String>(), it.second)}" } + "}"

    private fun JsonObject.p(k: String) = this[k]!!.jsonPrimitive.content

    @Test fun acceptRefusals() = blocking {
        data class Try(val name: String, val code: String, val provider: String, val make: (id: String, nonce: String) -> String)
        val data = playOk.p("data"); val sig = playOk.p("sig")
        val tries = listOf(
            Try("a foreign id", "request_gone", "google") { _, n -> reply("AAAAAAAAAAAAAAAAAAAAAA", "google", "data" to data, "sig" to sig, "pt" to google("subject-A", n)) },
            Try("not json", "request_invalid", "google") { _, _ -> "nope" },
            Try("another account", "other_account", "google") { id, n -> reply(id, "google", "data" to data, "sig" to sig, "pt" to google("subject-B", localNonce("lbp2", id))) },
            Try("no pt with a hello token", "proof_invalid", "google") { id, _ -> reply(id, "google", "data" to data, "sig" to sig) },
            Try("the wanting device's own token as pt", "other_request", "google") { id, _ -> reply(id, "google", "data" to data, "sig" to sig, "pt" to google("subject-A", localNonce("lbl2", id))) },
            Try("a changed proof", "proof_invalid", "google") { id, _ -> reply(id, "google", "data" to data.replace("monthly", "unlock"), "sig" to sig, "pt" to google("subject-A", localNonce("lbp2", id))) },
            Try("another app", "not_this_app", "google") { id, _ -> reply(id, "google", "data" to playOther.p("data"), "sig" to playOther.p("sig"), "pt" to google("subject-A", localNonce("lbp2", id))) },
            Try("no purchase", "not_paid", "google") { id, _ -> reply(id, "none") },
            Try("an unknown store", "request_invalid", "google") { id, _ -> reply(id, "samsung") },
            Try("a Play proof to an Apple request", "request_invalid", "apple") { id, _ -> reply(id, "google", "data" to data, "sig" to sig, "pt" to apple("apple-subject", localNonce("lbp2", id))) },
            Try("an Apple reply with no pt", "proof_invalid", "apple") { id, _ -> reply(id, "apple", "jws" to appleJws) },
            Try("an Apple reply with the old at in place of pt", "proof_invalid", "apple") { id, _ -> reply(id, "apple", "jws" to appleJws, "at" to apple("apple-subject", localNonce("lbp2", id))) },
            Try("an Apple reply with no pt, a Google request", "proof_invalid", "google") { id, _ -> reply(id, "apple", "jws" to appleJws, "at" to apple("apple-subject", localNonce("lbp2", id))) },
            Try("another Apple account", "other_account", "apple") { id, _ -> reply(id, "apple", "jws" to appleJws, "pt" to apple("apple-other", localNonce("lbp2", id))) },
            Try("a pt of another request", "other_request", "apple") { id, _ -> reply(id, "apple", "jws" to appleJws, "pt" to apple("apple-subject", localNonce("lbl2", id))) },
            Try("a Google pt for an Apple request", "request_invalid", "apple") { id, _ -> reply(id, "apple", "jws" to appleJws, "pt" to google("apple-subject", localNonce("lbp2", id))) },
            Try("an Apple pt for a Google request", "request_invalid", "google") { id, _ -> reply(id, "google", "data" to data, "sig" to sig, "pt" to apple("subject-A", localNonce("lbp2", id))) },
            Try("a changed Apple proof", "proof_invalid", "apple") { id, _ -> reply(id, "apple", "jws" to appleJws.dropLast(6) + "AAAAAA", "pt" to apple("apple-subject", localNonce("lbp2", id))) },
        )
        for (t in tries) {
            val f = form()
            val (id, req) = open(f, t.provider)
            val code = failure { f.accept(t.make(id, localNonce("lbp2", id))) }.code
            assertEquals(t.name, t.code, code)
            assertNull(t.name, f.paidUntil())
            req.close()
        }
    }

    @Test fun paidUntilSeesTheEndOfAPlayPeriod() = blocking {
        val clock = TestClock(now0)
        val f = form(clock)
        val (id, req) = open(f)
        f.accept(reply(id, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", localNonce("lbp2", id))))
        assertNotNull(f.paidUntil())
        clock.t = now0.plus(Duration.ofDays(31))
        assertNull(f.paidUntil())
        req.close()
    }

    // ---- 1.43: accounts outside billing (freeAccounts: SHA-256 hex of provider:subject), checked against this device's own kept sign-in only ----

    private fun hex(account: String) = java.security.MessageDigest.getInstance("SHA-256").digest(account.toByteArray()).joinToString("") { "%02x".format(it) }

    @Test fun aListedKeptSignInIsFreeWithNoPurchaseAndNoReply() = blocking {
        val f = form(free = listOf(hex("google:subject-A").uppercase())) // compared case-insensitively
        assertNull(f.paidUntil()) // nothing kept yet
        f.signInLocal("google")
        val p = f.paidUntil()
        assertNotNull("a listed kept sign-in answers free", p)
        assertEquals("free", p!!.store); assertEquals("", p.productId); assertNull(p.until)
        f.signOutLocal()
        assertNull(f.paidUntil()) // 1.40: no sign-in kept, no pay
    }

    @Test fun anUnlistedKeptSignInIsNotFree() = blocking {
        val f = form(free = listOf(hex("google:subject-B"), hex("apple:subject-A"), hex("subject-A")))
        f.signInLocal("google")
        assertNull(f.paidUntil())
        assertNull(form().paidUntil()) // an empty list lists nobody
    }

    @Test fun aListedHashWhoseSignInTokenFailsKeepsNothing() = blocking {
        val store = MemoryPassStore()
        val bad = listOf<Pair<String, (String) -> String>>(
            "other_request" to { _ -> google("subject-A", "another-nonce") },
            "request_invalid" to { n -> jwt("https://accounts.google.com", "subject-A", n, now0, "someone-else.apps.googleusercontent.com") },
        )
        for ((code, token) in bad) {
            val f = LocalForm(config(free = listOf(hex("google:subject-A"))), GoogleTokenSource(token), null, store, jwks, loopback, TestClock(now0), pollMs = 20)
            assertEquals(code, failure { f.signInLocal("google") }.code)
            assertNull(store.get())
            assertNull(f.paidUntil())
        }
    }

    // 1.40: no sign-in kept, no pay, whatever paid record remains (1.31: a sign-out always leaves the device signed out).
    @Test fun aPaidRecordWithoutItsSignInPaysNothing() = blocking {
        val store = MemoryPassStore()
        val f = form(store = store)
        val (id, req) = open(f)
        f.accept(reply(id, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", localNonce("lbp2", id))))
        val whole = Json.parseToJsonElement(store.get()!!).jsonObject
        assertNotNull(f.paidUntil())
        store.set(JsonObject(whole - "p" - "sub").toString())
        assertNull(f.paidUntil())
        store.set(JsonObject(whole + ("sub" to kotlinx.serialization.json.JsonPrimitive(""))).toString())
        assertNull(f.paidUntil())
        req.close()
    }

    @Test fun signOutRemovesWhatTheDeviceKeptAndClosesTheRequest() = blocking {
        val store = MemoryPassStore()
        val f = form(store = store)
        val (id, req) = open(f)
        f.accept(reply(id, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", localNonce("lbp2", id))))
        assertNotNull(store.get())
        f.signOutLocal()
        assertNull(store.get())
        assertNull(f.paidUntil())
        // 1.37 as ruled on Anis's reading: with nothing kept, a Google request signs in itself (its token is made for this request).
        val again = f.makeRequest("google")
        val id2 = parseQr(again.qr, { true }).id
        f.accept(reply(id2, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", localNonce("lbp2", id2))))
        assertTrue(store.get()!!.contains("subject-A"))
        again.close()
        req.close()
    }

    // ---- 1.38 (t10f): the repairs of the one audit of 0.20.0 ----

    /** A phone that holds the key: connects, sends the sealed open and reads the hello. */
    private fun keyHolder(qr: LocalQr) = Socket("127.0.0.1", qr.port).apply {
        soTimeout = 5_000
        getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "open", "{\"v\":1}")); flush() }
        LocalFrames.read(getInputStream(), qr.key, qr.id, "hello")
    }

    private fun Socket.sendReply(qr: LocalQr, text: String) = getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "reply", text)); flush() }

    // L1: one wall-clock deadline per connection for the open frame, not a per-read timeout.
    @Test fun aSlowDripOnTheOpenFrameLosesItsSlotAtTheDeadline() = blocking {
        val f = form(openMs = 300)
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val paid = async { req.awaitPaid() }
        val drippers = (1..8).map { Socket("127.0.0.1", qr.port).apply { soTimeout = 25 } }
        try {
            drippers.forEach { it.getOutputStream().apply { write(byteArrayOf(0, 0, 16, 0)); flush() } } // a header that declares 4096 bytes
            val held = drippers.toMutableList()
            val end = System.nanoTime() + 3_000_000_000L
            while (held.isNotEmpty() && System.nanoTime() < end) { // a byte from each about every 200 ms, never a silent 300 ms
                held.removeAll { s ->
                    try { s.getOutputStream().apply { write(1); flush() }; s.getInputStream().read() == -1 } catch (_: SocketTimeoutException) { false } catch (_: IOException) { true }
                }
            }
            assertTrue("${held.size} slots still held", held.isEmpty())
            assertEquals(LocalAnswered.Taken, phone().answer(qr, "subject-A", { true }) { n, _ -> playReply(n) })
            assertEquals("monthly", paid.await().productId)
        } finally { drippers.forEach { it.close() }; req.close() }
    }

    /** A JWKS fetch that, once armed, holds the next caller until released: the window of L3 made deterministic. */
    private class HeldJwks(private val inner: JwksFetcher) : JwksFetcher {
        private val release = CountDownLatch(1)
        private val armed = AtomicReference<CountDownLatch?>()
        val entered = CountDownLatch(1)
        fun arm() = armed.set(release)
        fun releaseIt() = release.countDown()
        override fun keys(provider: String): List<Jwk> {
            if (armed.getAndSet(null) != null) { entered.countDown(); release.await(10, TimeUnit.SECONDS) }
            return inner.keys(provider)
        }
    }

    /** Runs accept of a good reply on its own thread, holds it inside its key fetch, runs [during], lets it go and answers its outcome. */
    private suspend fun acceptHeldWhile(store: PassStore, who: Array<String>, during: suspend (LocalForm) -> Unit): Result<LocalPaid> {
        val held = HeldJwks(jwks)
        val f = LocalForm(config(), GoogleTokenSource { n -> google(who[0], n) }, null, store, held, loopback, TestClock(now0), pollMs = 20)
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val id = readQr(req).id
        val text = reply(id, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", localNonce("lbp2", id)))
        held.arm()
        var result: Result<LocalPaid>? = null
        val t = Thread { result = runCatching { f.accept(text) } }.apply { start() }
        assertTrue(held.entered.await(5, TimeUnit.SECONDS))
        try { during(f) } finally { held.releaseIt(); t.join(10_000) }
        req.close()
        return result!!
    }

    // L3: a reply that arrives after a sign-out is discarded and never written.
    @Test fun aReplyInFlightWhenTheDeviceSignsOutIsNeverWritten() = blocking {
        val store = MemoryPassStore()
        val r = acceptHeldWhile(store, arrayOf("subject-A")) { it.signOutLocal() }
        assertNull(store.get())
        assertEquals("request_gone", (r.exceptionOrNull() as? LoginBillingException)?.code)
    }

    // L3: the same for a sign-in of another subject, whose record stays.
    @Test fun aReplyInFlightWhenAnotherSubjectSignsInIsNeverWritten() = blocking {
        val store = MemoryPassStore()
        val who = arrayOf("subject-A")
        val form = AtomicReference<LocalForm>()
        val r = acceptHeldWhile(store, who) { f -> form.set(f); who[0] = "subject-B"; f.signInLocal("google") }
        assertTrue(store.get()!!.contains("subject-B"))
        assertFalse(store.get()!!.contains("\"sig\""))
        assertNull(form.get().paidUntil())
        assertEquals("request_gone", (r.exceptionOrNull() as? LoginBillingException)?.code)
    }

    // Uniform rule (1.38): a reply that opens under the key but does not parse, or names another request, is dropped; the listener waits on.
    @Test fun aReplyThatDoesNotParseOrNamesAnotherRequestIsDroppedAndTheListenerWaitsOn() = blocking {
        val f = form()
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val paid = async { req.awaitPaid() }
        for (bad in listOf("nope", "[]", """{"v":1,"id":"AAAAAAAAAAAAAAAAAAAAAA","s":"none"}""")) {
            keyHolder(qr).use { s -> s.sendReply(qr, bad); assertEquals(-1, s.getInputStream().read()) }
            assertFalse(bad, paid.isCompleted)
        }
        assertEquals(LocalAnswered.Taken, phone().answer(qr, "subject-A", { true }) { n, _ -> playReply(n) })
        assertEquals("monthly", paid.await().productId)
    }

    // Uniform rule (1.38), the wanting device: a "none" reply is taken (taken is sent), then the request reports not paid.
    @Test fun aNoneReplyIsTakenAndTheRequestReportsNotPaid() = blocking {
        val f = form()
        val req = f.makeRequest("apple")
        val qr = readQr(req)
        val paid = async { runCatching { req.awaitPaid() } }
        keyHolder(qr).use { s ->
            s.sendReply(qr, """{"v":1,"id":"${qr.id}","s":"none"}""")
            assertTrue(LocalFrames.read(s.getInputStream(), qr.key, qr.id, "taken").contains("true"))
        }
        assertEquals("not_paid", (paid.await().exceptionOrNull() as LoginBillingException).code)
    }

    // A wanting device that is not ours: reads the open, says hello (with its Google token t, or without), reads the reply, then sends taken or not.
    private fun fakeWanting(sendTaken: Boolean, helloToken: Boolean = true, qrHash: Boolean = true, helloExtra: String = ""): LocalQr {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val id = Binding.b64u(randomBytes(16)); val key = randomBytes(16)
        val token = google("subject-A", localNonce("lbl2", id))
        Thread {
            runCatching { server.use { sv -> sv.accept().use { s ->
                s.soTimeout = 5_000
                LocalFrames.read(s.getInputStream(), key, id, "open")
                val hello = if (helloToken) "{\"v\":1,\"t\":\"$token\"$helloExtra}" else "{\"v\":1}"
                s.getOutputStream().apply { write(LocalFrames.seal(key, id, "hello", hello)); flush() }
                LocalFrames.read(s.getInputStream(), key, id, "reply")
                if (sendTaken) s.getOutputStream().apply { write(LocalFrames.seal(key, id, "taken", "{\"v\":1,\"taken\":true}")); flush() }
            } } }
        }.apply { isDaemon = true; start() }
        val hash = if (qrHash) Binding.b64u(java.security.MessageDigest.getInstance("SHA-256").digest(token.toByteArray())) else null
        return parseQr(makeQr(id, key, listOf("127.0.0.1"), server.localPort, hash)) { true }
    }

    // Uniform rule (1.38), the phone: it reads taken for a "none" reply too.
    @Test fun thePhoneWaitsForTakenAfterANoneReplyToo() = blocking {
        assertEquals(LocalAnswered.NoPurchase, phone().answer(fakeWanting(sendTaken = true), "subject-A", { true }) { _, _ -> PhoneReply("none") })
        assertEquals("device_refused", failure { phone().answer(fakeWanting(sendTaken = false), "subject-A", { true }) { _, _ -> PhoneReply("none") } }.code)
    }

    // Note: a Play period of fewer than one day is a configuration mistake, seen when the config is made.
    @Test fun googleDaysBelowOneIsRefusedWhenTheConfigIsMade() {
        for (d in listOf(0L, -1L)) assertThrows(IllegalArgumentException::class.java) { LocalConfig(listOf(aud), googleDays = d) }
        assertEquals(1L, LocalConfig(listOf(aud), googleDays = 1).googleDays)
    }

    // Note: a kept record that does not read (here an iat no Instant holds) is no pass, never a crash.
    @Test fun aMalformedKeptRecordIsNoPassNotACrash() {
        val store = MemoryPassStore()
        store.set(kotlinx.serialization.json.buildJsonObject {
            put("p", "google"); put("sub", "subject-A"); put("s", "google"); put("data", playOk.p("data")); put("sig", playOk.p("sig")); put("iat", Long.MAX_VALUE)
        }.toString())
        assertNull(form(store = store).paidUntil())
    }

    // Note: the path is anchored only under the root the chain carries as x5c[2], not under any configured root.
    @Test fun theAppleChainIsAnchoredOnlyUnderTheRootItCarries() {
        val testRoot = cases["apple"]!!.jsonObject["testRoot"]!!.jsonPrimitive.content
        val parts = appleJws.split('.')
        fun json(s: String) = Json.parseToJsonElement(String(Base64.getUrlDecoder().decode(s))).jsonObject
        val chain = json(parts[0])["x5c"]!!.jsonArray.map { Base64.getDecoder().decode(it.jsonPrimitive.content) }
        val at = Instant.ofEpochMilli(json(parts[1])["signedDate"]!!.jsonPrimitive.content.toLong())
        assertEquals(3, verifyAppleChain(chain, listOf(APPLE_ROOT_CA_G3_PEM, testRoot), at).size) // control: its own root, with another configured too
        val appleRoot = Base64.getMimeDecoder().decode(APPLE_ROOT_CA_G3_PEM.lines().filter { !it.startsWith("-----") }.joinToString(""))
        // the intermediate is signed by the test root, yet x5c[2] names Apple's: it must not pass under the test root
        assertEquals("proof_invalid", assertThrows(LoginBillingException::class.java) { verifyAppleChain(chain.take(2) + appleRoot, listOf(APPLE_ROOT_CA_G3_PEM, testRoot), at) }.code)
    }

    // ---- 1.44 (t10v): the repairs of the diagram reading of 0.20.4 ----

    // F1: a loop that ends on an accept error is an exit; the last one ends the request, so awaitPaid never needs the product's close().
    @Test fun aRequestWhoseEveryLoopEndedOnAnAcceptErrorExpires() = blocking {
        val l = LocalListener.open(Binding.b64u(randomBytes(16)), randomBytes(16), loopback, pollMs = 20)
        try {
            l.serve("{}") { }
            l.sockets.forEach { it.close() } // accept now throws a SocketException, not a timeout
            val e = runCatching { withTimeout(3_000) { l.await() } }.exceptionOrNull()
            assertEquals("await ended with $e", "request_expired", (e as? LoginBillingException)?.code)
        } finally { l.close() }
    }

    // F2: the check and the write are one step: an accept that ends after the 10 minutes writes nothing. pollMs is long, so only settle can see the expiry.
    @Test fun aReplyThatIsCheckedAfterTheTenMinutesWritesNothing() = blocking {
        val clock = TestClock(now0)
        val store = MemoryPassStore()
        val held = HeldJwks(jwks)
        val f = LocalForm(config(), GoogleTokenSource { n -> google("subject-A", n, clock.instant()) }, null, store, held, loopback, clock, pollMs = 60_000)
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        try {
            val paid = async { runCatching { req.awaitPaid() } }
            held.arm()
            keyHolder(qr).use { s ->
                s.sendReply(qr, reply(qr.id, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", localNonce("lbp2", qr.id))))
                assertTrue(held.entered.await(5, TimeUnit.SECONDS))
                clock.t = now0.plus(Duration.ofMinutes(10)) // the reply is being checked when the request ends
                held.releaseIt()
                assertEquals("request_expired", (paid.await().exceptionOrNull() as? LoginBillingException)?.code)
            }
            assertNull(f.paidUntil())
            assertFalse(store.get()!!.contains("\"sig\""))
        } finally { req.close() }
    }

    // F5: an open or a reply that is not v 1 (or a reply with no string s) is dropped; the request stays open and a good reply is still taken.
    @Test fun anOpenOrAReplyThatIsNotV1WithAStringSIsDroppedAndTheRequestStaysOpen() = blocking {
        val f = form()
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val paid = async { runCatching { req.awaitPaid() } }
        for (bad in listOf("nope", """{"v":2}""", """{"id":"x"}""", """{"v":"1"}""")) {
            Socket("127.0.0.1", qr.port).use { s -> // no hello comes
                s.soTimeout = 5_000
                s.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "open", bad)); flush() }
                assertEquals(bad, -1, s.getInputStream().read())
            }
        }
        for (bad in listOf("""{"v":1,"id":"${qr.id}"}""", """{"v":1,"id":"${qr.id}","s":1}""", """{"v":2,"id":"${qr.id}","s":"none"}""", """{"id":"${qr.id}","s":"none"}""", """{"v":"1","id":"${qr.id}","s":"none"}""")) {
            keyHolder(qr).use { s -> s.sendReply(qr, bad); assertEquals(bad, -1, s.getInputStream().read()) }
        }
        assertEquals(LocalAnswered.Taken, phone().answer(qr, "subject-A", { true }) { n, _ -> playReply(n) })
        assertEquals("monthly", paid.await().getOrThrow().productId)
    }

    // F6: the sheet comes after the bind and before the 10 minutes; a sign-out during it ends the request.
    @Test fun aSignOutWhileTheSheetIsOpenEndsTheRequestAndRegistersNothing() = blocking {
        lateinit var f: LocalForm
        f = LocalForm(config(), GoogleTokenSource { n -> f.signOutLocal(); google("subject-A", n) }, null, MemoryPassStore(), jwks, loopback, TestClock(now0), pollMs = 20)
        assertEquals("request_gone", failure { f.makeRequest("google") }.code)
        assertEquals("request_gone", failure { f.accept("""{"v":1,"id":"AAAAAAAAAAAAAAAAAAAAAA","s":"none"}""") }.code) // nothing is registered
    }

    @Test fun theTenMinutesStartAfterTheSheet() = blocking {
        val clock = TestClock(now0)
        val f = LocalForm(config(), GoogleTokenSource { n -> clock.t = clock.t.plus(Duration.ofMinutes(5)); google("subject-A", n, clock.instant()) }, null, MemoryPassStore(), jwks, loopback, clock, pollMs = 20)
        val req = f.makeRequest("google")
        try { assertEquals(now0.plus(Duration.ofMinutes(15)), req.expiresAt) } finally { req.close() }
    }

    // F7: one code per step: a missing proof field is proof_invalid.
    @Test fun aMissingProofFieldIsProofInvalid() = blocking {
        val data = playOk.p("data"); val sig = playOk.p("sig")
        val tries = listOf(
            Triple("no pt", "google", { id: String -> reply(id, "google", "data" to data, "sig" to sig) }),
            Triple("no data", "google", { id: String -> reply(id, "google", "sig" to sig, "pt" to google("subject-A", localNonce("lbp2", id))) }),
            Triple("no sig", "google", { id: String -> reply(id, "google", "data" to data, "pt" to google("subject-A", localNonce("lbp2", id))) }),
            Triple("no pt (Apple)", "apple", { id: String -> reply(id, "apple", "jws" to appleJws) }),
            Triple("no jws", "apple", { id: String -> reply(id, "apple", "pt" to apple("apple-subject", localNonce("lbp2", id))) }),
        )
        for ((name, provider, make) in tries) {
            val f = form()
            val (id, req) = open(f, provider)
            assertEquals(name, "proof_invalid", failure { f.accept(make(id)) }.code)
            req.close()
        }
    }

    // F7: once connected, a peer that closes after reading the open is connection_closed, not the next address or sealed_invalid.
    @Test fun aWantingDeviceThatClosesAfterTheOpenIsConnectionClosed() = blocking {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val id = Binding.b64u(randomBytes(16)); val key = randomBytes(16)
        Thread { server.use { sv -> sv.accept().use { s -> s.soTimeout = 5_000; LocalFrames.read(s.getInputStream(), key, id, "open") } } }.apply { isDaemon = true; start() }
        val qr = parseQr(makeQr(id, key, listOf("127.0.0.1"), server.localPort, null)) { true }
        assertEquals("connection_closed", failure { phone().answer(qr, null, { true }) { _, _ -> PhoneReply("none") } }.code)
    }

    // ---- 1.47: keyholes in the QR exchange (docs/keyholes.md, section 10 additions) ----

    private val appId = "dev.example.app.keys"
    private fun jca() = Keyholes.newSoftwareKey().let { (priv, pub) -> JcaDeviceKey(priv, pub) }
    private fun kh(role: String, key: DeviceKey?) = LocalKeyholes(appId, role, { key })

    @Test fun aWantingDevicesHelloCarriesItsKeyAndRoleOnlyWithKeyholesAndAKey() = blocking {
        val key = jca()
        suspend fun helloOf(f: LocalForm): JsonObject {
            f.signInLocal("google")
            val req = f.makeRequest("google")
            val qr = readQr(req)
            try {
                Socket("127.0.0.1", qr.port).use { sock ->
                    sock.soTimeout = 5_000
                    sock.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "open", "{\"v\":1}")); flush() }
                    return Json.parseToJsonElement(LocalFrames.read(sock.getInputStream(), qr.key, qr.id, "hello")).jsonObject
                }
            } finally { req.close() }
        }
        val h = helloOf(form(keyholes = kh("child", key)))
        assertEquals(key.pub(), h.p("k")); assertEquals("child", h.p("r")); assertNotNull(h["t"])
        assertEquals("parent", helloOf(form(keyholes = kh("parent", key))).p("r"))
        for (f in listOf(form(), form(keyholes = kh("child", null)))) helloOf(f).let { assertNull(it["k"]); assertNull(it["r"]) }
    }

    @Test fun aParentPhonesAddReachesTheWantingDeviceWithItsPaidResult() = blocking {
        val childKey = jca(); val parentKey = jca()
        val f = form(keyholes = kh("child", childKey))
        val req = f.makeRequest("google")
        assertNull(req.add)
        val paid = async { req.awaitPaid() }
        assertEquals(LocalAnswered.Taken, phone(keyholes = kh("parent", parentKey)).answer(readQr(req), "subject-A", { true }) { n, _ -> playReply(n) })
        assertEquals("monthly", paid.await().productId)
        val add = req.add!!
        assertTrue(Keyholes.verifyAdd(appId, add))
        assertEquals(childKey.pub(), add.key); assertEquals("child", add.role); assertEquals(parentKey.pub(), add.signer); assertEquals(now0.toEpochMilli(), add.issued)
    }

    @Test fun aNoneReplyCarriesTheAddAndItIsReadableWhenTheRequestEndsNotPaid() = blocking {
        val childKey = jca(); val parentKey = jca()
        val req = form(keyholes = kh("child", childKey)).makeRequest("google")
        val paid = async { runCatching { req.awaitPaid() } }
        assertEquals(LocalAnswered.NoPurchase, phone(keyholes = kh("parent", parentKey)).answer(readQr(req), "subject-A", { true }) { _, _ -> PhoneReply("none") })
        assertEquals("not_paid", (paid.await().exceptionOrNull() as LoginBillingException).code)
        val add = req.add!!
        assertTrue(Keyholes.verifyAdd(appId, add)); assertEquals(childKey.pub(), add.key); assertEquals(parentKey.pub(), add.signer)
    }

    @Test fun aPhoneThatIsNotAParentWithAKeyAddsNothing() = blocking {
        val childKey = jca()
        for (p in listOf(phone(), phone(keyholes = kh("child", jca())), phone(keyholes = kh("parent", null)))) {
            val req = form(keyholes = kh("child", childKey)).makeRequest("google")
            val paid = async { req.awaitPaid() }
            assertEquals(LocalAnswered.Taken, p.answer(readQr(req), "subject-A", { true }) { n, _ -> playReply(n) })
            paid.await()
            assertNull(req.add)
        }
    }

    @Test fun aWantingDeviceWithoutKeyholesSendsNoKAndGetsNoAdd() = blocking {
        val req = form().makeRequest("google")
        val paid = async { req.awaitPaid() }
        assertEquals(LocalAnswered.Taken, phone(keyholes = kh("parent", jca())).answer(readQr(req), "subject-A", { true }) { n, _ -> playReply(n) })
        paid.await()
        assertNull(req.add) // no hello k: the phone signed nothing
    }

    // The add of another key, or of another role, or a bad signature, is ignored: the paid result stands.
    @Test fun aReplyAddThatDoesNotNameThisDevicesKeyAndRoleIsIgnored() = blocking {
        val childKey = jca(); val parentKey = jca(); val other = jca()
        fun addJson(a: Add) = Json.encodeToString(Add.serializer(), a)
        val good = Keyholes.signAdd(appId, parentKey, childKey.pub(), "child", now0.toEpochMilli())
        val bad = mapOf(
            "another key" to Keyholes.signAdd(appId, parentKey, other.pub(), "child", now0.toEpochMilli()),
            "another role" to Keyholes.signAdd(appId, parentKey, childKey.pub(), "parent", now0.toEpochMilli()),
            "a changed time" to good.copy(issued = good.issued + 1),
            "another app id" to Keyholes.signAdd("other.app", parentKey, childKey.pub(), "child", now0.toEpochMilli()),
        )
        for ((name, a) in bad + ("good" to good)) {
            val req = form(keyholes = kh("child", childKey)).makeRequest("google")
            val qr = readQr(req)
            val paid = async { req.awaitPaid() }
            keyHolder(qr).use { s ->
                val r = reply(qr.id, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", localNonce("lbp2", qr.id)))
                s.sendReply(qr, r.dropLast(1) + ",\"add\":${addJson(a)}}")
                assertTrue(LocalFrames.read(s.getInputStream(), qr.key, qr.id, "taken").contains("true"))
            }
            assertEquals(name, "monthly", paid.await().productId)
            if (name == "good") assertEquals(good, req.add) else assertNull(name, req.add)
        }
    }

    @Test fun anAddOfAnotherKeyOnANoneReplyIsIgnoredToo() = blocking {
        val childKey = jca(); val parentKey = jca()
        val req = form(keyholes = kh("child", childKey)).makeRequest("google")
        val qr = readQr(req)
        val paid = async { runCatching { req.awaitPaid() } }
        keyHolder(qr).use { s ->
            val a = Keyholes.signAdd(appId, parentKey, jca().pub(), "child", now0.toEpochMilli())
            s.sendReply(qr, """{"v":1,"id":"${qr.id}","s":"none","add":${Json.encodeToString(Add.serializer(), a)}}""")
            assertTrue(LocalFrames.read(s.getInputStream(), qr.key, qr.id, "taken").contains("true"))
        }
        assertEquals("not_paid", (paid.await().exceptionOrNull() as LoginBillingException).code)
        assertNull(req.add)
    }

    @Test fun aHelloKThatIsNotAPointIsRequestInvalidForASigningPhone() = blocking {
        val parent = phone(keyholes = kh("parent", jca()))
        // 1.47: 65 bytes with 0x04 that are not on P-256 (x = 1, y = 1) are no point either, as on the apple part.
        val offCurve = Binding.b64u(ByteArray(65).also { it[0] = 4; it[32] = 1; it[64] = 1 })
        for (extra in listOf(",\"k\":\"$offCurve\",\"r\":\"child\"", ",\"k\":\"AAAA\",\"r\":\"child\"", ",\"k\":\"${jca().pub().dropLast(1)}\",\"r\":\"child\"", ",\"k\":\"${jca().pub()}\",\"r\":\"admin\"", ",\"k\":\"${jca().pub()}\"")) {
            assertEquals(extra, "request_invalid", failure { parent.answer(fakeWanting(sendTaken = true, helloExtra = extra), "subject-A", { true }) { _, _ -> error("not asked") } }.code)
        }
        // A phone that would sign nothing does not read k at all.
        assertEquals(LocalAnswered.NoPurchase, phone().answer(fakeWanting(sendTaken = true, helloExtra = ",\"k\":\"AAAA\""), "subject-A", { true }) { _, _ -> PhoneReply("none") })
    }

    @Test fun anAddKeepsTheReplyInsideTheFrameLimit() {
        val a = Keyholes.signAdd(appId, jca(), jca().pub(), "child", now0.toEpochMilli())
        val reply = """{"v":1,"id":"${Binding.b64u(randomBytes(16))}","s":"google","data":"${"d".repeat(4000)}","sig":"${"s".repeat(400)}","pt":"${"t".repeat(2000)}","add":${Json.encodeToString(Add.serializer(), a)}}"""
        assertTrue(reply.length < LocalFrames.MAX_FRAME - 28)
        LocalFrames.seal(randomBytes(16), "id", "reply", reply)
    }
}
