package dev.kitepon.loginbilling.core

import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.Socket
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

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

    private fun config(days: Long = 31) = LocalConfig(
        audiences = listOf(aud, "dev.example.app"),
        apple = AppleRules(strings(appleCfg, "bundleIds"), strings(appleCfg, "products"), false, listOf(cases["apple"]!!.jsonObject["testRoot"]!!.jsonPrimitive.content)),
        play = PlayRules(playCfg["packageName"]!!.jsonPrimitive.content, strings(playCfg, "products"), playCfg["publicKey"]!!.jsonPrimitive.content),
        googleDays = days,
    )

    private fun form(clock: Clock = TestClock(now0), addresses: AddressSource = loopback, store: PassStore = MemoryPassStore(), subject: String = "subject-A", days: Long = 31, openMs: Int = 5_000) =
        LocalForm(config(days), GoogleTokenSource { nonce -> google(subject, nonce, clock.instant()) }, store, jwks, addresses, clock, pollMs = 20, openMs = openMs)

    private fun phone(clock: Clock = TestClock(now0)) = LocalPhone(listOf(aud, "dev.example.app"), jwks, clock, LocalConnector(connectTimeoutMs = 2_000, readTimeoutMs = 5_000))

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

    @Test fun goodPathAppleFromAnIphoneToANonAppleDevice() = blocking {
        val f = form()
        val req = f.makeRequest("apple")
        val qr = readQr(req)
        assertNull(qr.hash)
        val paid = async { req.awaitPaid() }
        val answered = phone().answer(qr, null, { true }) { nonce, hadToken ->
            assertFalse(hadToken)
            PhoneReply("apple", jws = appleJws, at = apple("apple-subject", nonce))
        }
        assertEquals(LocalAnswered.Taken, answered)
        val p = paid.await()
        assertEquals("monthly", p.productId)
        assertEquals("apple", p.store)
        assertEquals(1797552000000, p.until!!.toEpochMilli())
        assertEquals("monthly", f.paidUntil()!!.productId)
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
        val f = LocalForm(config(), GoogleTokenSource { asked = true; "x" }, MemoryPassStore(), jwks, AddressSource { emptyList() }, TestClock(now0))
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

    @Test fun anIphoneWithNoPurchaseSendsNoneAndTheRequestEndsNotPaid() = blocking {
        val f = form()
        val req = f.makeRequest("apple")
        val qr = readQr(req)
        val paid = async { runCatching { req.awaitPaid() } }
        assertEquals(LocalAnswered.NoPurchase, phone().answer(qr, null, { true }) { _, _ -> PhoneReply("none") })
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
            Try("no pt with a hello token", "request_invalid", "google") { id, _ -> reply(id, "google", "data" to data, "sig" to sig) },
            Try("the wanting device's own token as pt", "other_request", "google") { id, _ -> reply(id, "google", "data" to data, "sig" to sig, "pt" to google("subject-A", localNonce("lbl2", id))) },
            Try("a changed proof", "proof_invalid", "google") { id, _ -> reply(id, "google", "data" to data.replace("monthly", "unlock"), "sig" to sig, "pt" to google("subject-A", localNonce("lbp2", id))) },
            Try("another app", "not_this_app", "google") { id, _ -> reply(id, "google", "data" to playOther.p("data"), "sig" to playOther.p("sig"), "pt" to google("subject-A", localNonce("lbp2", id))) },
            Try("no purchase", "not_paid", "google") { id, _ -> reply(id, "none") },
            Try("an unknown store", "request_invalid", "google") { id, _ -> reply(id, "samsung") },
            Try("a Play proof to a request with no hello token", "request_invalid", "apple") { id, _ -> reply(id, "google", "data" to data, "sig" to sig, "at" to apple("apple-subject", localNonce("lbp2", id))) },
            Try("an iPhone's reply with no at", "request_invalid", "apple") { id, _ -> reply(id, "apple", "jws" to appleJws) },
            Try("an at of another request", "other_request", "apple") { id, _ -> reply(id, "apple", "jws" to appleJws, "at" to apple("apple-subject", localNonce("lbl2", id))) },
            Try("an at with Google's issuer", "request_invalid", "apple") { id, _ -> reply(id, "apple", "jws" to appleJws, "at" to google("s", localNonce("lbp2", id))) },
            Try("a changed Apple proof", "proof_invalid", "apple") { id, _ -> reply(id, "apple", "jws" to appleJws.dropLast(6) + "AAAAAA", "at" to apple("apple-subject", localNonce("lbp2", id))) },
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

    @Test fun anEndedPlayPeriodIsRefusedAndPaidUntilSeesTheEnd() = blocking {
        val clock = TestClock(now0)
        val f = form(clock)
        val (id, req) = open(f)
        f.accept(reply(id, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", localNonce("lbp2", id))))
        assertNotNull(f.paidUntil())
        clock.t = now0.plus(Duration.ofDays(31))
        assertNull(f.paidUntil())
        // a product whose days are over by the time its pt is checked
        val g = form(clock, days = 0)
        val (id2, _) = open(g)
        assertEquals("ended", failure { g.accept(reply(id2, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", localNonce("lbp2", id2), clock.instant()))) }.code)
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
}
