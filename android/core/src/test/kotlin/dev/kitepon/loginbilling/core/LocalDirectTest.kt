package dev.kitepon.loginbilling.core

import kotlinx.coroutines.asCoroutineDispatcher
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
import org.junit.Assert.assertNotEquals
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
import java.util.concurrent.atomic.AtomicBoolean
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
        appleWeb = AppleWeb("dev.example.app", "https://login-billing.example/apple-return"),
    )

    private fun form(clock: Clock = TestClock(now0), addresses: AddressSource = loopback, store: PassStore = MemoryPassStore(), subject: String = "subject-A", days: Long = 31, openMs: Int = 5_000, free: List<String> = emptyList(), appleSubject: String = "apple-subject", keyholes: LocalKeyholes? = null, cfg: LocalConfig? = null) =
        LocalForm(cfg ?: config(days, free), GoogleTokenSource { nonce -> google(subject, nonce, clock.instant()) }, AppleTokenSource { nonce -> apple(appleSubject, nonce, clock.instant()) }, store, jwks, addresses, clock, pollMs = 20, openMs = openMs, keyholes = keyholes)

    private fun phone(clock: Clock = TestClock(now0), keyholes: LocalKeyholes? = null) = LocalPhone(listOf(aud, "dev.example.app"), jwks, clock, LocalConnector(connectTimeoutMs = 2_000, readTimeoutMs = 5_000), keyholes)

    // The QR as the phone reads it; 127.0.0.1 passes only here, through the test's own address rule.
    private fun own(sub: String?): () -> Pair<String, String>? = { sub?.let { "google" to it } }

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
        var ptNeeded = true
        val answered = phone().answer(qr, own("subject-A"), { true }) { nonce, needed -> ptNeeded = needed; playReply(nonce) }
        assertEquals(LocalAnswered.Taken, answered)
        assertFalse("no add: a paid reply carries its pt as before, and nothing more is asked for", ptNeeded)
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
        try { assertEquals("other_account", failure { phone().answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) } }.code) } finally { req.close() }
    }

    // Apple wanting device whose token is for [servicesId] (the Services ID for a web child, a bundle id for a native one); the phone knows all three audiences.
    private fun appleChild(servicesId: String, appleSub: String = "apple-subject"): LocalForm {
        val c = LocalConfig(listOf(aud, "dev.example.app", "dev.example.ios"), appleWeb = AppleWeb(servicesId, "https://login-billing.example/apple-return"))
        return LocalForm(c, GoogleTokenSource { n -> google("subject-A", n) }, AppleTokenSource { n -> jwt("https://appleid.apple.com", appleSub, n, now0, servicesId) }, MemoryPassStore(), jwks, loopback, TestClock(now0), pollMs = 20)
    }
    private fun anyPhone() = LocalPhone(listOf(aud, "dev.example.app", "dev.example.ios"), jwks, TestClock(now0), LocalConnector(connectTimeoutMs = 2_000, readTimeoutMs = 5_000))
    private suspend fun appleAnswer(servicesId: String, childSub: String = "apple-subject", own: () -> Pair<String, String>?): String? {
        val req = appleChild(servicesId, childSub).makeRequest("apple")
        try {
            val qr = readQr(req)
            return runCatching { anyPhone().answer(qr, own, { true }) { n, _ -> PhoneReply("none", pt = jwt("https://appleid.apple.com", "apple-subject", n, now0, servicesId)) } }.exceptionOrNull()?.let { (it as LoginBillingException).code }
        } finally { req.close() }
    }

    // Defect 0.31.2 (contract 1.75, no spec change): a phone signed in with Apple answers an Apple child of the same account, web (Services ID) or native (bundle id).
    @Test fun anApplePhoneAnswersTheSameAppleAccountWebOrNative() = blocking {
        assertNull(appleAnswer("dev.example.app") { "apple" to "apple-subject" })
        assertNull(appleAnswer("dev.example.ios") { "apple" to "apple-subject" })
    }

    @Test fun anApplePhoneRefusesAnotherAppleSubjectAndAGooglePhoneRefusesAnAppleChild() = blocking {
        assertEquals("other_account", appleAnswer("dev.example.ios") { "apple" to "apple-other" })
        assertEquals("other_account", appleAnswer("dev.example.app") { "google" to "apple-subject" })
    }

    @Test fun aPhoneWithNoSignInAnsweringAnAppleChildIsSigninRequired() = blocking {
        assertEquals("signin_required", appleAnswer("dev.example.ios") { null })
    }

    // 1.46: without an Apple token source the Apple choices are provider_unsupported, as before.
    @Test fun appleWithoutATokenSourceIsProviderUnsupported() = blocking {
        val f = LocalForm(config(), GoogleTokenSource { n -> google("subject-A", n) }, null, MemoryPassStore(), jwks, loopback, TestClock(now0), pollMs = 20)
        assertEquals("provider_unsupported", failure { f.signInLocal("apple") }.code)
        assertEquals("provider_unsupported", failure { f.makeRequest("apple") }.code)
        assertEquals("provider_unsupported", failure { f.signInLocal("samsung") }.code)
        assertEquals("provider_unsupported", failure { f.makeRequest("samsung") }.code)
    }

    @Test fun googleWithoutATokenSourceIsProviderUnsupported() = blocking {
        val f = LocalForm(config(), null, null, MemoryPassStore(), jwks, loopback, TestClock(now0), pollMs = 20)
        assertEquals("provider_unsupported", failure { f.signInLocal("google") }.code)
        assertEquals("provider_unsupported", failure { f.makeRequest("google") }.code)
    }

    // 1.46: signInLocal("apple") keeps apple and the subject; the same account again keeps what was paid for, another ends the open request.
    // 1.52 (0.22.3): "start here" on a device in no entry: the request's own sign-in is kept with no second sheet, and the request ends
    @Test fun keepSignInKeepsTheRequestsSignInWithNoSecondIdentityCall() = blocking {
        var sheets = 0
        val f = LocalForm(config(), GoogleTokenSource { n -> sheets++; google("subject-A", n) }, store = MemoryPassStore(), jwks = jwks, addresses = loopback, clock = TestClock(now0), pollMs = 20)
        val req = f.makeRequest("google")
        val waiting = async { runCatching { req.awaitPaid() } }
        assertNull(f.keptSignIn())
        req.keepSignIn()
        assertEquals(1, sheets)
        assertEquals("google", f.keptSignIn()!!.provider)
        assertEquals("request_gone", (waiting.await().exceptionOrNull() as LoginBillingException).code)
        assertEquals("request_gone", (runCatching { req.keepSignIn() }.exceptionOrNull() as LoginBillingException).code)
        // the same account again keeps what it was paid for: only another account replaces the kept record
        val again = f.makeRequest("google")
        again.keepSignIn()
        assertEquals(2, sheets)
        assertEquals("google", f.keptSignIn()!!.provider)
    }

    @Test fun theKeptSignInIsReadableAsProviderAndAccountHashNeverTheSubject() = blocking {
        // 1.48 11.10: a product shows "signed in" and gets the hash freeAccounts is configured with
        val store = MemoryPassStore()
        val f = LocalForm(config(), GoogleTokenSource { n -> google("subject-A", n) }, AppleTokenSource { n -> apple("apple-A", n) }, store, jwks, loopback, TestClock(now0), pollMs = 20)
        assertNull(f.keptSignIn())
        f.signInLocal("google")
        val hex = java.security.MessageDigest.getInstance("SHA-256").digest("google:subject-A".toByteArray()).joinToString("") { "%02x".format(it) }
        assertEquals(LocalSignIn("google", hex), f.keptSignIn())
        assertFalse(f.keptSignIn().toString().contains("subject-A"))
        f.signInLocal("apple")
        assertEquals("apple", f.keptSignIn()!!.provider)
        f.signOutLocal()
        assertNull(f.keptSignIn())
    }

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
            assertEquals("hello token $token, QR hash $hash", "request_invalid", failure { phone().answer(qr, own("subject-A"), { true }) { _, _ -> error("not asked") } }.code)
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
        assertEquals(LocalAnswered.Taken, phone().answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) })
        assertEquals("monthly", paid.await().productId)
    }

    @Test fun aSecondReplyIsRefused() = blocking {
        val f = form()
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val paid = async { req.awaitPaid() }
        val first = phone().answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) }
        paid.await()
        assertEquals(LocalAnswered.Taken, first)
        assertEquals("unreachable_same_wifi", refusal("unreachable_same_wifi") { phone().answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) } })
        assertEquals("request_gone", refusal("request_gone") { f.accept("""{"v":1,"id":"${qr.id}","s":"none"}""") })
    }

    /** The listener closes just after the first reply is taken, so a second attempt in that instant can still meet it: wait (up to 2 s) for the refusal that follows the close. */
    private suspend fun refusal(expected: String, block: suspend () -> Unit): String {
        var code = ""
        repeat(100) {
            code = try { block(); "none" } catch (e: LoginBillingException) { e.code }
            if (code == expected) return code
            kotlinx.coroutines.delay(20)
        }
        return code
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
            assertEquals(LocalAnswered.Taken, phone().answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) })
            assertEquals("monthly", paid.await().productId)
        } finally { held.forEach { it.close() }; req.close() }
    }

    @Test fun thePhoneRefusesAnotherAccountAndAHelloThatDoesNotMatchTheQr() = blocking {
        val f = form()
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        assertEquals("other_account", failure { phone().answer(qr, own("subject-B"), { true }) { n, _ -> playReply(n) } }.code)
        assertEquals("signin_required", failure { phone().answer(qr, own(null), { true }) { n, _ -> playReply(n) } }.code)
        // a QR whose hash is not the hello's token's
        val wrongHash = LocalQr(qr.id, qr.key, qr.addresses, qr.port, Binding.b64u(ByteArray(32)))
        assertEquals("request_invalid", failure { phone().answer(wrongHash, own("subject-A"), { true }) { n, _ -> playReply(n) } }.code)
        // declined on the phone: nothing is sent and the listener waits on
        assertEquals(LocalAnswered.Declined, phone().answer(qr, own("subject-A"), { false }) { _, _ -> error("not asked") })
        val paid = async { req.awaitPaid() }
        assertEquals(LocalAnswered.Taken, phone().answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) })
        paid.await()
    }

    @Test fun aPhoneWithNoPurchaseSendsNoneAndTheRequestEndsNotPaid() = blocking {
        val f = form()
        f.signInLocal("google")
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val paid = async { runCatching { req.awaitPaid() } }
        assertEquals(LocalAnswered.NoPurchase, phone().answer(qr, own("subject-A"), { true }) { _, _ -> PhoneReply("none") })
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
            assertEquals(LocalAnswered.Taken, phone().answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) })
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
        assertEquals(LocalAnswered.Taken, phone().answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) })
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
    private fun fakeWanting(
        sendTaken: Boolean, helloToken: Boolean = true, qrHash: Boolean = true, k: String? = null, r: String? = null,
        hashK: String? = k, hashR: String? = r, received: AtomicReference<String?> = AtomicReference(), token: String? = null,
    ): LocalQr {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val id = Binding.b64u(randomBytes(16)); val key = randomBytes(16)
        val t = token ?: google("subject-A", localNonce("lbl2", id))
        val extra = (k?.let { ",\"k\":\"$it\"" } ?: "") + (r?.let { ",\"r\":\"$it\"" } ?: "")
        // 0.31.8: the phone reads the hello and closes, then connects again to send its reply: like the real listener, this one takes the next connection when one ends with no reply.
        Thread {
            runCatching { server.use { sv ->
                while (true) {
                    val answered = sv.accept().use { s ->
                        s.soTimeout = 5_000
                        LocalFrames.read(s.getInputStream(), key, id, "open")
                        val hello = if (helloToken) "{\"v\":1,\"t\":\"$t\"$extra}" else "{\"v\":1}"
                        s.getOutputStream().apply { write(LocalFrames.seal(key, id, "hello", hello)); flush() }
                        val got = try { LocalFrames.read(s.getInputStream(), key, id, "reply") } catch (_: LoginBillingException) { return@use false }
                        received.set(got)
                        if (sendTaken) s.getOutputStream().apply { write(LocalFrames.seal(key, id, "taken", "{\"v\":1,\"taken\":true}")); flush() }
                        true
                    }
                    if (answered) break
                }
            } }
        }.apply { isDaemon = true; start() }
        val hash = if (qrHash) Keyholes.helloHash(t, hashK, hashR) else null
        return parseQr(makeQr(id, key, listOf("127.0.0.1"), server.localPort, hash)) { true }
    }

    // Uniform rule (1.38), the phone: it reads taken for a "none" reply too.
    @Test fun thePhoneWaitsForTakenAfterANoneReplyToo() = blocking {
        assertEquals(LocalAnswered.NoPurchase, phone().answer(fakeWanting(sendTaken = true), own("subject-A"), { true }) { _, _ -> PhoneReply("none") })
        assertEquals("device_refused", failure { phone().answer(fakeWanting(sendTaken = false), own("subject-A"), { true }) { _, _ -> PhoneReply("none") } }.code)
    }

    // 0.31.8 (KITE BINGO F4): the phone's connection that gave the hello is closed before the confirm and the sign-in sheet (Android drops an idle socket while the app is away); the reply goes on a new one.
    @Test fun thePhoneClosesTheHelloConnectionBeforeThePrepareAndRepliesOnANewOne() = blocking {
        val server = ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))
        val id = Binding.b64u(randomBytes(16)); val key = randomBytes(16)
        val tok = google("subject-A", localNonce("lbl2", id))
        val firstClosedBeforeReply = AtomicBoolean(); val connections = java.util.concurrent.atomic.AtomicInteger()
        val replied = AtomicReference<String?>()
        Thread { runCatching { server.use { sv ->
            fun serve(s: Socket) {
                s.soTimeout = 5_000
                LocalFrames.read(s.getInputStream(), key, id, "open")
                s.getOutputStream().apply { write(LocalFrames.seal(key, id, "hello", "{\"v\":1,\"t\":\"$tok\"}")); flush() }
            }
            sv.accept().use { first ->
                connections.incrementAndGet(); serve(first)
                // the phone's person is confirming: this connection must already be closed by the phone
                first.soTimeout = 5_000
                firstClosedBeforeReply.set(first.getInputStream().read() < 0)
            }
            sv.accept().use { second ->
                connections.incrementAndGet(); serve(second)
                replied.set(LocalFrames.read(second.getInputStream(), key, id, "reply"))
                second.getOutputStream().apply { write(LocalFrames.seal(key, id, "taken", "{\"v\":1,\"taken\":true}")); flush() }
            }
        } } }.apply { isDaemon = true; start() }
        val qr = parseQr(makeQr(id, key, listOf("127.0.0.1"), server.localPort, Keyholes.helloHash(tok, null, null))) { true }
        var sawClosed = false
        val answered = phone().answer(qr, own("subject-A"), { true }) { _, _ ->
            repeat(100) { if (firstClosedBeforeReply.get()) return@repeat; Thread.sleep(20) }
            sawClosed = firstClosedBeforeReply.get()
            PhoneReply("none")
        }
        assertEquals(LocalAnswered.NoPurchase, answered)
        assertTrue("the first connection was closed while the reply was being made", sawClosed)
        assertEquals(2, connections.get())
        assertNotNull(replied.get())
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
        assertEquals(LocalAnswered.Taken, phone().answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) })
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
        assertEquals("connection_closed", failure { phone().answer(qr, own(null), { true }) { _, _ -> PhoneReply("none") } }.code)
    }

    // ---- 1.47: keyholes in the QR exchange (docs/keyholes.md, section 10 additions) ----

    private val appId = "dev.example.app.keys"
    // Scaffold: a store that holds the given key whatever the account (old tests); the 1.48 tests use MemoryDeviceKeys.
    private class FixedKeys(private val key: DeviceKey?) : DeviceKeys {
        override val storeCapable = true
        override fun current() = key
        override fun keptFor(provider: String, subject: String) = key
        override fun keyFor(provider: String, subject: String) = key ?: throw LoginBillingException("key_store_unavailable")
        override suspend fun switchTo(provider: String, subject: String, leave: suspend (DeviceKey) -> Unit) = keyFor(provider, subject)
        override fun deleteKey() {}
    }
    private fun jca() = Keyholes.newSoftwareKey().let { (priv, pub) -> JcaDeviceKey(priv, pub) }
    private fun kh(role: String, key: DeviceKey?) = LocalKeyholes(appId, FixedKeys(key))

    // r106 (0.30.4): a plain JVM (Linux) key is never a parent; only a store-capable device (the Android part) may ask for the parent role.
    @Test fun aKeyThatIsNotStoreCapableCannotAskForTheParentRoleOrRecoverOrAnswerAReplacement() = blocking {
        val plain = LocalKeyholes(appId, MemoryDeviceKeys().also { it.keyFor("google", "subject-A") })
        val f = form(keyholes = plain)
        f.signInLocal("google")
        assertEquals("parent_unsupported", runCatching { f.makeRequest("google", handOver = true) }.exceptionOrNull().let { (it as LoginBillingException).code })
        val child = f.makeRequest("google") // child stays possible
        child.close()
        assertEquals("parent_unsupported", runCatching { f.recoverParent("google", KeyholeClient("https://api.example.com", appId, plain.keys, WireClient("https://api.example.com"))) }.exceptionOrNull().let { (it as LoginBillingException).code })
        assertEquals("parent_unsupported", runCatching { f.answerReplacementCode("lbc1:x") { true } }.exceptionOrNull().let { (it as LoginBillingException).code })
        assertEquals("parent_unsupported", runCatching { KeyholeClient("https://api.example.com", appId, plain.keys, WireClient("https://api.example.com")).start() }.exceptionOrNull().let { (it as LoginBillingException).code })
        assertTrue(!FileDeviceKeys(java.io.File(System.getProperty("java.io.tmpdir"), "lb-r106")).storeCapable && !MemoryDeviceKeys().storeCapable && MemoryDeviceKeys(storeCapable = true).storeCapable)
    }

    @Test fun aWantingDevicesHelloCarriesItsKeyAndRoleOnlyWithKeyholesAndAKey() = blocking {
        val key = jca()
        suspend fun helloOf(f: LocalForm, handOver: Boolean = false): JsonObject {
            f.signInLocal("google")
            val req = f.makeRequest("google", handOver)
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
        // 1.49: the hello asks for child; parent only on a hand-over the person chose
        assertEquals("child", helloOf(form(keyholes = kh("parent", key))).p("r"))
        assertEquals("parent", helloOf(form(keyholes = kh("child", key)), handOver = true).p("r"))
        helloOf(form()).let { assertNull(it["k"]); assertNull(it["r"]) }
    }

    @Test fun aParentPhonesAddReachesTheWantingDeviceWithItsPaidResult() = blocking {
        val childKey = jca(); val parentKey = jca()
        val f = form(keyholes = kh("child", childKey))
        val req = f.makeRequest("google")
        assertNull(req.add)
        val paid = async { req.awaitPaid() }
        assertEquals(LocalAnswered.Taken, phone(keyholes = kh("parent", parentKey)).answer(readQr(req), own("subject-A"), { true }) { n, _ -> playReply(n) })
        assertEquals("monthly", paid.await().productId)
        val add = req.add!!
        assertTrue(Keyholes.verifyAdd(appId, add))
        assertEquals(childKey.pub(), add.key); assertEquals("child", add.role); assertEquals(parentKey.pub(), add.signer); assertEquals(now0.toEpochMilli(), add.issued)
    }

    // 1.56, 1.57: the add is taken once pt has verified, before the proof is judged; the wanting device still sends taken (the phone reports it), a refused proof ends with its own code and leaves the add.
    @Test fun aParentPhonesAddIsTakenAlsoWhenTheDevicesRulesRefuseTheProof() = blocking {
        val childKey = jca(); val parentKey = jca()
        val f = form(keyholes = kh("child", childKey))
        val req = f.makeRequest("google")
        val paid = async { runCatching { req.awaitPaid() } }
        assertEquals(LocalAnswered.Taken, phone(keyholes = kh("parent", parentKey)).answer(readQr(req), own("subject-A"), { true }) { n, _ -> playReply(n, data = playOther) })
        assertEquals("not_this_app", (paid.await().exceptionOrNull() as LoginBillingException).code)
        val add = req.add!!
        assertTrue(Keyholes.verifyAdd(appId, add)); assertEquals(childKey.pub(), add.key); assertEquals(parentKey.pub(), add.signer)
    }

    // 1.63: a taken reply's outcome is the library's answer: a product reads joined, never an error code.
    private fun playRules(products: List<String>?) = config().let { c -> LocalConfig(c.audiences, c.apple, products?.let { PlayRules(c.play!!.packageName, it, c.play!!.publicKey) }, c.googleDays, c.freeAccounts, c.appleWeb) }

    private suspend fun kotlinx.coroutines.CoroutineScope.outcomeOver(f: LocalForm, answer: LocalAnswered, phoneKeys: LocalKeyholes?, reply: (String) -> PhoneReply): Pair<LocalRequest, LocalOutcome> {
        val req = f.makeRequest("google")
        val outcome = async { req.awaitOutcome() }
        assertEquals(answer, phone(keyholes = phoneKeys).answer(readQr(req), own("subject-A"), { true }) { n, _ -> reply(n) })
        return req to outcome.await()
    }

    @Test fun aRefusedProofAfterTheAddIsJoinedWithRefusedNotAThrow() = blocking {
        val childKey = jca(); val parentKey = jca()
        // not_this_app: another app's purchase; product_unknown: this app's purchase of a product the rules do not list; not_this_app too with no store rules at all
        for ((cfg, data, code) in listOf(Triple(null, playOther, "not_this_app"), Triple(playRules(listOf("not-monthly")), playOk, "product_unknown"), Triple(playRules(null), playOk, "not_this_app"))) {
            val fj = form(keyholes = kh("child", childKey), cfg = cfg)
            val (req, o) = outcomeOver(fj, LocalAnswered.Taken, kh("parent", parentKey)) { n -> playReply(n, data = data) }
            assertEquals(code, Keyholes.account("google", "subject-A"), fj.keptSignIn()?.account) // 1.71: joined keeps its own sign-in also when the proof is refused
            assertTrue(code, o.joined); assertEquals(code, o.refused); assertNull(o.paid)
            assertTrue(Keyholes.verifyAdd(appId, o.add!!)); assertEquals(childKey.pub(), o.add!!.key); assertEquals(parentKey.pub(), o.add!!.signer)
            assertEquals(code, (runCatching { req.awaitPaid() }.exceptionOrNull() as LoginBillingException).code) // awaitPaid is unchanged
        }
    }

    @Test fun aRefusedProofWithNoAddIsAnAnswerToo() = blocking {
        val req = form().makeRequest("google")
        val outcome = async { req.awaitOutcome() }
        assertEquals("device_refused", failure { phone().answer(readQr(req), own("subject-A"), { true }) { n, _ -> playReply(n, data = playOther) } }.code) // no add: the phone is told nothing
        val o = outcome.await()
        assertFalse(o.joined); assertNull(o.add); assertNull(o.paid); assertEquals("not_this_app", o.refused)
        assertEquals("not_this_app", (runCatching { req.awaitPaid() }.exceptionOrNull() as LoginBillingException).code)
    }

    @Test fun aPaidReplyWithAnAddIsJoinedAndPaidAndOneWithoutKeyholesIsNotJoined() = blocking {
        val childKey = jca(); val parentKey = jca()
        val fp = form(keyholes = kh("child", childKey))
        val (_, o) = outcomeOver(fp, LocalAnswered.Taken, kh("parent", parentKey)) { n -> playReply(n) }
        assertEquals(Keyholes.account("google", "subject-A"), fp.keptSignIn()?.account); assertEquals("monthly", fp.paidUntil()?.productId)
        assertTrue(o.joined); assertEquals("monthly", o.paid!!.productId); assertNull(o.refused); assertEquals(parentKey.pub(), o.add!!.signer)
        for (p in listOf(null, kh("parent", null))) {
            val (_, plain) = outcomeOver(form(keyholes = kh("child", childKey)), LocalAnswered.Taken, p) { n -> playReply(n) }
            assertFalse(plain.joined); assertNull(plain.add); assertEquals("monthly", plain.paid!!.productId); assertNull(plain.refused)
        }
        val (_, noKeyholes) = outcomeOver(form(), LocalAnswered.Taken, null) { n -> playReply(n) }
        assertFalse(noKeyholes.joined); assertEquals("monthly", noKeyholes.paid!!.productId)
    }

    @Test fun aNoneReplyWithAnAddIsJoinedWithNoPurchaseAndNoRefusal() = blocking {
        val childKey = jca(); val parentKey = jca()
        val fn = form(keyholes = kh("child", childKey))
        val (req, o) = outcomeOver(fn, LocalAnswered.NoPurchase, kh("parent", parentKey)) { n -> PhoneReply("none", pt = google("subject-A", n)) }
        assertEquals(Keyholes.account("google", "subject-A"), fn.keptSignIn()?.account); assertNull(fn.paidUntil()) // 1.71: joined keeps its own sign-in with no purchase
        assertTrue(o.joined); assertNull(o.paid); assertNull(o.refused); assertEquals(parentKey.pub(), o.add!!.signer)
        assertEquals("not_paid", (runCatching { req.awaitPaid() }.exceptionOrNull() as LoginBillingException).code) // unchanged
        val fb = form()
        val (_, bare) = outcomeOver(fb, LocalAnswered.NoPurchase, null) { n -> PhoneReply("none", pt = google("subject-A", n)) }
        assertNull(fb.keptSignIn()) // 1.37: no counted add, nothing kept
        assertFalse(bare.joined); assertNull(bare.paid); assertNull(bare.refused)
    }

    @Test fun noReplyTakenStillThrowsItsErrorFromAwaitOutcome() = blocking {
        val closed = form(keyholes = kh("child", jca())).makeRequest("google")
        val waiting = async { runCatching { closed.awaitOutcome() } }
        closed.close()
        assertEquals("request_gone", (waiting.await().exceptionOrNull() as LoginBillingException).code)
        // a pt that is not for this request: nothing was taken, the error stays (and no outcome)
        val req = form(keyholes = kh("child", jca())).makeRequest("google")
        val bad = async { runCatching { req.awaitOutcome() } }
        assertEquals("device_refused", failure { phone(keyholes = kh("parent", jca())).answer(readQr(req), own("subject-A"), { true }) { _, _ -> playReply("not-this-nonce") } }.code)
        assertEquals("other_request", (bad.await().exceptionOrNull() as LoginBillingException).code)
        // another account's pt: other_account, nothing taken
        val other = form(keyholes = kh("child", jca())).makeRequest("google")
        val otherWait = async { runCatching { other.awaitOutcome() } }
        assertEquals("device_refused", failure { phone(keyholes = kh("parent", jca())).answer(readQr(other), own("subject-A"), { true }) { n, _ -> playReply(n, sub = "subject-B") } }.code)
        assertEquals("other_account", (otherWait.await().exceptionOrNull() as LoginBillingException).code)
    }

    // A failure before the add was taken (here a pt that is not for this request) sends nothing: the phone ends device_refused.
    @Test fun aBadPtIsStillDeviceRefused() = blocking {
        val req = form(keyholes = kh("child", jca())).makeRequest("google")
        val paid = async { runCatching { req.awaitPaid() } }
        assertEquals("device_refused", failure { phone(keyholes = kh("parent", jca())).answer(readQr(req), own("subject-A"), { true }) { _, _ -> playReply("not-this-nonce") } }.code)
        assertEquals("other_request", (paid.await().exceptionOrNull() as LoginBillingException).code)
        assertNull(req.add)
    }

    @Test fun aNoneReplyCarriesTheAddAndItIsReadableWhenTheRequestEndsNotPaid() = blocking {
        val childKey = jca(); val parentKey = jca()
        val req = form(keyholes = kh("child", childKey)).makeRequest("google")
        val paid = async { runCatching { req.awaitPaid() } }
        assertEquals(LocalAnswered.NoPurchase, phone(keyholes = kh("parent", parentKey)).answer(readQr(req), own("subject-A"), { true }) { n, needed -> assertTrue(needed); PhoneReply("none", pt = google("subject-A", n)) })
        assertEquals("not_paid", (paid.await().exceptionOrNull() as LoginBillingException).code)
        val add = req.add!!
        assertTrue(Keyholes.verifyAdd(appId, add)); assertEquals(childKey.pub(), add.key); assertEquals(parentKey.pub(), add.signer)
    }

    @Test fun aPhoneWithNoKeyholesOrNoKeyAddsNothing() = blocking {
        val childKey = jca()
        for (p in listOf(phone(), phone(keyholes = kh("parent", null)))) {
            val req = form(keyholes = kh("child", childKey)).makeRequest("google")
            val paid = async { req.awaitPaid() }
            assertEquals(LocalAnswered.Taken, p.answer(readQr(req), own("subject-A"), { true }) { n, _ -> playReply(n) })
            paid.await()
            assertNull(req.add)
        }
    }

    // 1.49: the phone does not know whether it is the entry's parent: any phone of this account with a key signs; the server takes the add only from the parent.
    @Test fun anyPhoneOfTheAccountWithAKeySigns() = blocking {
        val childKey = jca(); val otherChild = jca()
        val req = form(keyholes = kh("child", childKey)).makeRequest("google")
        val paid = async { req.awaitPaid() }
        assertEquals(LocalAnswered.Taken, phone(keyholes = kh("child", otherChild)).answer(readQr(req), own("subject-A"), { true }) { n, _ -> playReply(n) })
        paid.await()
        assertEquals(otherChild.pub(), req.add!!.signer)
    }

    // F9: the phone's key reads and the add's signature run off the caller's (UI) thread.
    @Test fun thePhonesKeyWorkStaysOffTheCallersThread() {
        val inner = jca()
        val onUi = java.util.concurrent.ConcurrentLinkedQueue<String>()
        fun mark(what: String) { if (Thread.currentThread().name.startsWith("ui")) onUi += what }
        val watched = object : DeviceKey {
            override fun pub() = inner.pub()
            override fun sign(text: String) = inner.sign(text).also { mark("sign") }
        }
        val store = object : DeviceKeys by FixedKeys(watched) {
            override fun keptFor(provider: String, subject: String): DeviceKey? = watched.also { mark("read") }
        }
        java.util.concurrent.Executors.newSingleThreadExecutor { Thread(it, "ui") }.asCoroutineDispatcher().use { ui ->
            blocking {
                val req = form(keyholes = kh("child", jca())).makeRequest("google")
                val paid = async { req.awaitPaid() }
                kotlinx.coroutines.withContext(ui) { assertEquals(LocalAnswered.Taken, phone(keyholes = LocalKeyholes(appId, store)).answer(readQr(req), own("subject-A"), { true }) { n, _ -> playReply(n) }) }
                paid.await()
            }
        }
        assertEquals(emptyList<String>(), onUi.toList())
    }

    // F11: the reply goes first to the address that gave the hello, not back through the ones before it.
    @Test fun theSecondConnectStartsAtTheAddressThatWorked() = blocking {
        val req = form().makeRequest("google")
        val paid = async { req.awaitPaid() }
        val qr = readQr(req)
        // The listener takes every interface, so a forwarder on 127.0.0.1 alone stands for it: its port is refused on 127.0.0.2.
        val front = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        fun daemon(block: () -> Unit) = Thread { runCatching(block) }.apply { isDaemon = true; start() }
        daemon {
            while (true) {
                val inside = front.accept(); val out = Socket("127.0.0.1", qr.port)
                daemon { inside.getInputStream().copyTo(out.getOutputStream()); out.shutdownOutput() }
                daemon { out.getInputStream().copyTo(inside.getOutputStream()); inside.close() }
            }
        }
        val two = LocalQr(qr.id, qr.key, listOf("127.0.0.2", "127.0.0.1"), front.localPort, qr.hash)
        var trap: ServerSocket? = null
        val trapped = AtomicBoolean()
        try {
            val answered = phone().answer(two, own("subject-A"), {
                // Nothing listened here at the hello; now something does.
                val t = ServerSocket(front.localPort, 1, InetAddress.getByName("127.0.0.2")).also { trap = it }
                daemon { val c = t.accept(); trapped.set(true); c.close() }
                true
            }) { n, _ -> playReply(n) }
            assertEquals(LocalAnswered.Taken, answered)
            assertFalse(trapped.get())
            paid.await()
        } finally { trap?.close(); front.close(); req.close() }
    }

    // 1.54 (0.22.5): the phone's confirm is told the role the hello asks for, so a hand-over is told from a child's add
    @Test fun theConfirmIsToldTheHellosRole() = blocking {
        for ((handOver, withKeys, expected) in listOf(Triple(false, true, "child"), Triple(true, true, "parent"), Triple(false, false, null))) {
            val req = form(keyholes = if (withKeys) kh("child", jca()) else null).makeRequest("google", handOver)
            val paid = async { runCatching { req.awaitPaid() } }
            var told: String? = "never asked"
            assertEquals(LocalAnswered.Taken, phone().answerWithRole(readQr(req), own("subject-A"), { r -> told = r; true }) { n, _ -> playReply(n) })
            paid.await()
            assertEquals(expected, told)
        }
        // the existing no-input confirm is unchanged
        val req = form().makeRequest("google")
        val paid = async { req.awaitPaid() }
        assertEquals(LocalAnswered.Taken, phone().answer(readQr(req), own("subject-A"), { true }) { n, _ -> playReply(n) })
        paid.await()
    }

    @Test fun theQrIsTheJoinLinkOfTheAppIdWithTheLbq4TextInItsFragment() = blocking {
        // 1.49: the keyholes' app id when the config names none; the bare text with neither
        val withKh = form(keyholes = kh("child", jca())).makeRequest("google")
        assertTrue(withKh.qr.startsWith("https://login-billing.kitepon.dev/join/$appId#lbq4:"))
        assertEquals(withKh.qr.substringAfter('#'), withKh.qr.substringAfter('#').also { readQr(withKh) }.let { it })
        withKh.close()
        val bare = form().makeRequest("google")
        assertTrue(bare.qr.startsWith("lbq4:"))
        bare.close()
        assertEquals("https://login-billing.kitepon.dev/join/dev.example.app#lbq4:x", joinLink("dev.example.app", "lbq4:x"))
        assertEquals("lbq4:x", joinLink("app id with spaces", "lbq4:x"))
    }

    // 0.22.1 (contract 1.50): one listener serves every address of the request; a connection to any other local address is closed before anything
    private fun helloOver(address: String, l: LocalListener, id: String, key: ByteArray): Boolean = try {
        Socket(address, l.port).use { sock ->
            sock.soTimeout = 3_000
            sock.getOutputStream().apply { write(LocalFrames.seal(key, id, "open", "{\"v\":1}")); flush() }
            LocalFrames.read(sock.getInputStream(), key, id, "hello"); true
        }
    } catch (_: Exception) { false }

    // 0.22.2 (1.51): Indivilia's Linux PC: four Docker bridges listed before the LAN; the LAN address must be in the QR
    @Test fun fiveAddressesWithTheLanLastPutTheLanInTheQr() {
        fun a(t: String) = InetAddress.getByName(t)
        val found = listOf(a("172.22.0.1") to "br-1a2b3c", a("172.18.0.1") to "docker0", a("172.23.0.1") to "br-4d5e6f", a("172.19.0.1") to "veth01", a("192.168.1.5") to "enp46s0")
        val withRoute = byReach(found, setOf("192.168.1.5")).map(::addressText)
        assertEquals("192.168.1.5", withRoute.first())
        val noRoute = byReach(found, emptySet()).map(::addressText) // the route could not be told: the names still put the LAN before the bridges
        assertEquals("192.168.1.5", noRoute.first())
        // through the listener: the QR takes four, the LAN among them, and logs the one left out
        val logged = mutableListOf<String>()
        val l = LocalListener.open(Binding.b64u(randomBytes(16)), randomBytes(16), AddressSource { byReach(found, setOf("192.168.1.5")) }, pollMs = 20, log = { logged += it })
        l.close()
        assertTrue(l.addresses.contains("192.168.1.5")); assertEquals(4, l.addresses.size)
        assertEquals(listOf("login-billing local: 1 private addresses left out of the QR (at most 4)"), logged)
        // the route's own address goes first even on a virtual-named interface; IPv4 before IPv6 otherwise
        assertEquals(listOf("10.0.0.2", "192.168.1.9", "fd00:0:0:0:0:0:0:1"), byReach(listOf(a("fd00::1") to "en0", a("192.168.1.9") to "en0", a("10.0.0.2") to "utun3"), setOf("10.0.0.2")).map(::addressText))
    }

    @Test fun twoAddressesAreBothInTheQrAndBothServedAndAnotherLocalAddressIsClosed() {
        val id = Binding.b64u(randomBytes(16)); val key = randomBytes(16)
        val both = LocalListener.open(id, key, AddressSource { listOf(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("::1")) }, pollMs = 20)
        both.serve("{\"v\":1}") { }
        try {
            assertEquals(listOf("127.0.0.1", "0:0:0:0:0:0:0:1"), both.addresses)
            assertTrue(helloOver("::1", both, id, key)); assertTrue(helloOver("127.0.0.1", both, id, key))
        } finally { both.close() }
        val one = LocalListener.open(id, key, AddressSource { listOf(InetAddress.getByName("::1")) }, pollMs = 20)
        one.serve("{\"v\":1}") { }
        try {
            assertTrue(helloOver("::1", one, id, key))
            assertFalse(helloOver("127.0.0.1", one, id, key)) // not the QR's address: closed before anything
        } finally { one.close() }
        val logged = mutableListOf<String>()
        val five = LocalListener.open(id, key, AddressSource { (1..5).map { InetAddress.getByName("10.0.0.$it") } }, pollMs = 20, log = { logged += it })
        five.close()
        assertEquals(4, five.addresses.size)
        assertEquals(listOf("login-billing local: 1 private addresses left out of the QR (at most 4)"), logged) // a count, never an address
    }

    @Test fun aWantingDeviceWithoutKeyholesSendsNoKAndGetsNoAdd() = blocking {
        val req = form().makeRequest("google")
        val paid = async { req.awaitPaid() }
        assertEquals(LocalAnswered.Taken, phone(keyholes = kh("parent", jca())).answer(readQr(req), own("subject-A"), { true }) { n, _ -> playReply(n) })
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
                val r = reply(qr.id, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", Keyholes.addNonce(qr.id, a.signer)!!))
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
        // 1.47: 65 bytes with 0x04 that are not on P-256 (x = 1, y = 1) are no point either, as on the apple part. The QR's hash covers each of these (1.48), so it is the point rule that refuses.
        val offCurve = Binding.b64u(ByteArray(65).also { it[0] = 4; it[32] = 1; it[64] = 1 })
        for ((k, r) in listOf(offCurve to "child", "AAAA" to "child", jca().pub().dropLast(1) to "child", jca().pub() to "admin")) {
            val got = AtomicReference<String?>()
            assertEquals("$k $r", "request_invalid", failure { parent.answer(fakeWanting(sendTaken = true, k = k, r = r, received = got), own("subject-A"), { error("not asked") }) { _, _ -> error("not asked") } }.code)
            assertNull(got.get())
        }
        // A phone that would sign nothing does not read k at all beyond the hash.
        assertEquals(LocalAnswered.NoPurchase, phone().answer(fakeWanting(sendTaken = true, k = "AAAA", r = "child"), own("subject-A"), { true }) { _, _ -> PhoneReply("none") })
    }

    @Test fun anAddKeepsTheReplyInsideTheFrameLimit() {
        val a = Keyholes.signAdd(appId, jca(), jca().pub(), "child", now0.toEpochMilli())
        val reply = """{"v":1,"id":"${Binding.b64u(randomBytes(16))}","s":"google","data":"${"d".repeat(4000)}","sig":"${"s".repeat(400)}","pt":"${"t".repeat(2000)}","add":${Json.encodeToString(Add.serializer(), a)}}"""
        assertTrue(reply.length < LocalFrames.MAX_FRAME - 28)
        LocalFrames.seal(randomBytes(16), "id", "reply", reply)
    }

    // ---- 1.48 (11.9): the repairs of the one audit of 0.21.0 ----

    private fun refusalOf(block: () -> Unit): String = try { block(); "none" } catch (e: LoginBillingException) { e.code }

    // K1: a stranger who holds only the QR answers "none" with a self-signed add and no pt: the request ends not_paid and keeps no add.
    @Test fun aStrangerWithOnlyTheQrAddsNoKeyOnANoneReply() = blocking {
        val childKeys = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") }
        val req = form(keyholes = LocalKeyholes(appId, childKeys)).makeRequest("google")
        val qr = readQr(req)
        val paid = async { runCatching { req.awaitPaid() } }
        keyHolder(qr).use { s ->
            val a = Keyholes.signAdd(appId, jca(), childKeys.current()!!.pub(), "child", now0.toEpochMilli())
            s.sendReply(qr, """{"v":1,"id":"${qr.id}","s":"none","add":${Json.encodeToString(Add.serializer(), a)}}""")
            assertTrue(LocalFrames.read(s.getInputStream(), qr.key, qr.id, "taken").contains("true"))
        }
        assertEquals("not_paid", (paid.await().exceptionOrNull() as LoginBillingException).code)
        assertNull(req.add)
    }

    // K1: the same reply with a pt of the same account made with the add's nonce: the add is kept (and the result is still not_paid).
    // Any other pt: no add, no error, no other change.
    @Test fun aNoneReplysAddIsKeptOnlyBehindAPtOfTheSameAccountWithTheAddNonce() = blocking {
        val signer = jca()
        val tries = listOf<Triple<String, ((String) -> String)?, Boolean>>(
            Triple("the add nonce", { id -> google("subject-A", Keyholes.addNonce(id, signer.pub())!!) }, true),
            Triple("no pt", null, false),
            Triple("the plain nonce", { id -> google("subject-A", localNonce("lbp2", id)) }, false),
            Triple("another signer's add nonce", { id -> google("subject-A", Keyholes.addNonce(id, jca().pub())!!) }, false),
            Triple("another account", { id -> google("subject-B", Keyholes.addNonce(id, signer.pub())!!) }, false),
            Triple("another provider's token", { id -> apple("apple-subject", Keyholes.addNonce(id, signer.pub())!!) }, false),
            Triple("not a token", { _ -> "x.y.z" }, false),
        )
        for ((name, pt, kept) in tries) {
            val childKeys = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") }
            val req = form(keyholes = LocalKeyholes(appId, childKeys)).makeRequest("google")
            val qr = readQr(req)
            val paid = async { runCatching { req.awaitPaid() } }
            keyHolder(qr).use { s ->
                val a = Keyholes.signAdd(appId, signer, childKeys.current()!!.pub(), "child", now0.toEpochMilli())
                val ptPart = pt?.let { ",\"pt\":\"${it(qr.id)}\"" } ?: ""
                s.sendReply(qr, """{"v":1,"id":"${qr.id}","s":"none"$ptPart,"add":${Json.encodeToString(Add.serializer(), a)}}""")
                assertTrue(name, LocalFrames.read(s.getInputStream(), qr.key, qr.id, "taken").contains("true"))
            }
            assertEquals(name, "not_paid", (paid.await().exceptionOrNull() as LoginBillingException).code)
            if (kept) assertEquals(name, childKeys.current()!!.pub(), req.add!!.key) else assertNull(name, req.add)
        }
    }

    // K1: a paid reply that carries an add must carry the pt of the add's nonce; the plain nonce is refused.
    @Test fun aPaidReplyWithAnAddWhosePtHasThePlainNonceIsRefused() = blocking {
        val signer = jca()
        for ((name, nonceOf, ok) in listOf(
            Triple<String, (String) -> String, Boolean>("the add nonce", { id -> Keyholes.addNonce(id, signer.pub())!! }, true),
            Triple("the plain nonce", { id -> localNonce("lbp2", id) }, false),
        )) {
            val childKeys = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") }
            val f = form(keyholes = LocalKeyholes(appId, childKeys))
            val req = f.makeRequest("google")
            val qr = readQr(req)
            val paid = async { runCatching { req.awaitPaid() } }
            keyHolder(qr).use { s ->
                val a = Keyholes.signAdd(appId, signer, childKeys.current()!!.pub(), "child", now0.toEpochMilli())
                s.sendReply(qr, reply(qr.id, "google", "data" to playOk.p("data"), "sig" to playOk.p("sig"), "pt" to google("subject-A", nonceOf(qr.id))).dropLast(1) + ",\"add\":${Json.encodeToString(Add.serializer(), a)}}")
                if (ok) assertTrue(LocalFrames.read(s.getInputStream(), qr.key, qr.id, "taken").contains("true"))
            }
            if (ok) { assertEquals("monthly", paid.await().getOrThrow().productId); assertEquals(childKeys.current()!!.pub(), req.add!!.key) }
            else { assertEquals(name, "other_request", (paid.await().exceptionOrNull() as LoginBillingException).code); assertNull(req.add) }
        }
    }

    // 1.73: a parent that started on its unbound key answers a child after its first sign-in binds that key; the add is signed by the same key.
    @Test fun aPhoneAnswersWithItsUnboundKeyAfterTheFirstSignInBindsIt() = blocking {
        val parentKeys = MemoryDeviceKeys(storeCapable = true)
        val unbound = parentKeys.ensureUnboundKey().pub()
        parentKeys.switchTo("google", "subject-A") { error("no leave") } // what signInLocal does
        assertEquals(unbound, parentKeys.keptFor("google", "subject-A")!!.pub())
        val req = form(keyholes = LocalKeyholes(appId, MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") })).makeRequest("google")
        val qr = readQr(req)
        val paid = async { runCatching { req.awaitPaid() } }
        phone(keyholes = LocalKeyholes(appId, parentKeys)).answer(qr, own("subject-A"), { true }) { n, _ -> PhoneReply("none", pt = google("subject-A", n)) }
        assertEquals("not_paid", (paid.await().exceptionOrNull() as LoginBillingException).code)
        assertEquals(unbound, req.add!!.signer)
    }

    // K1, the phone: with an add its pt takes the add's nonce and a pt is asked for even on none; with no add it keeps the plain nonce and no pt on none.
    @Test fun aPhonesPtNonceAndPtOnNoneFollowTheAdd() = blocking {
        val parentKeys = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") }
        val req = form(keyholes = LocalKeyholes(appId, MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") })).makeRequest("google")
        val qr = readQr(req)
        var seen: Pair<String, Boolean>? = null
        val paid = async { runCatching { req.awaitPaid() } }
        phone(keyholes = LocalKeyholes(appId, parentKeys)).answer(qr, own("subject-A"), { true }) { n, needed -> seen = n to needed; PhoneReply("none", pt = google("subject-A", n)) }
        assertEquals(Keyholes.addNonce(qr.id, parentKeys.current()!!.pub()) to true, seen)
        assertEquals("not_paid", (paid.await().exceptionOrNull() as LoginBillingException).code)
        assertNotNull(req.add)
        // no add (a phone with no keyholes): the plain nonce, and no pt is asked for on none
        val req2 = form().makeRequest("google")
        val paid2 = async { runCatching { req2.awaitPaid() } }
        phone().answer(readQr(req2), own("subject-A"), { true }) { n, needed -> seen = n to needed; PhoneReply("none") }
        assertEquals(localNonce("lbp2", readQr(req2).id) to false, seen)
        paid2.await()
    }

    // K2: a hello whose k or r is not what h covers is request_invalid, before the confirm and with nothing sent.
    @Test fun aHelloWhoseKOrRDiffersFromWhatTheQrHashCoversIsRequestInvalidBeforeTheConfirm() = blocking {
        val parentKeys = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") }
        val k1 = jca().pub(); val k2 = jca().pub()
        for ((name, tries) in mapOf(
            "k other than hashed" to listOf(k1, "child", k2, "child"),
            "r other than hashed" to listOf(k1, "child", k1, "parent"),
            "k and r added to a token-only hash" to listOf(k1, "child", null, null),
        )) {
            val got = AtomicReference<String?>(); var confirmed = false
            val qr = fakeWanting(sendTaken = true, k = tries[0], r = tries[1], hashK = tries[2], hashR = tries[3], received = got)
            assertEquals(name, "request_invalid", failure { phone(keyholes = LocalKeyholes(appId, parentKeys)).answer(qr, own("subject-A"), { confirmed = true; true }) { _, _ -> PhoneReply("none") } }.code)
            assertFalse(name, confirmed)
            assertNull(name, got.get())
        }
    }

    // K2: a hello with only one of k and r is request_invalid, for every phone (also one that would sign nothing).
    @Test fun aHelloWithOnlyOneOfKAndRIsRequestInvalidForEveryPhone() = blocking {
        val parentKeys = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") }
        for (p in listOf(phone(), phone(keyholes = LocalKeyholes(appId, parentKeys)))) {
            for ((k, r) in listOf(jca().pub() to null, null to "child")) {
                var confirmed = false
                val qr = fakeWanting(sendTaken = true, k = k, r = r)
                assertEquals("$k $r", "request_invalid", failure { p.answer(qr, own("subject-A"), { confirmed = true; true }) { _, _ -> PhoneReply("none") } }.code)
                assertFalse(confirmed)
            }
        }
    }

    // K2: an honest hello (k and r both, hashed with the token) goes through to the end with an add; a child's hello too.
    @Test fun theHonestExchangeWithKeyholesWorksEndToEndWithAnAdd() = blocking {
        val parentKeys = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") }
        for (role in listOf("child", "parent")) {
            val childKeys = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") }
            val req = form(keyholes = LocalKeyholes(appId, childKeys)).makeRequest("google", handOver = role == "parent")
            val qr = readQr(req)
            val paid = async { req.awaitPaid() }
            assertEquals(LocalAnswered.Taken, phone(keyholes = LocalKeyholes(appId, parentKeys)).answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) })
            assertEquals("monthly", paid.await().productId)
            val add = req.add!!
            assertTrue(Keyholes.verifyAdd(appId, add))
            assertEquals(childKeys.current()!!.pub(), add.key); assertEquals(role, add.role); assertEquals(parentKeys.current()!!.pub(), add.signer)
        }
    }

    // Key binding (11.2): a request made after a sign-in of another account carries the new account's key; the old key left once (with the product's leave).
    @Test fun aRequestAfterASignInOfAnotherAccountCarriesTheNewAccountsKeyAndTheOldKeyLeftOnce() = blocking {
        val keys = MemoryDeviceKeys(storeCapable = true)
        val left = mutableListOf<String>()
        val who = arrayOf("subject-A")
        val f = LocalForm(config(), GoogleTokenSource { n -> google(who[0], n) }, null, MemoryPassStore(), jwks, loopback, TestClock(now0), pollMs = 20, keyholes = LocalKeyholes(appId, keys) { k -> left += k.pub() })
        f.signInLocal("google")
        val keyA = keys.current()!!.pub()
        assertEquals(keys.keptFor("google", "subject-A")!!.pub(), keyA)
        assertTrue(left.isEmpty())
        who[0] = "subject-B"
        val req = f.makeRequest("google") // the request's own token is the other account's: its key is carried
        val keyB = keys.current()!!.pub()
        assertNotEquals(keyA, keyB)
        assertEquals(listOf(keyA), left)
        assertEquals(keyB, keys.keptFor("google", "subject-B")!!.pub())
        val qr = readQr(req)
        Socket("127.0.0.1", qr.port).use { sock ->
            sock.soTimeout = 5_000
            sock.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "open", "{\"v\":1}")); flush() }
            val hello = Json.parseToJsonElement(LocalFrames.read(sock.getInputStream(), qr.key, qr.id, "hello")).jsonObject
            assertEquals(keyB, hello.p("k"))
            assertEquals(Keyholes.helloHash(hello.p("t"), keyB, "child"), qr.hash)
        }
        req.close()
        f.signInLocal("google") // the same account again: no leave, the same key
        assertEquals(listOf(keyA), left)
        assertEquals(keyB, keys.current()!!.pub())
    }

    // Key binding: with no leave given the old key is deleted with no server call, and signing in as the same account makes the first key.
    @Test fun withNoLeaveTheOldKeyIsDeletedAtASignInOfAnotherAccount() = blocking {
        val keys = MemoryDeviceKeys(storeCapable = true)
        val who = arrayOf("subject-A")
        val f = LocalForm(config(), GoogleTokenSource { n -> google(who[0], n) }, null, MemoryPassStore(), jwks, loopback, TestClock(now0), pollMs = 20, keyholes = LocalKeyholes(appId, keys))
        assertNull(keys.current())
        f.signInLocal("google")
        val keyA = keys.current()!!.pub()
        who[0] = "subject-B"
        f.signInLocal("google")
        assertNotEquals(keyA, keys.current()!!.pub())
        assertNotNull(keys.keptFor("google", "subject-B"))
        assertNull(keys.keptFor("google", "subject-A"))
    }

    // Key binding: the phone signs only with the kept key of its own kept sign-in's account, and never makes a key while answering.
    @Test fun aPhoneWhoseKeptKeyBelongsToAnotherAccountSignsNoAdd() = blocking {
        for ((name, keys) in mapOf("another account's key" to MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-X") }, "no key" to MemoryDeviceKeys(storeCapable = true))) {
            val req = form(keyholes = LocalKeyholes(appId, MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") })).makeRequest("google")
            val paid = async { req.awaitPaid() }
            val before = keys.current()?.pub()
            var needed: Boolean? = null
            assertEquals(LocalAnswered.Taken, phone(keyholes = LocalKeyholes(appId, keys)).answer(readQr(req), own("subject-A"), { true }) { n, w -> needed = w; playReply(n) })
            paid.await()
            assertNull(name, req.add)
            assertEquals(name, false, needed)
            assertEquals(name, before, keys.current()?.pub()) // nothing made, nothing changed
        }
    }

    // Re-check after the confirm (phone): signed out inside the confirm is signin_required, another account other_account; nothing is sent.
    @Test fun aSignOutOrAnotherAccountInsideTheConfirmEndsTheAnswerAndSendsNothing() = blocking {
        val who = arrayOf("subject-A")
        val phoneForm = LocalForm(config(), GoogleTokenSource { n -> google(who[0], n) }, null, MemoryPassStore(), jwks, loopback, TestClock(now0), pollMs = 20,
            connector = LocalConnector(connectTimeoutMs = 2_000, readTimeoutMs = 5_000))
        phoneForm.signInLocal("google")
        for ((name, change, code) in listOf(
            Triple("sign out", { phoneForm.signOutLocal() }, "signin_required"),
            Triple("another account", { who[0] = "subject-B"; runBlocking { phoneForm.signInLocal("google") } }, "other_account"),
        )) {
            who[0] = "subject-A"; phoneForm.signInLocal("google")
            val got = AtomicReference<String?>()
            val qr = fakeWanting(sendTaken = true, received = got)
            assertEquals(name, code, failure { phoneForm.answer(qr, { change(); true }) { _, _ -> PhoneReply("none") } }.code)
            assertNull(name, got.get())
        }
    }

    // 11.9: an empty subject is refused (every part).
    @Test fun anEmptySubjectIsRequestInvalid() {
        assertEquals("request_invalid", refusalOf { verifyIdentityToken(google("", "n"), "google", jwks.keys("google"), listOf(aud), "n", now0) })
        assertEquals("s", verifyIdentityToken(google("s", "n"), "google", jwks.keys("google"), listOf(aud), "n", now0).sub)
    }

    // 11.9: the device's own Apple web token is checked against the Services ID alone, not the other configured audiences.
    @Test fun theDevicesOwnAppleWebTokenIsCheckedAgainstTheServicesIdAlone() = blocking {
        val services = "dev.example.app.web"
        val cfg = LocalConfig(listOf(aud, "dev.example.app", services), appleWeb = AppleWeb(services, "https://login-billing.example/apple-return"))
        fun appleForm(audience: String) = LocalForm(cfg, GoogleTokenSource { n -> google("subject-A", n) }, AppleTokenSource { n -> jwt("https://appleid.apple.com", "apple-subject", n, now0, audience) }, MemoryPassStore(), jwks, loopback, TestClock(now0), pollMs = 20)
        assertEquals("request_invalid", failure { appleForm("dev.example.app").signInLocal("apple") }.code)
        assertEquals("request_invalid", failure { appleForm("dev.example.app").makeRequest("apple") }.code)
        assertEquals("request_invalid", failure { appleForm(aud).makeRequest("apple") }.code)
        appleForm(services).signInLocal("apple")
        appleForm(services).makeRequest("apple").close()
    }

    // 1.48: when the key store fails at the switch, the local form leaves no key: the hello has no k and r (h over t alone), the sign-in and the paid check go on.
    @Test fun aFailingKeyStoreLeavesNoKeyAndThePaidCheckGoesOn() = blocking {
        class BrokenKeys : DeviceKeys {
            override fun current(): DeviceKey? = throw LoginBillingException("key_store_unavailable")
            override fun keptFor(provider: String, subject: String): DeviceKey? = throw LoginBillingException("key_store_unavailable")
            override fun keyFor(provider: String, subject: String): DeviceKey = throw LoginBillingException("key_store_unavailable")
            override suspend fun switchTo(provider: String, subject: String, leave: suspend (DeviceKey) -> Unit): DeviceKey = throw LoginBillingException("key_store_unavailable")
            override fun deleteKey() {}
        }
        val f = form(keyholes = LocalKeyholes(appId, BrokenKeys()))
        f.signInLocal("google") // still succeeds
        val req = f.makeRequest("google")
        val qr = readQr(req)
        val paid = async { req.awaitPaid() }
        Socket("127.0.0.1", qr.port).use { sock ->
            sock.soTimeout = 5_000
            sock.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "open", "{\"v\":1}")); flush() }
            val hello = Json.parseToJsonElement(LocalFrames.read(sock.getInputStream(), qr.key, qr.id, "hello")).jsonObject
            assertNull(hello["k"]); assertNull(hello["r"])
            assertEquals(Keyholes.helloHash(hello.p("t"), null, null), qr.hash)
        }
        assertEquals(LocalAnswered.Taken, phone().answer(qr, own("subject-A"), { true }) { n, _ -> playReply(n) })
        assertEquals("monthly", paid.await().productId)
        assertNull(req.add)
    }

    // 1.48: a leave that fails never holds the switch back: the old key is deleted and the new one made.
    @Test fun aFailingLeaveDoesNotHoldTheSwitchBack() = blocking {
        val keys = MemoryDeviceKeys(storeCapable = true)
        val who = arrayOf("subject-A")
        val f = LocalForm(config(), GoogleTokenSource { n -> google(who[0], n) }, null, MemoryPassStore(), jwks, loopback, TestClock(now0), pollMs = 20, keyholes = LocalKeyholes(appId, keys) { throw LoginBillingException("unreachable") })
        f.signInLocal("google")
        val keyA = keys.current()!!.pub()
        who[0] = "subject-B"
        f.signInLocal("google")
        assertNotEquals(keyA, keys.keptFor("google", "subject-B")!!.pub())
    }

    // ---- SEC-152 (0.30.1): a reply that is being checked ends with its request

    /** Holds the first key fetch after [armed] (the pt check of an arriving reply) until [release], so a test can end the request in the middle of the check. */
    private class Gate { val armed = AtomicBoolean(); val entered = CountDownLatch(1); val release = CountDownLatch(1) }

    private fun gatedForm(g: Gate, clock: TestClock, keyholes: LocalKeyholes, store: PassStore) = LocalForm(
        config(), GoogleTokenSource { nonce -> google("subject-A", nonce, clock.instant()) }, AppleTokenSource { nonce -> apple("apple-subject", nonce, clock.instant()) }, store,
        JwksFetcher { p -> if (g.armed.compareAndSet(true, false)) { g.entered.countDown(); g.release.await(5, TimeUnit.SECONDS) }; jwks.keys(p) },
        loopback, clock, pollMs = 20, keyholes = keyholes,
    )

    @Test fun aReplyBeingCheckedEndsWithItsRequestWhateverEndsIt() = blocking {
        for (end in listOf("signOut", "close", "expiry", "newRequest")) for (kind in listOf("none", "refused proof", "paid")) {
            val name = "$kind while $end"
            val g = Gate(); val clock = TestClock(now0); val store = MemoryPassStore()
            val childKeys = MemoryDeviceKeys(storeCapable = true).also { it.keyFor("google", "subject-A") }
            val f = gatedForm(g, clock, LocalKeyholes(appId, childKeys), store)
            f.signInLocal("google")
            val req = f.makeRequest("google")
            val qr = readQr(req)
            val outcome = async { runCatching { req.awaitOutcome() } }
            val signer = jca()
            val add = Json.encodeToString(Add.serializer(), Keyholes.signAdd(appId, signer, childKeys.current()!!.pub(), "child", now0.toEpochMilli()))
            val pt = google("subject-A", Keyholes.addNonce(qr.id, signer.pub())!!)
            val text = when (kind) {
                "none" -> """{"v":1,"id":"${qr.id}","s":"none","pt":"$pt","add":$add}"""
                else -> reply(qr.id, "google", "data" to (if (kind == "paid") playOk else playOther).p("data"), "sig" to (if (kind == "paid") playOk else playOther).p("sig"), "pt" to pt).dropLast(1) + ",\"add\":$add}"
            }
            g.armed.set(true)
            keyHolder(qr).use { s ->
                s.sendReply(qr, text)
                assertTrue(name, g.entered.await(5, TimeUnit.SECONDS)) // the reply is in the middle of its check
                when (end) {
                    "signOut" -> f.signOutLocal()
                    "close" -> req.close()
                    "expiry" -> clock.t = now0.plus(Duration.ofMinutes(11))
                    else -> f.makeRequest("google") // a fresh QR on the active session
                }
                g.release.countDown()
                assertTrue("$name: the phone is never told taken", runCatching { LocalFrames.read(s.getInputStream(), qr.key, qr.id, "taken") }.isFailure)
            }
            val code = (outcome.await().exceptionOrNull() as? LoginBillingException)?.code
            assertTrue("$name: the request ends gone or expired, was $code", code == "request_gone" || code == "request_expired")
            assertNull("$name: no add is kept", req.add)
            if (end == "signOut") assertNull("$name: nothing is written", store.get())
        }
    }
}
