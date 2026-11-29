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
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/** Contract 1.60: the join code and the return link: the shared vectors, the PC path (taken over the LAN) and the same-phone path (return link, take). */
class JoinCodeTest {
    private fun dir(): File { var d: File? = File("").absoluteFile; while (d != null && !File(d, "vectors/code/cases.json").exists()) d = d.parentFile; return d!! }
    private val vectors: JsonObject = Json.parseToJsonElement(File(dir(), "vectors/code/cases.json").readText()).jsonObject
    private val local: JsonObject = Json.parseToJsonElement(File(dir(), "vectors/local/cases.json").readText()).jsonObject
    private val now0 = Instant.ofEpochMilli(local["apple"]!!.jsonObject["now"]!!.jsonPrimitive.content.toLong())
    private val playCfg = local["play"]!!.jsonObject["config"]!!.jsonObject
    private val playOk = local["play"]!!.jsonObject["cases"]!!.jsonArray[0].jsonObject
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
    private fun google(sub: String, nonce: String): String {
        fun enc(s: String) = Binding.b64u(s.toByteArray())
        val head = enc("""{"alg":"RS256","kid":"k1"}""")
        val body = enc("""{"iss":"https://accounts.google.com","aud":"$aud","sub":"$sub","iat":${now0.epochSecond - 60},"exp":${now0.epochSecond + 3000},"nonce":"$nonce"}""")
        val sig = Signature.getInstance("SHA256withRSA").apply { initSign(keys.private); update("$head.$body".toByteArray()) }.sign()
        return "$head.$body.${Binding.b64u(sig)}"
    }

    private val loopback = AddressSource { listOf(InetAddress.getByName("127.0.0.1")) }
    private val lan = AddressSource { listOf(InetAddress.getByName("192.168.1.20")) } // never connected to in these tests: it only has to read as a private address
    // 1.61: the phone is 127.0.0.2 on 127.0.0.0/8 here (its own address is not the wanting device's 127.0.0.1), so a dead port or a silent listener on 127.0.0.1 is "not_answering"; networks of another kind make it "unreachable_same_wifi"
    private val onLoopback = PhoneNetworks { listOf(InetAddress.getByName("127.0.0.2") to 8) }
    private val quick = LocalConnector(connectTimeoutMs = 300, readTimeoutMs = 5_000, quickMs = 400, networks = onLoopback)
    private val elsewhere = LocalConnector(connectTimeoutMs = 300, readTimeoutMs = 5_000, quickMs = 400, networks = PhoneNetworks { listOf(InetAddress.getByName("10.9.9.9") to 24) })

    private fun config(appId: String? = "dev.example.wanting") = LocalConfig(
        audiences = listOf(aud, "dev.example.app"),
        play = PlayRules(playCfg["packageName"]!!.jsonPrimitive.content, playCfg["products"]!!.jsonArray.map { it.jsonPrimitive.content }, playCfg["publicKey"]!!.jsonPrimitive.content),
        appId = appId,
    )
    private fun form(addresses: AddressSource = loopback, subject: String = "subject-A", appId: String? = "dev.example.wanting", store: PassStore = MemoryPassStore(), keyholes: LocalKeyholes? = null) =
        LocalForm(config(appId), GoogleTokenSource { n -> google(subject, n) }, null, store, jwks, addresses, TestClock(now0), pollMs = 20, connector = quick, keyholes = keyholes)
    private fun phone(connector: LocalConnector = quick, keyholes: LocalKeyholes? = null, log: (String) -> Unit = {}) = LocalPhone(listOf(aud, "dev.example.app"), jwks, TestClock(now0), connector, keyholes, log)
    private class FixedKeys(private val key: DeviceKey) : DeviceKeys {
        override fun current() = key
        override fun keptFor(provider: String, subject: String) = key
        override fun keyFor(provider: String, subject: String) = key
        override suspend fun switchTo(provider: String, subject: String, leave: suspend (DeviceKey) -> Unit) = key
        override fun deleteKey() {}
    }
    private fun jca() = Keyholes.newSoftwareKey().let { (priv, pub) -> JcaDeviceKey(priv, pub) }
    private fun kh(key: DeviceKey) = LocalKeyholes("dev.example.app.keys", FixedKeys(key))
    private val playOther = local["play"]!!.jsonObject["cases"]!!.jsonArray.first { it.jsonObject["name"]!!.jsonPrimitive.content == "another app" }.jsonObject
    private fun own(sub: String?): () -> Pair<String, String>? = { sub?.let { "google" to it } }
    private fun paid(nonce: String, sub: String = "subject-A") =
        PhoneReply("google", data = playOk["data"]!!.jsonPrimitive.content, sig = playOk["sig"]!!.jsonPrimitive.content, pt = google(sub, nonce))
    private fun blocking(block: suspend kotlinx.coroutines.CoroutineScope.() -> Any?) { runBlocking { withTimeout(30_000) { block() } } }
    private fun codeOf(r: LocalRequest) = parseCode(r.code!!) { true }

    // ---- the shared vectors

    @Test fun theParserTakesExactlyTheOkCasesOfTheVectors() {
        val codes = vectors["codes"]!!.jsonArray.map { it.jsonObject }
        assertTrue(codes.any { it["ok"]!!.jsonPrimitive.content == "true" } && codes.any { it["ok"]!!.jsonPrimitive.content == "false" })
        for (c in codes) {
            val name = c["name"]!!.jsonPrimitive.content; val qr = c["qr"]!!.jsonPrimitive.content
            if (c["ok"]!!.jsonPrimitive.content == "true") {
                val p = parseCode(qr)
                assertEquals(name, c["id"]!!.jsonPrimitive.content, p.qr.id)
                assertEquals(name, c["k"]!!.jsonPrimitive.content, Binding.b64u(p.qr.key))
                assertEquals(name, c["a"]!!.jsonArray.map { it.jsonPrimitive.content }, p.qr.addresses)
                assertEquals(name, c["p"]!!.jsonPrimitive.content.toInt(), p.qr.port)
                assertEquals(name, c["t"]!!.jsonPrimitive.content, p.token)
                assertEquals(name, c["dk"]!!.jsonPrimitive.content.takeIf { it != "null" }, p.deviceKey)
                assertEquals(name, c["r"]!!.jsonPrimitive.content.takeIf { it != "null" }, p.role)
                assertEquals(name, c["w"]!!.jsonPrimitive.content.takeIf { it != "null" }, p.wantingAppId)
                assertTrue(name, isCodeQR(qr) && isLibraryQR(qr)); assertFalse(name, isReturnQR(qr))
            } else {
                assertEquals(name, "qr_invalid", try { parseCode(qr); "none" } catch (e: LoginBillingException) { e.code })
                assertFalse(name, isCodeQR(qr))
            }
        }
    }

    @Test fun theReturnParserTakesExactlyTheOkCasesAndTheSealedVectorOpens() {
        for (c in vectors["returns"]!!.jsonArray.map { it.jsonObject }) {
            val name = c["name"]!!.jsonPrimitive.content; val qr = c["qr"]!!.jsonPrimitive.content
            if (c["ok"]!!.jsonPrimitive.content == "true") {
                val r = parseReturn(qr)
                assertEquals(name, c["id"]!!.jsonPrimitive.content, r.id)
                assertEquals(name, c["sealed"]!!.jsonPrimitive.content, Binding.b64u(r.sealed))
                assertTrue(name, isReturnQR(qr) && isLibraryQR(qr)); assertFalse(name, isCodeQR(qr))
            } else {
                assertEquals(name, "qr_invalid", try { parseReturn(qr); "none" } catch (e: LoginBillingException) { e.code })
                assertFalse(name, isReturnQR(qr))
            }
        }
        val s = vectors["sealed"]!!.jsonObject
        val key = Binding.fromB64u(s["key"]!!.jsonPrimitive.content)!!; val id = s["id"]!!.jsonPrimitive.content
        val body = Binding.fromB64u(s["sealed"]!!.jsonPrimitive.content)!!
        assertEquals(s["plain"]!!.jsonPrimitive.content, LocalFrames.openBody(key, id, "reply", body))
        for ((k, i, d) in listOf(Triple(randomBytes(16), id, "reply"), Triple(key, Binding.b64u(randomBytes(16)), "reply"), Triple(key, id, "taken")))
            assertEquals("sealed_invalid", try { LocalFrames.openBody(k, i, d, body); "none" } catch (e: LoginBillingException) { e.code })
        // what the phone makes opens the same way
        assertEquals("plain", LocalFrames.openBody(key, id, "reply", Binding.fromB64u(makeReturnLink("dev.example.wanting", id, key, "plain").substringAfter("lbr1:$id."))!!))
    }

    // ---- the code of a request

    @Test fun makeRequestGivesTheCodeToTheParentAppAndNamesItsOwnAppForTheReturn() = blocking {
        val r = form().makeRequest("google", handOver = false, parentAppId = "dev.example.parent")
        assertTrue(r.code!!.startsWith("https://login-billing.kitepon.dev/join/dev.example.parent#lbc1:"))
        val c = codeOf(r)
        assertEquals("dev.example.wanting", c.wantingAppId)
        assertEquals(parseQr(r.qr) { true }.id, c.qr.id)
        assertEquals(Binding.b64u(parseQr(r.qr) { true }.key), Binding.b64u(c.qr.key))
        assertNull(c.deviceKey)
        // with no parent app id the code is addressed to the device's own app; with no app id at all there is no code
        assertTrue(form().makeRequest("google").code!!.startsWith("https://login-billing.kitepon.dev/join/dev.example.wanting#lbc1:"))
        assertNull(form(appId = null).makeRequest("google").code)
        assertNotNull(form(appId = null).makeRequest("google", parentAppId = "dev.example.parent").code)
    }

    // 1.62: a hosted form: the QR opens the product's app, the return link the app that is running
    @Test fun aGivenWantingAppIdIsTheCodesWAndTheReturnLinksAppWhileTheQrStaysTheProducts() = blocking {
        val f = form()
        val req = f.makeRequest("google", parentAppId = "dev.example.parent", wantingAppId = "dev.example.hosted")
        val c = codeOf(req)
        assertEquals("dev.example.hosted", c.wantingAppId)
        assertTrue(req.qr.startsWith("https://login-billing.kitepon.dev/join/dev.example.wanting#lbq4:")) // the QR link: the product's app
        assertTrue(req.code!!.startsWith("https://login-billing.kitepon.dev/join/dev.example.parent#lbc1:")) // the code's link: the parent
        val own = LocalConnector(connectTimeoutMs = 300, readTimeoutMs = 5_000, quickMs = 400, networks = PhoneNetworks { listOf(InetAddress.getByName("127.0.0.1") to 8) })
        val answered = phone(own).answerCode(withPort(c, deadPort()), own("subject-A"), { true }) { nonce, _ -> paid(nonce) } as LocalAnswered.ReturnLink
        assertTrue(answered.link.startsWith("https://login-billing.kitepon.dev/join/dev.example.hosted#lbr1:"))
        assertEquals("monthly", f.take(answered.link).paid!!.productId)
        // absent: as 0.25.2 (the product's own app); with no app id at all, still no w
        assertEquals("dev.example.wanting", codeOf(form().makeRequest("google", parentAppId = "dev.example.parent")).wantingAppId)
        assertNull(codeOf(form(appId = null).makeRequest("google", parentAppId = "dev.example.parent")).wantingAppId)
        // given with no product app id: the code names it
        assertEquals("dev.example.hosted", codeOf(form(appId = null).makeRequest("google", parentAppId = "dev.example.parent", wantingAppId = "dev.example.hosted")).wantingAppId)
    }

    @Test fun aWantingAppIdThatIsNoAppIdIsRefusedAtMakeRequestNeverDropped() = blocking {
        for (bad in listOf("", "a b", "a/b", "a#b", "a\nb", "a".repeat(129), "dev.example\u00e9"))
            assertEquals(bad, "bad_request", failure { form().makeRequest("google", parentAppId = "dev.example.parent", wantingAppId = bad) }.code)
        assertEquals("dev.example.h".padEnd(128, 'x'), codeOf(form().makeRequest("google", wantingAppId = "dev.example.h".padEnd(128, 'x'))).wantingAppId) // 128 fits
    }

    // ---- the PC path: the code pasted on the phone, taken over the LAN

    @Test fun aCodeAnsweredOnTheSameNetworkIsTakenOverTheLan() = blocking {
        val f = form()
        val req = f.makeRequest("google", parentAppId = "dev.example.parent")
        val paid = async { req.awaitPaid() }
        var role: String? = "unset"
        val answered = phone().answerCode(codeOf(req), own("subject-A"), { role = it; true }) { nonce, _ -> paid(nonce) }
        assertEquals(LocalAnswered.Taken, answered)
        assertEquals("monthly", paid.await().productId)
        assertNull(role) // no keyholes: the hello carried no key and role
        assertEquals("monthly", f.paidUntil()!!.productId)
        assertEquals("request_gone", failure { f.take(makeReturnLink("dev.example.wanting", codeOf(req).qr.id, codeOf(req).qr.key, "{}")) }.code) // the request is used up
    }

    // ---- the same-phone path: no taken over the LAN, then the return link, then take

    private fun deadPort(): Int = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
    private fun withPort(c: LocalCode, port: Int) = LocalCode(LocalQr(c.qr.id, c.qr.key, c.qr.addresses, port, null), c.token, c.deviceKey, c.role, c.wantingAppId)

    @Test fun withNothingListeningTheAnswerIsAReturnLinkAndTakeSucceedsOnce() = blocking {
        val f = form()
        val req = f.makeRequest("google", parentAppId = "dev.example.parent")
        val paid = async { req.awaitPaid() }
        val answered = phone().answerCode(withPort(codeOf(req), deadPort()), own("subject-A"), { true }) { nonce, _ -> paid(nonce) }
        val link = (answered as LocalAnswered.ReturnLink).link
        assertEquals("not_answering", answered.cause) // 1.61: the address is in the phone's own network and nothing answered
        assertTrue(link.startsWith("https://login-billing.kitepon.dev/join/dev.example.wanting#lbr1:") && isReturnQR(link) && isLibraryQR(link))
        assertEquals("monthly", f.take(link).paid!!.productId)
        assertEquals("monthly", paid.await().productId) // awaitPaid answers the same
        assertEquals("monthly", f.paidUntil()!!.productId)
        assertEquals("request_gone", failure { f.take(link) }.code) // a second take
    }

    @Test fun aSuspendedListenerThatNeverAnswersEndsInTheReturnLinkToo() = blocking {
        val f = form()
        val req = f.makeRequest("google")
        val silent = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")) // accepts at the kernel and never reads: the app is suspended
        val started = System.nanoTime()
        val answered = silent.use { phone().answerCode(withPort(codeOf(req), it.localPort), own("subject-A"), { true }) { nonce, _ -> paid(nonce) } }
        assertTrue("waited about quickMs, not the 60 s read timeout", (System.nanoTime() - started) / 1_000_000 < 5_000)
        assertEquals("monthly", f.take((answered as LocalAnswered.ReturnLink).link).paid!!.productId)
        assertEquals("not_answering", answered.cause)
    }

    @Test fun aWantingDeviceThatClosesAfterTheReplyIsDeviceRefusedNotALink() = blocking {
        val f = form()
        val req = f.makeRequest("google")
        val c = codeOf(req)
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        Thread { runCatching { server.use { sv -> sv.accept().use { s ->
            s.soTimeout = 5_000
            LocalFrames.read(s.getInputStream(), c.qr.key, c.qr.id, "open")
            s.getOutputStream().apply { write(LocalFrames.seal(c.qr.key, c.qr.id, "hello", "{\"v\":1}")); flush() }
            LocalFrames.read(s.getInputStream(), c.qr.key, c.qr.id, "reply")
        } } } }.apply { isDaemon = true; start() }
        assertEquals("device_refused", failure { phone().answerCode(withPort(c, server.localPort), own("subject-A"), { true }) { nonce, _ -> paid(nonce) } }.code)
    }

    // 1.61 (0.25.1): a code whose address is the phone's own: the wanting app is on this phone: no connect, no wait, no cause
    @Test fun aCodeOfThisVeryPhoneIsAReturnLinkAtOnceWithNoLanTryAndNoCause() = blocking {
        val f = form()
        val req = f.makeRequest("google")
        val watch = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).apply { soTimeout = 300 } // what the code's address would reach if the phone tried
        val own = LocalConnector(connectTimeoutMs = 300, readTimeoutMs = 5_000, quickMs = 400, networks = PhoneNetworks { listOf(InetAddress.getByName("127.0.0.1") to 8) })
        val started = System.nanoTime()
        val answered = watch.use { w ->
            val a = phone(own).answerCode(withPort(codeOf(req), w.localPort), own("subject-A"), { true }) { nonce, _ -> paid(nonce) }
            assertTrue("no connection was made", try { w.accept(); false } catch (_: java.net.SocketTimeoutException) { true })
            a
        }
        assertTrue("no wait for a hello", (System.nanoTime() - started) / 1_000_000 < 3_000)
        assertNull((answered as LocalAnswered.ReturnLink).cause)
        assertEquals("monthly", f.take(answered.link).paid!!.productId)
        // no way back: nothing to give
        val noW = form(appId = null).makeRequest("google", parentAppId = "dev.example.parent")
        assertEquals("qr_invalid", failure { phone(own).answerCode(withPort(codeOf(noW), deadPort(), ), own("subject-A"), { true }) { nonce, _ -> paid(nonce) } }.code)
    }

    @Test fun noWantingAppIdMeansNoLink() = blocking {
        val req = form(appId = null).makeRequest("google", parentAppId = "dev.example.parent")
        val c = codeOf(req)
        assertNull(c.wantingAppId)
        assertEquals("not_answering", failure { phone().answerCode(withPort(c, deadPort()), own("subject-A"), { true }) { nonce, _ -> paid(nonce) } }.code)
        assertEquals("unreachable_same_wifi", failure { phone(elsewhere).answerCode(withPort(c, deadPort()), own("subject-A"), { true }) { nonce, _ -> paid(nonce) } }.code)
    }

    // ---- 0.28.2: what the library saw, in counts only

    @Test fun theErrorsDetailAndTheLogCarryCountsOnlyAndTellNoNetworksFromAnotherNetwork() = blocking {
        val c = codeOf(form().makeRequest("google"))
        val dead = withPort(c, deadPort())
        val lines = mutableListOf<String>()
        // a code: the cause rides beside the return link and the log gets the line
        assertEquals("not_answering", (phone(log = { lines += it }).answerCode(dead, own("subject-A"), { true }) { n, _ -> paid(n) } as LocalAnswered.ReturnLink).cause)
        assertEquals("unreachable_same_wifi", (phone(elsewhere, log = { lines += it }).answerCode(dead, own("subject-A"), { true }) { n, _ -> paid(n) } as LocalAnswered.ReturnLink).cause)
        assertEquals(listOf(
            "login-billing local: not_answering: phone networks v4=1 v6=0, qr addresses 1, inside 1, denied false",
            "login-billing local: unreachable_same_wifi: phone networks v4=1 v6=0, qr addresses 1, inside 0, denied false",
        ), lines)
        // a QR: the exception's detail, and the log too
        val qr = LocalQr(c.qr.id, c.qr.key, c.qr.addresses, deadPort(), null)
        lines.clear()
        assertEquals("phone networks v4=1 v6=0, qr addresses 1, inside 1, denied false", failure { LocalConnector(300, 5_000, 400, onLoopback).connect(qr) }.detail)
        assertEquals("phone networks v4=0 v6=0, qr addresses 1, inside 0, denied false", failure { LocalConnector(300, 5_000, 400, PhoneNetworks { emptyList() }).connect(qr) }.detail)
        assertEquals("unreachable_same_wifi", failure { phone(elsewhere, log = { lines += it }).answer(qr, own("subject-A"), { true }) { n, _ -> paid(n) } }.code)
        assertEquals(listOf("login-billing local: unreachable_same_wifi: phone networks v4=1 v6=0, qr addresses 1, inside 0, denied false"), lines)
        assertNull(noConnection(qr, onLoopback, denied = true).detail) // the platform's refusal needs no counts
        // never an address, a prefix or an interface name
        for (l in lines) assertFalse(l, Regex("""\d+\.\d+\.\d+\.\d+|/\d+|[0-9a-f]*:[0-9a-f]*:""").containsMatchIn(l.removePrefix("login-billing local: ")))
        assertEquals("phone networks v4=1 v6=1, qr addresses 1, inside 0, denied true", networkDiagnostic(qr, PhoneNetworks { listOf(InetAddress.getByName("10.9.9.9") to 24, InetAddress.getByName("fd00::1") to 64) }, true))
    }

    /** On the real machine (the CI runner; an Android device's own test is not run here): the networks are not empty and hold the address the default route leaves from. */
    @Test fun theNetworksOfThisMachineAreNotEmptyAndHoldTheDefaultRouteAddress() {
        val nets = PhoneNetworks.system.networks()
        val route = try { java.net.DatagramSocket().use { s -> s.connect(InetAddress.getByName("8.8.8.8"), 9); s.localAddress } } catch (_: Exception) { null } // nothing is sent
        if (route != null && !route.isAnyLocalAddress) {
            assertTrue("the machine has a route address and the networks are empty", nets.isNotEmpty())
            assertTrue("the route address is among the networks", nets.any { it.first.address.contentEquals(route.address) })
        }
        for ((_, prefix) in nets) assertTrue("a live interface has a real prefix", prefix in 1..128)
    }

    // ---- 1.61: the three causes and their texts

    @Test fun theThreeCausesAreToldApartAndTheirTextsAreTheVectors() = blocking {
        val c = codeOf(form().makeRequest("google"))
        val dead = withPort(c, deadPort())
        // a code: the cause rides beside the return link
        assertEquals("not_answering", (phone().answerCode(dead, own("subject-A"), { true }) { n, _ -> paid(n) } as LocalAnswered.ReturnLink).cause)
        assertEquals("unreachable_same_wifi", (phone(elsewhere).answerCode(dead, own("subject-A"), { true }) { n, _ -> paid(n) } as LocalAnswered.ReturnLink).cause)
        // a QR: the failure is the code itself
        val qr = LocalQr(c.qr.id, c.qr.key, c.qr.addresses, deadPort(), null)
        assertEquals("not_answering", failure { LocalConnector(300, 5_000, 400, onLoopback).connect(qr) }.code)
        assertEquals("unreachable_same_wifi", failure { LocalConnector(300, 5_000, 400, PhoneNetworks { emptyList() }).connect(qr) }.code)
        assertEquals("local_network_denied", noConnectionCode(qr, onLoopback, denied = true)) // denied wins over a network that holds the address
        assertTrue(isDeniedConnect(SecurityException()) && isDeniedConnect(java.net.ConnectException("connect failed: EPERM (Operation not permitted)")) && isDeniedConnect(java.io.IOException("Permission denied")))
        assertFalse(isDeniedConnect(java.net.ConnectException("Connection refused")) || isDeniedConnect(java.net.SocketTimeoutException("connect timed out")))
        val words = Json.parseToJsonElement(File(dir(), "vectors/words.json").readText()).jsonObject["codes"]!!.jsonObject
        assertEquals(setOf("local_network_denied", "not_answering", "unreachable_same_wifi"), words.keys)
        for ((code, v) in words) assertEquals(code, v.jsonObject["ja"]!!.jsonPrimitive.content, LocalWords.ja(code))
        // 0.25.2: the Owner's ruling of 2026-11-24, 「Wi-Fiという表現は間違っていますね」: a wired PC on the same LAN qualifies, so no text says Wi-Fi
        for (code in words.keys) assertFalse(code, LocalWords.ja(code)!!.contains("Wi-Fi", ignoreCase = true) || LocalWords.ja(code)!!.contains("WiFi", ignoreCase = true))
        assertEquals("QRを出している端末と、同じネットワーク（同じLAN）につながっていません。両方を同じネットワークにつないでから、新しいQRを出して、もう一度読んでください。", LocalWords.ja("unreachable_same_wifi"))
        assertNull(LocalWords.ja("request_gone"))
    }

    @Test fun insideNetworkComparesTheFamilyAndThePrefixBits() {
        fun ip(s: String) = InetAddress.getByName(s)
        assertTrue(insideNetwork(ip("192.168.1.20"), ip("192.168.1.7") to 24))
        assertFalse(insideNetwork(ip("192.168.2.20"), ip("192.168.1.7") to 24))
        assertTrue(insideNetwork(ip("192.168.2.20"), ip("192.168.1.7") to 16))
        assertTrue(insideNetwork(ip("10.0.0.130"), ip("10.0.0.129") to 25) && !insideNetwork(ip("10.0.0.5"), ip("10.0.0.129") to 25))
        assertTrue(insideNetwork(ip("fd12:3456:789a::5"), ip("fd12:3456:789a::1") to 64) && !insideNetwork(ip("fd12:3456:789b::5"), ip("fd12:3456:789a::1") to 64))
        assertFalse(insideNetwork(ip("192.168.1.20"), ip("fd12:3456:789a::1") to 64)) // another family
        assertTrue(insideNetwork(ip("8.8.8.8"), ip("1.2.3.4") to 0)) // a /0 holds everything of its family
    }

    @Test fun aNonePurchaseIsTakenOverTheLanAndAReturnedOneEndsNotPaid() = blocking {
        val f = form()
        val req = f.makeRequest("google")
        val c = codeOf(req)
        val link = (phone().answerCode(withPort(c, deadPort()), own("subject-A"), { true }) { nonce, _ -> PhoneReply("none", pt = google("subject-A", nonce)) } as LocalAnswered.ReturnLink).link
        val o = f.take(link) // 1.63: a none reply is an outcome of take, not a throw
        assertTrue(!o.joined && o.paid == null && o.refused == null)
        assertEquals("not_paid", failure { req.awaitPaid().let {} }.code) // awaitPaid is unchanged
    }

    // 1.63: take answers the same outcome as awaitOutcome: a refused proof after the add is joined with refused, never a throw
    @Test fun takeAnswersTheSameOutcomeAsAwaitOutcome() = blocking {
        val childKey = jca(); val parentKey = jca()
        for (case in listOf("refused", "paid", "none")) {
            val f = form(keyholes = kh(childKey)); val req = f.makeRequest("google")
            val reply: (String) -> PhoneReply = when (case) {
                "refused" -> { n -> paid(n).let { PhoneReply("google", data = playOther["data"]!!.jsonPrimitive.content, sig = playOther["sig"]!!.jsonPrimitive.content, pt = it.pt) } }
                "paid" -> { n -> paid(n) }
                else -> { n -> PhoneReply("none", pt = google("subject-A", n)) }
            }
            val link = (phone(keyholes = kh(parentKey)).answerCode(withPort(parseCode(req.boundCode()) { true }, deadPort()), own("subject-A"), { true }) { n, _ -> reply(n) } as LocalAnswered.ReturnLink).link
            val o = f.take(link)
            assertTrue(case, o.joined); assertEquals(case, parentKey.pub(), o.add!!.signer)
            assertEquals(case, if (case == "refused") "not_this_app" else null, o.refused)
            assertEquals(case, if (case == "paid") "monthly" else null, o.paid?.productId)
            val again = req.awaitOutcome() // the same answer, also after take
            assertEquals(case, o.refused, again.refused); assertEquals(case, o.paid?.productId, again.paid?.productId); assertEquals(case, o.joined, again.joined)
        }
    }

    // ---- take's refusals

    @Test fun takeRefusesAnotherRequestsReplyAnotherKeyAnotherAccountAndGarbage() = blocking {
        val f = form()
        val req = f.makeRequest("google")
        val other = form().makeRequest("google")
        val c = codeOf(req); val o = codeOf(other)
        val goodReply = """{"v":1,"id":"${c.qr.id}","s":"none"}"""
        assertEquals("qr_invalid", failure { f.take("not a link") }.code)
        assertEquals("qr_invalid", failure { f.take(makeCode("dev.example.parent", c.qr.id, c.qr.key, c.qr.addresses, c.qr.port, "a.b.c", null, null, null)!!) }.code) // a code is not a return
        assertEquals("request_gone", failure { f.take(makeReturnLink("dev.example.wanting", o.qr.id, o.qr.key, goodReply)) }.code) // another request's id
        assertEquals("sealed_invalid", failure { f.take(makeReturnLink("dev.example.wanting", c.qr.id, o.qr.key, goodReply)) }.code) // sealed under another key
        assertEquals("request_invalid", failure { f.take(makeReturnLink("dev.example.wanting", c.qr.id, c.qr.key, "{}")) }.code)
        assertEquals("request_gone", failure { f.take(makeReturnLink("dev.example.wanting", c.qr.id, c.qr.key, """{"v":1,"id":"${o.qr.id}","s":"none"}""")) }.code) // names another request
    }

    @Test fun aReplyOfAnotherAccountIsOtherAccountAndTheRequestIsGone() = blocking {
        val f = form()
        val req = f.makeRequest("google")
        val c = codeOf(req)
        // the phone itself refuses another account; a hand-made reply with another account's pt is accept's other_account
        val reply = kotlinx.serialization.json.buildJsonObject {
            put("v", 1); put("id", c.qr.id); put("s", "google"); put("data", playOk["data"]!!.jsonPrimitive.content); put("sig", playOk["sig"]!!.jsonPrimitive.content)
            put("pt", google("subject-B", localNonce("lbp2", c.qr.id)))
        }.toString()
        assertEquals("other_account", failure { f.take(makeReturnLink("dev.example.wanting", c.qr.id, c.qr.key, reply)) }.code)
        assertEquals("request_gone", failure { f.take(makeReturnLink("dev.example.wanting", c.qr.id, c.qr.key, reply)) }.code)
    }

    @Test fun takeOnAClosedOrSignedOutRequestIsRequestGone() = blocking {
        val f = form()
        val req = f.makeRequest("google")
        val c = codeOf(req)
        val link = (phone().answerCode(withPort(c, deadPort()), own("subject-A"), { true }) { nonce, _ -> paid(nonce) } as LocalAnswered.ReturnLink).link
        req.close()
        assertEquals("request_gone", failure { f.take(link) }.code)
        val req2 = f.makeRequest("google"); val c2 = codeOf(req2)
        val link2 = (phone().answerCode(withPort(c2, deadPort()), own("subject-A"), { true }) { nonce, _ -> paid(nonce) } as LocalAnswered.ReturnLink).link
        f.signOutLocal()
        assertEquals("request_gone", failure { f.take(link2) }.code)
    }

    // ---- the form's own routing of a text (private addresses only reach it)

    @Test fun answerRoutesACodeAndNeverAReturnLink() = blocking {
        val f = form(addresses = lan)
        val req = f.makeRequest("google", parentAppId = "dev.example.parent")
        assertTrue(isCodeQR(req.code!!) && isLibraryQR(req.code!!))
        val paid = async { req.awaitPaid() }
        val phoneForm = LocalForm(config(null), null, null, MemoryPassStore().also { it.set("""{"p":"google","sub":"subject-A"}""") }, jwks, lan, TestClock(now0), connector = quick)
        val answered = phoneForm.answer(req.code!!, { true }) { nonce, _ -> paid(nonce) }
        val link = (answered as LocalAnswered.ReturnLink).link // 192.168.1.20 does not answer here
        assertEquals("qr_invalid", failure { phoneForm.answer(link, { true }) { _, _ -> error("not asked") } }.code) // a return link is take's, never answer's
        assertEquals("monthly", f.take(link).paid!!.productId)
        assertEquals("monthly", paid.await().productId)
    }
}
