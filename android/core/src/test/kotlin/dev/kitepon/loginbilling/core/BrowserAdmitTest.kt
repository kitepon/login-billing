package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/** Contract 1.57: the phone's answer to a browser's QR, against a product server (MockWebServer) that sees the admit as the real one would. */
class BrowserAdmitTest : ServerTest() {
    private val appId = "dev.example.app"
    private val aud = "web-client.apps.googleusercontent.com"
    private val now = 1_795_000_000_000L
    private val clock = Clock.fixed(Instant.ofEpochMilli(now), ZoneOffset.UTC)
    private val origin = Keyholes.origin(server.url("/").toString())!!

    private val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    private val jwks = JwksFetcher {
        val pub = rsa.public as RSAPublicKey
        fun b(n: java.math.BigInteger) = Binding.b64u(n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray())
        listOf(Jwk("k1", b(pub.modulus), b(pub.publicExponent)))
    }

    private fun jwt(iss: String, sub: String, nonce: String, at: Instant, audience: String) : String {
        fun enc(s: String) = Binding.b64u(s.toByteArray())
        val head = enc("""{"alg":"RS256","kid":"k1"}""")
        val body = enc("""{"iss":"$iss","aud":"$audience","sub":"$sub","iat":${at.epochSecond - 60},"exp":${at.epochSecond + 3000},"nonce":"$nonce"}""")
        val sig = Signature.getInstance("SHA256withRSA").apply { initSign(rsa.private); update("$head.$body".toByteArray()) }.sign()
        return "$head.$body.${Binding.b64u(sig)}"
    }

    private val id = Binding.b64u(randomBytes(16))
    private val browserKey = Keyholes.newSoftwareKey().second
    private fun nonce(id: String = this.id, key: String = browserKey) = localNonce("lbw1", "$id|$key")
    private fun issuer(provider: String) = if (provider == "apple") "https://appleid.apple.com" else "https://accounts.google.com"

    // 1.59: the browser's consent travels in the QR; the phone does not check it (the server does), it carries it unchanged
    private val consentExp = now + 600_000
    private val consentS = Binding.b64u(randomBytes(64))

    private fun qr(provider: String = "google", sub: String = "subject-A", nonce: String = nonce(), at: Instant = clock.instant(), audience: String = aud, id: String = this.id, token: String? = null, app: String = appId) =
        "${JOIN_PREFIX}$app#lbw1:$id.$browserKey.$provider.$consentExp.$consentS.${token ?: jwt(issuer(provider), sub, nonce, at, audience)}"

    private val phoneKeys = MemoryDeviceKeys().also { it.keyFor("google", "subject-A") }
    private val client = KeyholeClient(origin, appId, phoneKeys, wire, clock)
    private val phoneKey = phoneKeys.current()!!.pub()
    private fun phone(keyholes: LocalKeyholes? = LocalKeyholes(appId, phoneKeys, admit = client)) =
        LocalPhone(listOf(aud, "apple-services.example"), jwks, clock, keyholes = keyholes)

    private fun own(provider: String? = "google", sub: String = "subject-A"): () -> Pair<String, String>? = { provider?.let { it to sub } }

    private fun admitted(req: RecordedRequest) {
        assertEquals("POST", req.method)
        assertEquals("/auth/v1/keys/admit", req.url.encodedPath)
        // The server's view: the header's text rebuilt from the request and verified with the phone's own key.
        val (k, t, n, s) = Regex("^v1 k=(\\S+) t=(\\d+) n=(\\S+) s=(\\S+)$").matchEntire(req.headers[KEYHOLE_HEADER]!!)!!.destructured
        assertEquals(phoneKey, k)
        val path = req.url.encodedPath + (req.url.encodedQuery?.let { "?$it" } ?: "")
        assertTrue(Keyholes.verify(k, Keyholes.reqText(appId, k, "POST", path, req.body!!.toByteArray(), origin, t.toLong(), n), s))
        val sent = req.json()["add"]!!.jsonObject
        val add = Add(sent["key"]!!.jsonPrimitive.content, sent["role"]!!.jsonPrimitive.content, sent["issued"]!!.jsonPrimitive.long, sent["signer"]!!.jsonPrimitive.content, sent["s"]!!.jsonPrimitive.content)
        assertTrue(Keyholes.verifyAdd(appId, add))
        assertEquals(browserKey, add.key); assertEquals("child", add.role); assertEquals(phoneKey, add.signer); assertEquals(now, add.issued)
        // 1.59: the consent of the QR, unchanged, beside the add
        val consent = req.json()["consent"]!!.jsonObject
        assertEquals(listOf("id", "exp", "s"), consent.keys.toList())
        assertEquals(id, consent["id"]!!.jsonPrimitive.content); assertEquals(consentExp, consent["exp"]!!.jsonPrimitive.long); assertEquals(consentS, consent["s"]!!.jsonPrimitive.content)
    }

    @Test fun aGoogleBrowserIsAdmittedAsAChild() = runBlocking {
        server.enqueue(reply(200, """{"entry":"E","role":"child"}"""))
        var asked: String? = null
        assertEquals(LocalAnswered.Taken, phone().answerBrowser(qr(), own()) { asked = it; true })
        assertEquals("child", asked)
        admitted(server.takeRequest())
        assertEquals(1, server.requestCount)
    }

    @Test fun anAppleBrowserIsAdmittedForAnApplePhone() = runBlocking {
        val keys = MemoryDeviceKeys().also { it.keyFor("apple", "apple-sub") }
        val c = KeyholeClient(origin, appId, keys, wire, clock)
        server.enqueue(reply(200, """{"entry":"E","role":"child"}"""))
        val p = phone(LocalKeyholes(appId, keys, admit = c))
        assertEquals(LocalAnswered.Taken, p.answerBrowser(qr("apple", "apple-sub", audience = "apple-services.example"), own("apple", "apple-sub")) { true })
        val req = server.takeRequest()
        assertEquals(keys.current()!!.pub(), Regex("k=(\\S+)").find(req.headers[KEYHOLE_HEADER]!!)!!.groupValues[1])
        assertEquals(1, server.requestCount)
    }

    @Test fun whatTheTokenOrThePhoneRefusesIsRefusedBeforeAnythingIsAskedOrSent() = runBlocking {
        val other = Binding.b64u(randomBytes(16))
        val cases = listOf(
            Triple("another account", qr(sub = "subject-B"), "other_account"),
            Triple("another provider", qr("apple", audience = "apple-services.example"), "other_account"),
            Triple("expired token", qr(at = clock.instant().minusSeconds(4000)), "request_expired"),
            Triple("nonce of another request", qr(nonce = nonce(id = other)), "other_request"),
            Triple("nonce of another key", qr(nonce = nonce(key = Keyholes.newSoftwareKey().second)), "other_request"),
            Triple("another audience", qr(audience = "someone-else.apps.googleusercontent.com"), "request_invalid"),
            Triple("not a token", qr(token = "a.b.c"), "request_invalid"),
            Triple("not a browser qr", "lbw1:x", "qr_invalid"),
        )
        for ((name, text, code) in cases) {
            assertEquals(name, code, failure { phone().answerBrowser(text, own()) { error("not asked") } }.code)
        }
        assertEquals("signin_required", failure { phone().answerBrowser(qr(), own(null)) { error("not asked") } }.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun aLinkOfAnotherAppIsWrongAppBeforeTheTokenIsLookedAtOrAnythingIsAsked() = runBlocking {
        assertEquals("wrong_app", failure { phone().answerBrowser(qr(app = "dev.other.app", token = "a.b.c"), own()) { error("not asked") } }.code)
        assertEquals("wrong_app", failure { phone().answerBrowser(qr(app = "dev.other.app"), own()) { error("not asked") } }.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun aQrWithNoConsentIsQrInvalid() = runBlocking {
        val old = "${JOIN_PREFIX}$appId#lbw1:$id.$browserKey.google.${jwt(issuer("google"), "subject-A", nonce(), clock.instant(), aud)}" // the form of 0.24.0
        assertEquals("qr_invalid", failure { phone().answerBrowser(old, own()) { error("not asked") } }.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun aSignInThatChangesWhileTheConfirmIsOpenSendsNothing() = runBlocking {
        val who = arrayOf("subject-A")
        assertEquals("other_account", failure { phone().answerBrowser(qr(), { "google" to who[0] }) { who[0] = "subject-B"; true } }.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun aDeclinedConfirmSendsNothing() = runBlocking {
        assertEquals(LocalAnswered.Declined, phone().answerBrowser(qr(), own()) { false })
        assertEquals(0, server.requestCount)
    }

    @Test fun aPhoneWithNoKeyForItsAccountSendsNothing() = runBlocking {
        val empty = MemoryDeviceKeys()
        val other = MemoryDeviceKeys().also { it.keyFor("google", "subject-B") }
        for (keys in listOf(empty, other)) {
            val p = phone(LocalKeyholes(appId, keys, admit = client))
            assertEquals("no_key", failure { p.answerBrowser(qr(), own()) { true } }.code)
        }
        assertEquals(0, server.requestCount)
    }

    @Test fun withoutAnAdmitTheAnswerIsAdmitMissing() = runBlocking {
        for (kh in listOf(null, LocalKeyholes(appId, phoneKeys))) {
            assertEquals("admit_missing", failure { phone(kh).answerBrowser(qr(), own()) { error("not asked") } }.code)
        }
        assertEquals(0, server.requestCount)
    }

    @Test fun theServersRefusalIsTheCode() = runBlocking {
        server.enqueue(reply(403, """{"error":"signer_not_parent"}"""))
        val e = failure { phone().answerBrowser(qr(), own()) { true } }
        assertEquals("signer_not_parent", e.code)
        assertEquals(403, e.status)
    }

    // A trailing lambda is the leave (the idiom before 1.57), with admit = client given by name: both are used by one form.
    @Test fun aTrailingLambdaStillBindsToLeaveWhileAdmitIsTheClient() = runBlocking {
        val left = mutableListOf<String>()
        val store = MemoryPassStore().also { it.set("""{"p":"google","sub":"subject-A"}""") }
        var who = "subject-A"
        val form = LocalForm(LocalConfig(listOf(aud)), GoogleTokenSource { n -> jwt(issuer("google"), who, n, clock.instant(), aud) }, null, store, jwks, clock = clock,
            keyholes = LocalKeyholes(appId, phoneKeys, admit = client) { left += it.pub() })
        server.enqueue(reply(200, """{"entry":"E","role":"child"}"""))
        assertEquals(LocalAnswered.Taken, form.answer(qr(), { true }) { _, _ -> error("no purchase is asked") })
        admitted(server.takeRequest())
        assertTrue(left.isEmpty())
        who = "subject-B"
        form.signInLocal("google")
        assertEquals(listOf(phoneKey), left)
    }

    @Test fun theLocalFormRoutesABrowsersTextToIt() = runBlocking {
        val store = MemoryPassStore().also { it.set("""{"p":"google","sub":"subject-A"}""") }
        val form = LocalForm(LocalConfig(listOf(aud)), null, null, store, jwks, clock = clock, keyholes = LocalKeyholes(appId, phoneKeys, admit = client))
        server.enqueue(reply(200, """{"entry":"E","role":"child"}"""))
        assertEquals(LocalAnswered.Taken, form.answer(qr(), { true }) { _, _ -> error("no purchase is asked") })
        admitted(server.takeRequest())
        server.enqueue(reply(200, """{"entry":"E","role":"child"}"""))
        var role: String? = "none"
        assertEquals(LocalAnswered.Taken, form.answerWithRole(qr(), { role = it; true }) { _, _ -> error("no purchase is asked") })
        assertEquals("child", role)
        assertEquals(LocalAnswered.Declined, form.answer(qr(), { false }) { _, _ -> error("no purchase is asked") })
        assertEquals("qr_invalid", failure { form.answer("lbq4:nope", { true }) { _, _ -> error("not asked") } }.code)
        assertEquals(2, server.requestCount)
    }
}
