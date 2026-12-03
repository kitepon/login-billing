package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.HttpURLConnection
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.time.Duration

/** Contract 1.46: Apple's web sign-in on a device that is not Apple's: the authorize URL, and what the library's return page POSTs back to the loopback return. */
class AppleWebTokensTest {
    private val web = AppleWeb("dev.example.app.web", "https://login-billing.example/apple-return")

    private class Seen {
        var url: URI? = null
        @Volatile var posted: Int? = null
        /** The browser thread records the answer after the token is already back, so wait for it (up to 5 s) instead of racing it. */
        fun awaitPosted(): Int? { repeat(200) { posted?.let { return it }; Thread.sleep(25) }; return posted }
    }

    /** The test's browser: parses the authorize URL and, as the return page does, POSTs [fields] and a state ([state] maps the URL's state to the states to send, one POST each) to 127.0.0.1:<port of state>/<token of state>. */
    private fun browser(seen: Seen, state: ((String) -> List<String>) = { listOf(it) }, fields: (String) -> Map<String, String>): (String) -> Unit = { url ->
        seen.url = URI(url)
        val q = URI(url).rawQuery.split('&').associate { it.substringBefore('=') to URLDecoder.decode(it.substringAfter('='), Charsets.UTF_8) }
        Thread {
            val (token, port) = q["state"]!!.split('.')
            for (st in state(q["state"]!!)) {
                val body = (fields(q["nonce"]!!) + ("state" to st)).entries.joinToString("&") { "${it.key}=" + URLEncoder.encode(it.value, Charsets.UTF_8) }
                val c = URI("http://127.0.0.1:$port/$token").toURL().openConnection() as HttpURLConnection
                c.requestMethod = "POST"; c.doOutput = true
                c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                c.outputStream.use { it.write(body.toByteArray()) }
                seen.posted = c.responseCode
                runCatching { c.inputStream.readBytes() }
            }
        }.apply { isDaemon = true; start() }
    }

    private fun query(u: URI) = u.rawQuery.split('&').associate { it.substringBefore('=') to it.substringAfter('=') }

    @Test fun theAuthorizeUrlIsAppleWebSignInWithNoScopeAndTheTokenIsReturned() = runBlocking {
        val seen = Seen()
        val source = appleWebTokens(web, browser(seen) { mapOf("id_token" to "the.apple.token") })
        assertEquals("the.apple.token", source.token("NONCE-1"))
        val u = seen.url!!
        assertEquals("https://appleid.apple.com/auth/authorize", u.scheme + "://" + u.host + u.path)
        val q = query(u)
        assertEquals("code%20id_token", q["response_type"]) // a space is %20, never +
        assertEquals("fragment", q["response_mode"])
        assertEquals("dev.example.app.web", q["client_id"])
        assertEquals("https%3A%2F%2Flogin-billing.example%2Fapple-return", q["redirect_uri"])
        assertEquals("NONCE-1", q["nonce"])
        assertNull("no scope", q["scope"])
        val state = URLDecoder.decode(q["state"], Charsets.UTF_8)
        assertTrue(state, Regex("[A-Za-z0-9_-]{16,64}\\.\\d{1,5}").matches(state))
        assertEquals(200, seen.awaitPosted())
    }

    @Test fun thePersonsCancelIsSigninCancelled() = runBlocking {
        val source = appleWebTokens(web, browser(Seen()) { mapOf("error" to "user_cancelled_authorize") })
        val e = assertThrows(LoginBillingException::class.java) { runBlocking { source.token("n") } }
        assertEquals("signin_cancelled", e.code)
        assertNull(e.detail)
    }

    @Test fun anotherErrorIsSigninFailedWithItsCodeAsTheDetailWhenItIsAPlainCode() = runBlocking {
        val e = assertThrows(LoginBillingException::class.java) { runBlocking { appleWebTokens(web, browser(Seen()) { mapOf("error" to "invalid_request") }).token("n") } }
        assertEquals("signin_failed", e.code)
        assertEquals("invalid_request", e.detail)
        for (odd in listOf("Invalid Request", "x".repeat(65), "a.b.c", "tok3n")) { // not a plain code: no detail
            val f = assertThrows(LoginBillingException::class.java) { runBlocking { appleWebTokens(web, browser(Seen()) { mapOf("error" to odd) }).token("n") } }
            assertEquals("signin_failed", f.code); assertNull(odd, f.detail)
        }
    }

    @Test fun noIdTokenIsSigninFailed() = runBlocking {
        for (fields in listOf(emptyMap(), mapOf("id_token" to ""), mapOf("id_token" to "", "error" to ""))) {
            val e = assertThrows(LoginBillingException::class.java) { runBlocking { appleWebTokens(web, browser(Seen()) { fields }).token("n") } }
            assertEquals("signin_failed", e.code); assertNull(e.detail)
        }
    }

    @Test fun aPostWithAnotherStateIsIgnoredThenTheRightOneIsAccepted() = runBlocking {
        val seen = Seen()
        val source = appleWebTokens(web, browser(seen, state = { listOf("AAAAAAAAAAAAAAAAAAAAAA." + it.substringAfter('.'), it.substringBefore('.') + ".1", it) }) { mapOf("id_token" to "good.token.here") })
        assertEquals("good.token.here", source.token("n"))
        assertEquals(200, seen.awaitPosted())
    }

    @Test fun nothingInTheTimeoutIsReturnNotReceived() = runBlocking {
        val e = assertThrows(LoginBillingException::class.java) { runBlocking { appleWebTokens(web, { }, Duration.ofMillis(300)).token("n") } }
        assertEquals("return_not_received", e.code)
    }

    @Test fun theConfigTakesAnAppleWebOnlyWithAnHttpsReturnAndItsServicesIdAmongTheAudiences() {
        assertEquals("dev.example.app.web", LocalConfig(listOf("a", "dev.example.app.web"), appleWeb = web).appleWeb!!.servicesId)
        assertNull(LocalConfig(listOf("a")).appleWeb)
        assertThrows(IllegalArgumentException::class.java) { LocalConfig(listOf("a"), appleWeb = web) } // the Services ID is not an audience
        for (bad in listOf("http://login-billing.example/r", "login-billing.example/r", "https:///r", "ftp://x/r", "")) {
            assertThrows(bad, IllegalArgumentException::class.java) { AppleWeb("a", bad) }
        }
    }

    // 1.46: each Apple return writes one line to the app's own log: the time, the fields that arrived, Apple's code; never the token, the code or a subject.
    @Test fun eachReturnLogsOneLineWithNoTokenOrSubject() = runBlocking {
        val lines = mutableListOf<String>()
        val at = java.time.Instant.parse("2026-11-24T03:00:00Z")
        val clock = java.time.Clock.fixed(at, java.time.ZoneOffset.UTC)
        appleWebTokens(web, browser(Seen()) { mapOf("id_token" to "eyJ.secret-token.sig", "code" to "c-secret") }, log = { lines += it }, clock = clock).token("n1")
        runCatching { appleWebTokens(web, browser(Seen()) { mapOf("error" to "Bad <b>") }, log = { lines += it }, clock = clock).token("n2") }
        assertEquals(listOf("login-billing apple return 2026-11-24T03:00:00Z fields=id_token,state", "login-billing apple return 2026-11-24T03:00:00Z fields=state,error error=other"), lines)
        assertTrue(lines.none { "secret" in it })
    }
}
