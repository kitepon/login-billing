package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.HttpURLConnection
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.time.Duration

/** Contract 1.76: Apple's web sign-in through Chrome's Auth Tab: its result URL's fragment is the return, with the 1.46/1.48 checks unchanged. */
class AppleWebAuthTabTest {
    private val web = AppleWeb("dev.example.app.web", "https://login-billing.example/apple-return")

    private fun stateOf(url: String) = URLDecoder.decode(URI(url).rawQuery.split('&').first { it.startsWith("state=") }.substringAfter('='), Charsets.UTF_8)
    private fun fragment(vararg f: Pair<String, String>) = f.joinToString("&") { it.first + "=" + URLEncoder.encode(it.second, Charsets.UTF_8) }

    private fun source(opener: AuthTabOpener, browser: (String) -> Unit = { throw AssertionError("no Custom Tab expected") }) =
        appleWebTokens(web, browser, timeout = Duration.ofSeconds(5), authTab = opener)

    @Test fun theFragmentIsTheReturnAndTheTabEndsAtTheReturnUrlsHostAndPath() = runBlocking {
        var seen: Triple<String, String, String>? = null
        val t = source({ url, host, path -> seen = Triple(url, host, path); AuthTabResult.Returned(fragment("id_token" to "the.apple.token", "state" to stateOf(url), "code" to "c")) }).token("N")
        assertEquals("the.apple.token", t)
        assertEquals("login-billing.example", seen!!.second)
        assertEquals("/apple-return", seen!!.third)
        assertTrue(seen!!.first.startsWith("https://appleid.apple.com/auth/authorize?"))
    }

    @Test fun anotherOrMissingStateIsNotTheReturn() {
        for (f in listOf<(String) -> String?>({ fragment("id_token" to "t", "state" to "other.1") }, { fragment("id_token" to "t") }, { null })) {
            val e = assertThrows(LoginBillingException::class.java) { runBlocking { source({ url, _, _ -> AuthTabResult.Returned(f(stateOf(url))) }).token("N") } }
            assertEquals("return_not_received", e.code)
        }
    }

    @Test fun applesErrorsMapAsOnThePost() {
        val cancel = assertThrows(LoginBillingException::class.java) { runBlocking { source({ url, _, _ -> AuthTabResult.Returned(fragment("error" to "user_cancelled_authorize", "state" to stateOf(url))) }).token("N") } }
        assertEquals("signin_cancelled", cancel.code)
        val other = assertThrows(LoginBillingException::class.java) { runBlocking { source({ url, _, _ -> AuthTabResult.Returned(fragment("error" to "invalid_request", "state" to stateOf(url))) }).token("N") } }
        assertEquals("signin_failed", other.code); assertEquals("invalid_request", other.detail)
        val none = assertThrows(LoginBillingException::class.java) { runBlocking { source({ url, _, _ -> AuthTabResult.Returned(fragment("state" to stateOf(url))) }).token("N") } }
        assertEquals("signin_failed", none.code)
    }

    @Test fun thePersonClosingTheTabIsSigninCancelled() {
        val e = assertThrows(LoginBillingException::class.java) { runBlocking { source({ _, _, _ -> AuthTabResult.Cancelled }).token("N") } }
        assertEquals("signin_cancelled", e.code)
    }

    @Test fun noAuthTabOpensTheCustomTabAndTheLoopbackReturnCarriesIt() = runBlocking {
        var opened = false
        val t = source({ _, _, _ -> AuthTabResult.Unavailable }) { url ->
            opened = true
            val state = stateOf(url)
            Thread {
                val (token, port) = state.split('.')
                val c = URI("http://127.0.0.1:$port/$token").toURL().openConnection() as HttpURLConnection
                c.requestMethod = "POST"; c.doOutput = true
                c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                c.outputStream.use { it.write(("id_token=via.loopback&state=" + URLEncoder.encode(state, Charsets.UTF_8)).toByteArray()) }
                c.responseCode
            }.apply { isDaemon = true; start() }
        }.token("N")
        assertTrue(opened)
        assertEquals("via.loopback", t)
    }

    @Test fun theLoopbackReturnStillCarriesItWhileTheTabIsOpen() = runBlocking {
        val t = source({ url, _, _ ->
            val state = stateOf(url); val (token, port) = state.split('.')
            val c = URI("http://127.0.0.1:$port/$token").toURL().openConnection() as HttpURLConnection
            c.requestMethod = "POST"; c.doOutput = true
            c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            c.outputStream.use { it.write(("id_token=via.loopback&state=" + URLEncoder.encode(state, Charsets.UTF_8)).toByteArray()) }
            c.responseCode
            kotlinx.coroutines.delay(60_000); AuthTabResult.Cancelled
        }).token("N")
        assertEquals("via.loopback", t)
    }


    // F6: once the tab has answered, the loopback accept (up to 1 s) is not waited for.
    @Test fun theTabsAnswerDoesNotWaitForTheLoopbackAccept() = runBlocking {
        for (answer in listOf<(String) -> AuthTabResult>({ AuthTabResult.Returned(fragment("id_token" to "t", "state" to stateOf(it))) }, { AuthTabResult.Cancelled }, { AuthTabResult.Failed(2) })) {
            var answered = 0L
            runCatching { source({ url, _, _ -> kotlinx.coroutines.delay(100); answered = System.nanoTime(); answer(url) }).token("N") }
            val ms = (System.nanoTime() - answered) / 1_000_000
            assertTrue("waited $ms ms after the tab answered", ms < 500)
        }
    }

    @Test fun aFailedAuthTabEndsAtOnceWithoutASecondTabAndLogsOnlyTheCode() {
        val lines = ArrayList<String>(); var opened = false
        val started = System.nanoTime()
        val e = assertThrows(LoginBillingException::class.java) { runBlocking {
            appleWebTokens(web, { opened = true }, timeout = Duration.ofSeconds(30), log = { lines += it }, authTab = { _, _, _ -> AuthTabResult.Failed(2) }).token("N")
        } }
        assertEquals("return_not_received", e.code)
        assertEquals(2, e.reason)
        assertTrue("no second tab", !opened)
        assertTrue("at once, not after the timeout", System.nanoTime() - started < 10_000_000_000L)
        assertEquals(listOf("login-billing apple auth tab failed code=2"), lines)
    }
}
