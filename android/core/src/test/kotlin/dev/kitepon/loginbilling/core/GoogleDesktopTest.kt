package dev.kitepon.loginbilling.core

import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Socket
import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import java.time.Duration
import kotlin.concurrent.thread

/** 0.21.2 (contract 10, 1.37, 1.48): Google's flow for desktop apps on the JVM, as the .NET desktop part has it. */
class GoogleDesktopTest {
    private fun params(query: String) = query.split('&').filter { it.isNotEmpty() }.associate { p -> p.substringBefore('=').let { URLDecoder.decode(it, Charsets.UTF_8) } to URLDecoder.decode(p.substringAfter('=', ""), Charsets.UTF_8) }

    private fun get(redirect: String, query: String): String = URI(redirect).let { u ->
        Socket("127.0.0.1", u.port).use { s ->
            s.soTimeout = 15_000
            s.getOutputStream().apply { write("GET ${u.path}?$query HTTP/1.1\r\nHost: ${u.authority}\r\n\r\n".toByteArray()); flush() }
            s.getInputStream().readBytes().decodeToString()
        }
    }

    /** A browser that first sends a return with no state and one with another state (both 404, the wait goes on), then Google's return [answer] with the right state. */
    private class Run(val answer: (state: String) -> String) {
        var authorize: Map<String, String> = emptyMap()
        val strays = mutableListOf<String>()
        var posted: Map<String, String> = emptyMap()
    }

    private fun run(google: GoogleDesktop, r: Run, tokenAnswer: Pair<Int, String>): String = runBlocking {
        val source = googleDesktopTokens(google, { url ->
            r.authorize = params(url.substringAfter('?'))
            val redirect = r.authorize["redirect_uri"]!!
            thread {
                r.strays += get(redirect, "code=stray")
                r.strays += get(redirect, "code=stray&state=AAAAAAAAAAAAAAAAAAAAAA")
                get(redirect, r.answer(r.authorize["state"]!!))
            }
        }, Duration.ofSeconds(20), TokenPost { url, form -> assertEquals("https://oauth2.googleapis.com/token", url); r.posted = params(form); tokenAnswer })
        source.token("NONCE-of-the-request")
    }

    @Test fun theFlowIsPkceS256OpenidWithTheNonceAndTheReturnCountsOnlyWithItsState() {
        val r = Run { state -> "code=the-code&state=$state&scope=openid" }
        val token = run(GoogleDesktop("desktop-client.apps.googleusercontent.com", "the-secret"), r, 200 to """{"id_token":"ID.TOKEN.X","access_token":"a"}""")
        assertEquals("ID.TOKEN.X", token)
        val a = r.authorize
        assertEquals("desktop-client.apps.googleusercontent.com", a["client_id"]); assertEquals("code", a["response_type"]); assertEquals("openid", a["scope"])
        assertEquals("NONCE-of-the-request", a["nonce"]); assertEquals("S256", a["code_challenge_method"])
        assertTrue(a["redirect_uri"]!!.startsWith("http://127.0.0.1:"))
        assertEquals(22, a["state"]!!.length)
        // the stray returns (no state, another state) were 404 and did not end the wait
        assertEquals(2, r.strays.size); assertTrue(r.strays.all { it.startsWith("HTTP/1.1 404 ") })
        val p = r.posted
        assertEquals("the-code", p["code"]); assertEquals("authorization_code", p["grant_type"]); assertEquals(a["redirect_uri"], p["redirect_uri"])
        assertEquals("desktop-client.apps.googleusercontent.com", p["client_id"]); assertEquals("the-secret", p["client_secret"])
        val challenge = Binding.b64u(MessageDigest.getInstance("SHA-256").digest(p["code_verifier"]!!.toByteArray()))
        assertEquals(a["code_challenge"], challenge)
    }

    // F7: the blocking code exchange never runs on the caller's (UI) thread.
    @Test fun theCodeExchangeRunsOffTheCallersThread() {
        val ui = java.util.concurrent.Executors.newSingleThreadExecutor { Thread(it, "ui") }.asCoroutineDispatcher()
        var posted = ""
        ui.use {
            runBlocking(ui) {
                googleDesktopTokens(GoogleDesktop("c"), { url ->
                    val a = params(url.substringAfter('?'))
                    thread { get(a["redirect_uri"]!!, "code=c&state=${a["state"]}") }
                }, Duration.ofSeconds(20), TokenPost { _, _ -> posted = Thread.currentThread().name; 200 to """{"id_token":"T"}""" }).token("n")
            }
        }
        assertFalse("posted on $posted", posted.startsWith("ui"))
    }

    @Test fun noSecretGivenSendsNone() {
        val r = Run { state -> "code=c&state=$state" }
        run(GoogleDesktop("desktop-client"), r, 200 to """{"id_token":"T"}""")
        assertFalse(r.posted.containsKey("client_secret"))
        assertNull(GoogleDesktop("x", "s").toString().takeIf { it.contains("s\"") })
    }

    private fun code(block: () -> Unit): String = try { block(); "none" } catch (e: LoginBillingException) { e.code + (e.detail?.let { ":$it" } ?: "") }

    @Test fun theOutcomesAreTheDesktopParts() {
        assertEquals("signin_cancelled", code { run(GoogleDesktop("c"), Run { "error=access_denied&state=$it" }, 200 to "{}") })
        assertEquals("signin_failed", code { run(GoogleDesktop("c"), Run { "error=server_error&state=$it" }, 200 to "{}") })
        assertEquals("signin_failed", code { run(GoogleDesktop("c"), Run { "state=$it" }, 200 to "{}") })
        assertEquals("signin_failed:invalid_client", code { run(GoogleDesktop("c"), Run { "code=c&state=$it" }, 401 to """{"error":"invalid_client","error_description":"client_secret is missing."}""") })
        assertEquals("signin_failed", code { run(GoogleDesktop("c"), Run { "code=c&state=$it" }, 400 to """{"error":"Not A Word!"}""") })
        assertEquals("signin_failed", code { run(GoogleDesktop("c"), Run { "code=c&state=$it" }, 200 to """{"access_token":"a"}""") })
    }

    @Test fun noReturnInTimeIsReturnNotReceived() = runBlocking {
        val source = googleDesktopTokens(GoogleDesktop("c"), { }, Duration.ofMillis(300), TokenPost { _, _ -> error("no call") })
        assertEquals("return_not_received", try { source.token("n"); "none" } catch (e: LoginBillingException) { e.code })
    }
}
