package dev.kitepon.loginbilling

import dev.kitepon.loginbilling.core.AppleWeb
import dev.kitepon.loginbilling.core.AuthTabOpener
import dev.kitepon.loginbilling.core.AuthTabResult
import dev.kitepon.loginbilling.core.LoginBillingException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.HttpURLConnection
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder

/** Contract 1.78: the team proof's Apple source (the one AndroidLocal uses too) and one wait per sign-in. */
class AuthTabWaitTest {
    private val web = AppleWeb("dev.example.app.web", "https://login-billing.example/apple-return")

    private fun proof(tab: AuthTabOpener, browser: (String) -> Unit) =
        appleProof(androidAppleTokens(web, { throw AssertionError("no activity in this test") }, authTab = tab, openBrowser = browser))

    @Test fun aClosedTabEndsTheTeamProofAsCancelled() {
        val e = assertThrows(LoginBillingException::class.java) {
            runBlocking { withTimeout(5_000) { proof({ _, _, _ -> AuthTabResult.Cancelled }, { throw AssertionError("no Custom Tab") }).signIn("N") } }
        }
        assertEquals("signin_cancelled", e.code)
    }

    @Test fun withoutAnAuthTabTheTeamProofUsesTheCustomTabAndTheLoopback() = runBlocking {
        val token = proof({ _, _, _ -> AuthTabResult.Unavailable }) { url ->
            val state = URLDecoder.decode(URI(url).rawQuery.split('&').first { it.startsWith("state=") }.substringAfter('='), "UTF-8")
            val (path, port) = state.split('.')
            Thread {
                val c = URI("http://127.0.0.1:$port/$path").toURL().openConnection() as HttpURLConnection
                c.requestMethod = "POST"; c.doOutput = true
                c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                c.outputStream.use { it.write(("id_token=via.loopback&state=" + URLEncoder.encode(state, "UTF-8")).toByteArray()) }
                c.responseCode
            }.apply { isDaemon = true; start() }
        }.signIn("N")
        assertEquals("via.loopback", token)
    }

    @Test fun aScreenDestroyedWhileFinishingIsACancelAndARecreationKeepsWaiting() = runBlocking {
        var id = ""
        val answer = async(start = CoroutineStart.UNDISPATCHED) { AuthTabWaits.await { id = it } }
        AuthTabWaits.destroyed(id, finishing = false)
        assertFalse(AuthTabWaits.find(id)!!.result.isCompleted)
        AuthTabWaits.destroyed(id, finishing = true)
        assertSame(AuthTabResult.Cancelled, withTimeout(5_000) { answer.await() })
        assertNull(AuthTabWaits.find(id))
    }

    @Test fun aNewerSignInEndsTheFirstAndTheFirstsLateResultDoesNotEndTheSecond() = runBlocking {
        var first = ""; var second = ""
        val a = async(start = CoroutineStart.UNDISPATCHED) { AuthTabWaits.await { first = it } }
        val b = async(start = CoroutineStart.UNDISPATCHED) { AuthTabWaits.await { second = it } }
        // Before the first one resumes: its late result and destroy find only its own, already ended wait.
        AuthTabWaits.find(first)?.result?.complete(AuthTabResult.Returned("late"))
        AuthTabWaits.destroyed(first, finishing = true)
        assertSame(AuthTabResult.Cancelled, withTimeout(5_000) { a.await() })
        assertFalse(AuthTabWaits.find(second)!!.result.isCompleted)
        AuthTabWaits.find(second)!!.result.complete(AuthTabResult.Returned("mine"))
        assertEquals("mine", (withTimeout(5_000) { b.await() } as AuthTabResult.Returned).fragment)
    }

    @Test fun aScreenThatCannotStartLeavesNothing() {
        var id = ""
        assertThrows(IllegalStateException::class.java) { runBlocking { AuthTabWaits.await { id = it; throw IllegalStateException() } } }
        assertTrue(id.isNotEmpty())
        assertNull(AuthTabWaits.find(id))
    }
}
