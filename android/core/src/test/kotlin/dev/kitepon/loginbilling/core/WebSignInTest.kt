package dev.kitepon.loginbilling.core

import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.HttpURLConnection
import java.net.Socket
import java.net.URI

/** The loopback return of a browser sign-in (contract 1.20, 1.34). */
class WebSignInTest {
    private fun get(url: String): HttpURLConnection = (URI(url).toURL().openConnection() as HttpURLConnection).apply { connectTimeout = 2000; readTimeout = 2000 }

    @Test fun loopbackAnswersOneMatchingGetWithASelfContainedPageAndCloses() = runBlocking {
        val ret = LoopbackReturn()
        assertTrue(ret.address, Regex("^http://127\\.0\\.0\\.1:\\d+/[A-Za-z0-9_-]{22}$").matches(ret.address))
        val waiting = async(kotlinx.coroutines.Dispatchers.IO) { ret.await(10_000, "x") }
        val base = ret.address.substringBeforeLast('/')
        assertEquals(404, get("$base/favicon.ico").responseCode)
        val hit = get(ret.address + "?code=R%2D1&state=x")
        assertEquals(200, hit.responseCode)
        assertEquals("no-referrer", hit.getHeaderField("Referrer-Policy"))
        assertEquals("no-store", hit.getHeaderField("Cache-Control"))
        val page = hit.inputStream.readBytes().decodeToString()
        assertFalse("the page loads nothing from outside", page.contains("http"))
        assertTrue(page, page.contains("You are signed in")) // a PKCE return carries a code
        assertEquals(mapOf("code" to "R-1", "state" to "x"), waiting.await())
        assertTrue("closed after the hit", runCatching<Int> { get(ret.address).responseCode }.isFailure)
    }

    private val browserHead = "\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: ja\r\n\r\n"

    private fun request(ret: LoopbackReturn, code: String): Socket {
        val u = URI(ret.address)
        return Socket("127.0.0.1", u.port).apply {
            soTimeout = 10_000
            getOutputStream().write("GET ${u.path}?code=$code&state=x HTTP/1.1\r\nHost: ${u.authority}$browserHead".toByteArray())
        }
    }

    // t5d: a browser sends a whole head; a close with part of it unread resets the connection, which can take the page from the browser.
    @Test fun loopbackReadsTheWholeHeadAndClosesWithoutAReset() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(kotlinx.coroutines.Dispatchers.IO) { ret.await(10_000, "x") }
        request(ret, "R-2").use { s ->
            val page = s.getInputStream().readBytes().decodeToString()
            assertEquals(mapOf("code" to "R-2", "state" to "x"), waiting.await())
            assertTrue(page, page.startsWith("HTTP/1.1 200 "))
            Thread.sleep(200)
            // A reset already received makes this write fail; after a plain close it is accepted.
            assertTrue("closed without a reset", runCatching { s.getOutputStream().write(1); s.getOutputStream().flush() }.isSuccess)
            assertTrue("the icon is named inline, so the browser asks for nothing more", page.contains("<link rel=\"icon\" href=\"data:,\">"))
        }
    }

    @Test fun aSilentConnectionFirstIsDroppedAndTheWaitGoesOn() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(kotlinx.coroutines.Dispatchers.IO) { ret.await(20_000, "x") }
        Socket("127.0.0.1", URI(ret.address).port).use { // a browser's preconnected socket: open, silent
            request(ret, "R-3").use { assertEquals(mapOf("code" to "R-3", "state" to "x"), waiting.await()) }
        }
    }

    @Test fun loopbackGivesNullWhenNothingComes() = runBlocking {
        assertNull(LoopbackReturn().await(300, "x"))
    }
}
