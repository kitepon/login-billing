package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Socket
import java.net.URI

/** Contract 1.46: the loopback return also takes the library's return page's one POST (form-urlencoded, at most 16 KiB), with its state "<path token>.<port>". */
class LoopbackPostTest {
    private fun post(ret: LoopbackReturn, body: String, type: String = "application/x-www-form-urlencoded", length: Int = body.toByteArray().size): Socket {
        val u = URI(ret.address)
        return Socket("127.0.0.1", u.port).apply {
            soTimeout = 15_000
            getOutputStream().apply { write("POST ${u.path} HTTP/1.1\r\nHost: ${u.authority}\r\nContent-Type: $type\r\ncontent-length: $length\r\n\r\n$body".toByteArray()); flush() }
        }
    }

    private fun state(ret: LoopbackReturn) = URI(ret.address).let { it.path.substringAfterLast('/') + "." + it.port }
    private fun Socket.answer() = use { getInputStream().readBytes().decodeToString() }

    @Test fun aPostWithItsStateIsTheReturnAndItsFieldsComeBackLikeQueryParameters() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(Dispatchers.IO) { ret.await(20_000, state(ret)) }
        val page = post(ret, "id_token=a.b.c&state=${state(ret)}&error=").answer()
        assertTrue(page, page.startsWith("HTTP/1.1 200 "))
        assertTrue(page, page.contains("You are signed in"))
        assertEquals(mapOf("id_token" to "a.b.c", "state" to state(ret), "error" to ""), waiting.await())
    }

    @Test fun aPostWithAnotherStateIsNotFoundAndTheWaitGoesOn() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(Dispatchers.IO) { ret.await(20_000, state(ret)) }
        for (body in listOf("id_token=x&state=other", "id_token=x", "id_token=x&state=${state(ret)}x", "id_token=x&state=${state(ret).substringBefore('.')}.1")) {
            assertTrue(body, post(ret, body).answer().startsWith("HTTP/1.1 404 "))
            assertFalse(body, waiting.isCompleted)
        }
        assertTrue(post(ret, "id_token=right&state=${state(ret)}").answer().startsWith("HTTP/1.1 200 "))
        assertEquals("right", waiting.await()!!["id_token"])
    }

    @Test fun anErrorIsShownEscapedOnTheAnswerPage() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(Dispatchers.IO) { ret.await(20_000, state(ret)) }
        val page = post(ret, "error=" + java.net.URLEncoder.encode("<b>x&y\"", Charsets.UTF_8) + "&state=${state(ret)}").answer()
        assertTrue(page, page.contains("Apple: &lt;b&gt;x&amp;y&quot;"))
        assertFalse(page, page.contains("<b>"))
        assertEquals("<b>x&y\"", waiting.await()!!["error"])
    }

    @Test fun aPostOverTheLimitOrNotAFormOrNotWhereItClaimsIsNotFoundAndTheWaitGoesOn() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(Dispatchers.IO) { ret.await(20_000, state(ret)) }
        assertTrue(post(ret, "x=1", length = 16385).answer().startsWith("HTTP/1.1 404 ")) // declared over 16384: not read
        assertTrue(post(ret, "id_token=x&state=${state(ret)}", type = "application/json").answer().startsWith("HTTP/1.1 404 "))
        val u = URI(ret.address)
        val elsewhere = Socket("127.0.0.1", u.port).apply { soTimeout = 15_000; getOutputStream().apply { write("POST /nope HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n".toByteArray()); flush() } }
        assertTrue(elsewhere.answer().startsWith("HTTP/1.1 404 "))
        assertFalse(waiting.isCompleted)
        assertTrue(post(ret, "id_token=ok&state=${state(ret)}").answer().startsWith("HTTP/1.1 200 "))
        assertEquals("ok", waiting.await()!!["id_token"])
    }

    @Test fun aPostBodyAtTheLimitIsRead() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(Dispatchers.IO) { ret.await(20_000, state(ret)) }
        val head = "state=${state(ret)}&id_token="
        val token = "a".repeat(16384 - head.length)
        assertTrue(post(ret, head + token).answer().startsWith("HTTP/1.1 200 "))
        assertEquals(token, waiting.await()!!["id_token"])
    }

    @Test fun aPostThatStopsHalfWayIsDroppedAfterFiveSecondsAndTheWaitGoesOn() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(Dispatchers.IO) { ret.await(30_000, state(ret)) }
        val start = System.nanoTime()
        val stuck = post(ret, "id_token=x", length = 100) // 100 declared, 10 sent, and then silence
        Thread.sleep(300)
        assertTrue(post(ret, "id_token=ok&state=${state(ret)}").answer().startsWith("HTTP/1.1 200 "))
        assertEquals("ok", waiting.await()!!["id_token"])
        val seconds = (System.nanoTime() - start) / 1_000_000_000
        assertTrue("the real return waited $seconds s behind a stalled body", seconds < 9)
        stuck.close()
    }
}
