package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Socket
import java.net.URI

/** Contract 1.34 (h10): the loopback listener's limits: a bad percent sequence is not the return, and a connection gets 5 seconds in all. */
class LoopbackLimitsTest {
    private fun raw(ret: LoopbackReturn, target: String): Socket {
        val u = URI(ret.address)
        return Socket("127.0.0.1", u.port).apply {
            soTimeout = 15_000
            getOutputStream().write("GET ${target} HTTP/1.1\r\nHost: ${u.authority}\r\n\r\n".toByteArray())
        }
    }

    @Test fun aMalformedPercentSequenceIsNotTheReturnAndTheWaitGoesOn() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(Dispatchers.IO) { ret.await(20_000, "x") }
        val path = URI(ret.address).path
        raw(ret, "$path?x=%zz&state=x").use { assertTrue(it.getInputStream().readBytes().decodeToString().startsWith("HTTP/1.1 404 ")) }
        raw(ret, "$path?code=R-1&state=x").use { assertTrue(it.getInputStream().readBytes().decodeToString().startsWith("HTTP/1.1 200 ")) }
        assertEquals(mapOf("code" to "R-1", "state" to "x"), waiting.await())
    }

    @Test fun aConnectionThatDripsBytesHoldsTheListenerFor5SecondsAtMost() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(Dispatchers.IO) { ret.await(30_000, "x") }
        val port = URI(ret.address).port
        val start = System.nanoTime()
        val drip = Thread {
            try {
                Socket("127.0.0.1", port).use { s ->
                    repeat(13) { s.getOutputStream().apply { write('G'.code); flush() }; Thread.sleep(1000) }
                }
            } catch (_: java.io.IOException) {}
        }.apply { isDaemon = true; start() }
        Thread.sleep(500) // the dripper is first in line
        raw(ret, URI(ret.address).path + "?code=R-2&state=x").use { assertTrue(it.getInputStream().readBytes().decodeToString().startsWith("HTTP/1.1 200 ")) }
        assertEquals(mapOf("code" to "R-2", "state" to "x"), waiting.await())
        val seconds = (System.nanoTime() - start) / 1_000_000_000
        assertTrue("the real return waited $seconds s behind a dripping connection", seconds < 9)
        drip.interrupt()
    }
}
