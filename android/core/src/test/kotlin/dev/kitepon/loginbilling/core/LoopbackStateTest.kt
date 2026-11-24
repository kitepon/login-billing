package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Socket
import java.net.URI
import java.net.URLDecoder
import java.time.Duration

/** Contract 1.48: a loopback return that waits for a state counts only with it, GET and POST alike (Airi's h33: a GET with no state is 404 and the wait goes on). */
class LoopbackStateTest {
    private fun get(ret: LoopbackReturn, query: String): String = URI(ret.address).let { u ->
        Socket("127.0.0.1", u.port).use { s ->
            s.soTimeout = 15_000
            s.getOutputStream().apply { write("GET ${u.path}$query HTTP/1.1\r\nHost: ${u.authority}\r\n\r\n".toByteArray()); flush() }
            s.getInputStream().readBytes().decodeToString()
        }
    }

    private fun state(ret: LoopbackReturn) = URI(ret.address).let { it.path.substringAfterLast('/') + "." + it.port }

    @Test fun aGetWithNoStateOrAnotherStateIsNotFoundAndTheWaitGoesOn() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(Dispatchers.IO) { ret.await(20_000, state(ret)) }
        for (q in listOf("?id_token=x", "?id_token=x&state=", "?id_token=x&state=AAAAAAAAAAAAAAAAAAAAAA.1", "?error=access_denied", "?result=R-1")) {
            assertTrue(q, get(ret, q).startsWith("HTTP/1.1 404 "))
            assertTrue(q, !waiting.isCompleted)
        }
        assertTrue(get(ret, "?id_token=ok&state=${state(ret)}").startsWith("HTTP/1.1 200 "))
        assertEquals("ok", waiting.await()!!["id_token"])
    }

    // The same through Apple's web sign-in, the caller that waits for a state.
    @Test fun appleWebSignInIgnoresAGetWithNoStateAndTakesTheReturnWithIt() = runBlocking {
        val web = AppleWeb("dev.example.app.web", "https://login-billing.example/apple-return")
        var firstAnswer = ""
        val source = appleWebTokens(web, { url ->
            val q = URI(url).rawQuery.split('&').associate { it.substringBefore('=') to URLDecoder.decode(it.substringAfter('='), Charsets.UTF_8) }
            val (token, port) = q["state"]!!.split('.')
            Thread {
                val s = Socket("127.0.0.1", port.toInt())
                s.use {
                    it.soTimeout = 15_000
                    it.getOutputStream().apply { write("GET /$token?id_token=forged.token.here HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n".toByteArray()); flush() }
                    firstAnswer = it.getInputStream().readBytes().decodeToString()
                }
                val body = "id_token=good.token.here&state=${q["state"]}"
                Socket("127.0.0.1", port.toInt()).use {
                    it.getOutputStream().apply { write("POST /$token HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\ncontent-length: ${body.length}\r\n\r\n$body".toByteArray()); flush() }
                    it.getInputStream().readBytes()
                }
            }.apply { isDaemon = true; start() }
        }, Duration.ofSeconds(20))
        assertEquals("good.token.here", source.token("n"))
        assertTrue(firstAnswer, firstAnswer.startsWith("HTTP/1.1 404 "))
    }

    // The operator form's return (contract 1.20) carries no state of ours: with none awaited a GET is the return as before.
    @Test fun aReturnThatAwaitsNoStateTakesAPlainGet() = runBlocking {
        val ret = LoopbackReturn()
        val waiting = async(Dispatchers.IO) { ret.await(20_000) }
        assertTrue(get(ret, "?result=R-1").startsWith("HTTP/1.1 200 "))
        assertEquals(mapOf("result" to "R-1"), waiting.await())
    }

    // 1.48: the QR's id, one-time key and hash are read only in their canonical spelling (a spare bit set is another text for the same bytes).
    @Test fun aQrWithANonCanonicalIdKeyOrHashIsQrInvalid() {
        val id = Binding.b64u(randomBytes(16)); val key = randomBytes(16)
        val hash = Binding.b64u(randomBytes(32))
        fun spare(text: String): String { // the last character with its spare bits set: same bytes, other text
            val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            return text.dropLast(1) + alphabet[alphabet.indexOf(text.last()) or 1]
        }
        assertNull(runCatching { parseQr(makeQr(id, key, listOf("192.168.0.2"), 9000, hash)) }.exceptionOrNull())
        for ((name, qr) in mapOf(
            "id" to makeQr(spare(id), key, listOf("192.168.0.2"), 9000, hash),
            "k" to rawQr(id, spare(Binding.b64u(key)), hash),
            "h" to makeQr(id, key, listOf("192.168.0.2"), 9000, spare(hash)),
        )) assertEquals(name, "qr_invalid", try { parseQr(qr); "none" } catch (e: LoginBillingException) { e.code })
    }

    private fun rawQr(id: String, k: String, h: String) =
        "lbq4:" + Binding.b64u("""{"v":1,"id":"$id","k":"$k","a":["192.168.0.2"],"p":9000,"h":"$h"}""".toByteArray())
}
