package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URLDecoder
import java.security.SecureRandom

/** How long a web sign-in lives at the operator (contract 1.20, webLoginMinutes); a part waits for its return this long at most. */
const val WEB_LOGIN_MS = 10 * 60_000L

/** A platform return (the Auth Tab) puts the platform's numeric failure reason under this key; it becomes LoginBillingException.reason. */
const val REASON_PARAM = "lb_reason"

/** The server's fixed list of web sign-in reasons (1.21); anything else in a return is not passed on. */
val WEB_REASON = Regex("^(provider_denied|internal|exchange_failed:[a-z_]{1,40}|token_invalid:(signature|issuer|audience|expiry|nonce))$")

/**
 * Where the operator sends the browser that signed in (contract 1.20, design 2.3): a place on this same machine that only this app reads.
 * [await] answers the return's query parameters (result, or error) or null when nothing came in time. A part never accepts a result typed in by hand.
 */
interface WebReturn : Closeable {
    val address: String
    suspend fun await(timeoutMs: Long): Map<String, String>?
}

/**
 * The desktop return (JVM): a raw socket on the literal 127.0.0.1, a free port and a random path made for this login.
 * It answers one matching GET with a page that loads nothing from outside (no referrer, no cache, its icon inline) and closes; other requests
 * get 404, and a connection that sends nothing within 5 s, or goes away, is dropped while the wait goes on.
 */
class LoopbackReturn : WebReturn {
    private val socket = ServerSocket(0, 1, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
    private val path = "/" + Binding.b64u(ByteArray(16).also(SecureRandom()::nextBytes))
    override val address: String = "http://127.0.0.1:${socket.localPort}$path"

    override suspend fun await(timeoutMs: Long): Map<String, String>? = withContext(Dispatchers.IO) {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000
        try {
            while (true) {
                val left = (deadline - System.nanoTime()) / 1_000_000
                if (left <= 0) return@withContext null
                // Short accepts, so a cancelled wait ends within a second.
                socket.soTimeout = left.coerceAtMost(1000).toInt().coerceAtLeast(1)
                val conn = try { socket.accept() } catch (_: SocketTimeoutException) { ensureActive(); continue }
                val params = conn.use { c ->
                    // A connection that sends no request in time (5 s in all, 1.34) or goes away (a browser's spare socket) is not the return: drop it and wait on.
                    val target = try { requestTarget(c) } catch (_: IOException) { return@use null }
                    val query = target?.takeIf { it.substringBefore('?') == path }?.substringAfter('?', "")
                    val params = query?.let(::parseQuery)
                    val text = when { params == null -> "Not found."; params.containsKey("result") -> "You are signed in. You can close this window and return to the app."; else -> "The sign-in ended. Return to the app." }
                    // The browser may have left; what it sent is still the answer.
                    try { c.getOutputStream().apply { write(response(if (params == null) 404 else 200, text).toByteArray()); flush() } } catch (_: IOException) {}
                    params
                }
                if (params != null) return@withContext params
            }
            @Suppress("UNREACHABLE_CODE") null
        } finally {
            close()
        }
    }

    override fun close() = socket.close()

    private companion object {
        /**
         * The target of a "GET <target> HTTP/1.x" request line. The whole head is read, to its empty line (at most 8 KB): a close with unread
         * bytes resets the connection, and a browser that has not read the page yet then shows an error instead of it.
         */
        fun requestTarget(c: Socket): String? {
            val input = c.getInputStream()
            val deadline = System.nanoTime() + HEAD_NS
            val buf = StringBuilder()
            var lines = 0
            var length = 0
            for (n in 0 until 8192) {
                // The head has 5 s in all, not 5 s per read: a peer that drips a byte at a time cannot hold the listener.
                c.soTimeout = ((deadline - System.nanoTime()) / 1_000_000).toInt().also { if (it <= 0) throw SocketTimeoutException() }
                val b = input.read()
                if (b < 0) break
                if (b == '\r'.code) continue
                if (b != '\n'.code) { if (lines == 0) buf.append(b.toChar()); length++; continue }
                if (length == 0 && lines > 0) break
                lines++
                length = 0
            }
            val parts = buf.split(' ')
            return if (parts.size == 3 && parts[0] == "GET" && parts[2].startsWith("HTTP/")) parts[1] else null
        }

        const val HEAD_NS = 5_000_000_000L

        // A bad percent sequence is no return (1.34): null answers as for a wrong path.
        fun parseQuery(q: String): Map<String, String>? = try {
            q.split('&').filter { it.isNotEmpty() }.associate {
                URLDecoder.decode(it.substringBefore('='), Charsets.UTF_8) to URLDecoder.decode(it.substringAfter('=', ""), Charsets.UTF_8)
            }
        } catch (_: IllegalArgumentException) { null }

        fun response(status: Int, text: String): String {
            val body = "<!doctype html><meta charset=\"utf-8\"><link rel=\"icon\" href=\"data:,\"><title>Sign-in</title><p>$text</p>"
            val reason = if (status == 200) "OK" else "Not Found"
            return "HTTP/1.1 $status $reason\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ${body.toByteArray().size}\r\n" +
                "Referrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n$body"
        }
    }
}
