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
 * Contract 1.46: it also takes one `POST <path>` (application/x-www-form-urlencoded, at most 16 KiB, read within the same 5 s) whose `state` field is
 * "<its path token>.<its port>"; another state is 404 and the wait goes on. The fields come back like query parameters; nothing is logged or kept.
 * Contract 1.48: a caller that gives its state to [await] takes a GET only with that state too.
 */
class LoopbackReturn : WebReturn {
    private val socket = ServerSocket(0, 1, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
    private val path = "/" + Binding.b64u(ByteArray(16).also(SecureRandom()::nextBytes))
    override val address: String = "http://127.0.0.1:${socket.localPort}$path"
    private val postState = path.removePrefix("/") + "." + socket.localPort

    override suspend fun await(timeoutMs: Long): Map<String, String>? = await(timeoutMs, null)

    /** With [state] (1.48): the return counts only with it, GET and POST alike. With none (the operator form's return, which carries no state of ours) a GET is taken as before; a POST always needs its own "<path token>.<port>". */
    suspend fun await(timeoutMs: Long, state: String?): Map<String, String>? = withContext(Dispatchers.IO) {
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
                    val req = try { readRequest(c) } catch (_: IOException) { return@use null }
                    val params = when {
                        req == null || req.target.substringBefore('?') != path -> null
                        // 1.48: a caller that awaits a state takes a return, GET or POST, only with it; another state or none is 404 and the wait goes on.
                        req.method == "GET" -> parseQuery(req.target.substringAfter('?', ""))?.takeIf { state == null || it["state"] == state }
                        else -> req.form?.let(::parseQuery)?.takeIf { it["state"] == (state ?: postState) }
                    }
                    val text = when {
                        params == null -> "Not found."
                        params.containsKey("result") || !params["id_token"].isNullOrEmpty() -> "You are signed in. You can close this window and return to the app."
                        req?.method == "POST" && !params["error"].isNullOrEmpty() -> "Apple: " + escapeHtml(params["error"]!!.take(200))
                        else -> "The sign-in ended. Return to the app."
                    }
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
        class Request(val method: String, val target: String, val form: String?)

        /**
         * A "GET <target> HTTP/1.x" or "POST <target> HTTP/1.x" request line; null for anything else. The whole head is read, to its empty line (at most 8 KB): a close
         * with unread bytes resets the connection, and a browser that has not read the page yet then shows an error instead of it. A POST's body (form-urlencoded,
         * Content-Length at most 16384) is read to its length within the same 5 s; [Request.form] is null when it is not such a body (the caller answers 404).
         */
        fun readRequest(c: Socket): Request? {
            val input = c.getInputStream()
            val deadline = System.nanoTime() + HEAD_NS
            // Everything has 5 s in all, not 5 s per read: a peer that drips a byte at a time cannot hold the listener.
            fun timeLeft() = ((deadline - System.nanoTime()) / 1_000_000).toInt().also { if (it <= 0) throw SocketTimeoutException() }
            val lines = ArrayList<String>()
            val line = StringBuilder()
            for (n in 0 until 8192) {
                c.soTimeout = timeLeft()
                val b = input.read()
                if (b < 0) break
                if (b == '\r'.code) continue
                if (b != '\n'.code) { line.append(b.toChar()); continue }
                if (line.isEmpty() && lines.isNotEmpty()) break
                lines += line.toString(); line.setLength(0)
            }
            if (line.isNotEmpty()) lines += line.toString()
            val parts = lines.firstOrNull()?.split(' ') ?: return null
            if (parts.size != 3 || !parts[2].startsWith("HTTP/")) return null
            if (parts[0] == "GET") return Request("GET", parts[1], null)
            if (parts[0] != "POST") return null
            val headers = lines.drop(1).mapNotNull { l -> l.indexOf(':').takeIf { it > 0 }?.let { l.substring(0, it).trim().lowercase() to l.substring(it + 1).trim() } }.toMap()
            val length = headers["content-length"]?.toIntOrNull()?.takeIf { it in 0..MAX_FORM }
            if (length == null || headers["content-type"]?.lowercase()?.startsWith("application/x-www-form-urlencoded") != true) return Request("POST", parts[1], null)
            val body = ByteArray(length)
            var got = 0
            while (got < length) {
                c.soTimeout = timeLeft()
                val n = input.read(body, got, length - got)
                if (n < 0) return Request("POST", parts[1], null)
                got += n
            }
            return Request("POST", parts[1], body.toString(Charsets.UTF_8))
        }

        const val MAX_FORM = 16384

        fun escapeHtml(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;")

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
