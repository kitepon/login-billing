package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.util.Locale
import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URLDecoder
import java.security.SecureRandom

/** How long a part waits for a browser sign-in's return at most. */
const val WEB_LOGIN_MS = 10 * 60_000L

/**
 * Where the browser that signed in is sent back to, on this same machine and read only by this app (JVM): a raw socket on the literal 127.0.0.1, a free port and a random path made for this login.
 * It answers one matching GET with a page that loads nothing from outside (no referrer, no cache, its icon inline) and closes; other requests
 * get 404, and a connection that sends nothing within 5 s, or goes away, is dropped while the wait goes on.
 * Contract 1.46: it also takes one `POST <path>` (application/x-www-form-urlencoded, at most 16 KiB, read within the same 5 s) whose `state` field is
 * the caller's state; another state is 404 and the wait goes on. The fields come back like query parameters; nothing is logged or kept.
 * Contract 1.48: a GET counts only with that state too.
 */
class LoopbackReturn : Closeable {
    private val socket = ServerSocket(0, 1, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
    private val path = "/" + Binding.b64u(ByteArray(16).also(SecureRandom()::nextBytes))
    val address: String = "http://127.0.0.1:${socket.localPort}$path"

    /** The return's parameters, or null when nothing came in time. It counts only with [state] (1.48), GET and POST alike. */
    suspend fun await(timeoutMs: Long, state: String): Map<String, String>? = withContext(Dispatchers.IO) {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000
        try {
            while (true) {
                val left = (deadline - System.nanoTime()) / 1_000_000
                if (left <= 0) return@withContext null
                // Short accepts, so a cancelled wait ends within a second.
                socket.soTimeout = left.coerceAtMost(1000).toInt().coerceAtLeast(1)
                val conn = try { socket.accept() } catch (_: SocketTimeoutException) { ensureActive(); continue }
                    catch (e: SocketException) { if (!socket.isClosed) throw e; ensureActive(); return@withContext null }
                val params = conn.use { c ->
                    // A connection that sends no request in time (5 s in all, 1.34) or goes away (a browser's spare socket) is not the return: drop it and wait on.
                    val req = try { readRequest(c) } catch (_: IOException) { return@use null }
                    val params = when {
                        req == null || req.target.substringBefore('?') != path -> null
                        // 1.48: GET and POST count only with the caller's state; another state or none is 404 and the wait goes on.
                        req.method == "GET" -> parseQuery(req.target.substringAfter('?', ""))?.takeIf { it["state"] == state }
                        else -> req.form?.let(::parseQuery)?.takeIf { it["state"] == state }
                    }
                    val signedIn = params != null && params["error"].isNullOrEmpty() && (!params["code"].isNullOrEmpty() || !params["id_token"].isNullOrEmpty())
                    val kind = if (params == null) Page.NOT_FOUND else if (signedIn) Page.SIGNED_IN else Page.ENDED
                    // Apple's error code is shown on the screen at that moment, and kept nowhere.
                    val apple = params?.get("error")?.takeIf { req?.method == "POST" && it.isNotEmpty() }?.take(64)
                    // The browser may have left; what it sent is still the answer.
                    try { c.getOutputStream().apply { write(response(if (params == null) 404 else 200, kind, req?.languages, apple).toByteArray()); flush() } } catch (_: IOException) {}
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

    internal companion object {
        class Request(val method: String, val target: String, val form: String?, val languages: String = "")

        /** The texts of the return page, in the order of RETURN_WORDS after the title. */
        enum class Page { SIGNED_IN, ENDED, NOT_FOUND, BAD_REQUEST }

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
            if (parts[0] != "GET" && parts[0] != "POST") return null
            val fields = lines.drop(1).mapNotNull { l -> l.indexOf(':').takeIf { it > 0 }?.let { l.substring(0, it).trim().lowercase(Locale.ROOT) to l.substring(it + 1).trim() } }
            // the header may come on several lines (RFC 9110 5.3); it only picks the page's language
            val languages = fields.filter { it.first == "accept-language" }.joinToString(",") { it.second }
            if (parts[0] == "GET") return Request("GET", parts[1], null, languages)
            val headers = fields.toMap()
            val length = headers["content-length"]?.toIntOrNull()?.takeIf { it in 0..MAX_FORM }
            if (length == null || headers["content-type"]?.lowercase()?.startsWith("application/x-www-form-urlencoded") != true) return Request("POST", parts[1], null, languages)
            val body = ByteArray(length)
            var got = 0
            while (got < length) {
                c.soTimeout = timeLeft()
                val n = input.read(body, got, length - got)
                if (n < 0) return Request("POST", parts[1], null, languages)
                got += n
            }
            return Request("POST", parts[1], body.toString(Charsets.UTF_8), languages)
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

        fun response(status: Int, page: Page, languages: String?, apple: String? = null): String {
            val id = matchLocale(languages)
            val words = RETURN_WORDS.getValue(id)
            val extra = apple?.let { "<p>Apple: " + escapeHtml(it) + "</p>" }.orEmpty()
            val body = "<!doctype html><html lang=\"$id\" dir=\"ltr\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><link rel=\"icon\" href=\"data:,\"><title>${words[0]}</title>" +
                "<style>body{margin:0;padding:24px;font:18px/1.6 system-ui,sans-serif;background:#F8F5EF;color:#111B35;overflow-wrap:anywhere}p{max-width:30em;margin:0 auto 12px}</style><p>${words[1 + page.ordinal]}</p>$extra"
            val reason = if (status == 200) "OK" else "Not Found"
            return "HTTP/1.1 $status $reason\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ${body.toByteArray().size}\r\n" +
                "Referrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n$body"
        }
    }
}
