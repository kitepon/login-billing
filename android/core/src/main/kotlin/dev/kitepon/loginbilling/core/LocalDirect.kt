package dev.kitepon.loginbilling.core

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/*
 * The local form's direct path (contract 1.36 section 10; docs/local-form.md): sealed frames, the QR, the listener on the wanting
 * device and the connector on the phone. Two devices and no server. A key, a token or a reply never reaches a message, toString or log.
 */

internal val localRandom = SecureRandom()
internal fun randomBytes(n: Int) = ByteArray(n).also(localRandom::nextBytes)

/** A frame: 4-byte big-endian length, then 12-byte nonce, ciphertext, 16-byte tag; AES-128-GCM, AAD "lbl2|id|direction" (open, reply: phone to wanting device; hello, taken: the other way). */
object LocalFrames {
    const val MAX_FRAME = 16 * 1024
    private const val NONCE = 12
    private const val TAG = 16

    private fun cipher(mode: Int, key: ByteArray, id: String, direction: String, nonce: ByteArray) =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG * 8, nonce))
            updateAAD("lbl2|$id|$direction".toByteArray(Charsets.UTF_8))
        }

    /** A frame's body with no length: 12-byte nonce, ciphertext, 16-byte tag (1.60: the return link carries it in base64url). */
    fun sealBody(key: ByteArray, id: String, direction: String, plain: String): ByteArray {
        val nonce = randomBytes(NONCE)
        val body = nonce + try {
            cipher(Cipher.ENCRYPT_MODE, key, id, direction, nonce).doFinal(plain.toByteArray(Charsets.UTF_8))
        } catch (_: GeneralSecurityException) { throw LoginBillingException("sealed_invalid") }
        if (body.size > MAX_FRAME) throw LoginBillingException("frame_too_long")
        return body
    }

    fun seal(key: ByteArray, id: String, direction: String, plain: String): ByteArray =
        sealBody(key, id, direction, plain).let { ByteBuffer.allocate(4 + it.size).putInt(it.size).put(it).array() }

    /** Opens a body made by [sealBody]; anything that does not open is sealed_invalid. */
    fun openBody(key: ByteArray, id: String, direction: String, body: ByteArray): String {
        if (body.size < NONCE + TAG || body.size > MAX_FRAME) throw LoginBillingException("sealed_invalid")
        try {
            return String(cipher(Cipher.DECRYPT_MODE, key, id, direction, body.copyOf(NONCE)).doFinal(body, NONCE, body.size - NONCE), Charsets.UTF_8)
        } catch (_: GeneralSecurityException) { throw LoginBillingException("sealed_invalid") }
    }

    /** Reads one frame: a length over 16 KiB is refused before the body is read. */
    fun read(input: InputStream, key: ByteArray, id: String, direction: String): String {
        val head = input.readNBytes(4)
        if (head.size < 4) throw LoginBillingException("sealed_invalid")
        val length = ByteBuffer.wrap(head).int
        if (length < 0 || length > MAX_FRAME) throw LoginBillingException("frame_too_long")
        val body = input.readNBytes(length)
        if (body.size != length) throw LoginBillingException("sealed_invalid")
        return openBody(key, id, direction, body)
    }
}

/** IPv4 10/8, 172.16/12, 192.168/16 and IPv6 fc00::/7, nothing else: the one rule that chooses listen addresses and checks a QR. */
fun isPrivateAddress(a: InetAddress): Boolean {
    val b = a.address
    return when (a) {
        is Inet4Address -> b[0] == 10.toByte() || (b[0] == 172.toByte() && (b[1].toInt() and 0xF0) == 16) || (b[0] == 192.toByte() && b[1] == 168.toByte())
        is Inet6Address -> (b[0].toInt() and 0xFE) == 0xFC
        else -> false
    }
}

private val v4Literal = Regex("(\\d{1,3})(\\.\\d{1,3}){3}")

/** An IP literal only (never a host name: no lookup). An IPv4-mapped IPv6 literal is not one. */
internal fun addressLiteral(text: String): InetAddress? = try {
    when {
        v4Literal.matches(text) -> text.split('.').map { it.toInt() }.takeIf { p -> p.all { it <= 255 } }?.let { InetAddress.getByAddress(ByteArray(4) { i -> it[i].toByte() }) }
        ':' in text && text.all { it == ':' || it.isDigit() || it.lowercaseChar() in 'a'..'f' } -> InetAddress.getByName(text) as? Inet6Address
        else -> null
    }
} catch (_: UnknownHostException) { null }

internal fun addressText(a: InetAddress) = a.hostAddress.substringBefore('%')

/** The private addresses of this device; tests give their own source (127.0.0.1). */
fun interface AddressSource { fun addresses(): List<InetAddress> }

/** 1.51: interfaces whose names mark them virtual or bridged (containers, VMs, VPNs): their addresses go last. */
internal val VIRTUAL_INTERFACES = listOf("docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "bridge", "tun", "tap", "utun")

/**
 * 1.51 (0.22.2): the order the QR takes its (at most four) addresses in, by reachability, not by list order: the address the default route leaves from first,
 * then the other interfaces, virtual and bridge interfaces last; IPv4 before IPv6 within each.
 */
internal fun byReach(found: List<Pair<InetAddress, String>>, route: Set<String>): List<InetAddress> =
    found.sortedWith(compareBy<Pair<InetAddress, String>>({ if (addressText(it.first) in route) 0 else 1 }, { if (VIRTUAL_INTERFACES.any(it.second::startsWith)) 1 else 0 }, { it.first is Inet6Address }))
        .map { it.first }.distinctBy(::addressText)

/** The address the default route leaves from: a UDP socket "connected" to a public address (nothing is sent) and its local address read; none when it cannot be told. */
internal fun routeAddresses(): Set<String> = listOf("8.8.8.8", "2001:4860:4860::8888").mapNotNull { target ->
    try { DatagramSocket().use { s -> s.connect(InetAddress.getByName(target), 9); s.localAddress?.takeUnless { it.isAnyLocalAddress }?.let(::addressText) } }
    catch (_: Exception) { null } // no route, or a platform that refuses the call on this thread: the order then rests on the interface names
}.toSet()

object PrivateAddresses : AddressSource {
    override fun addresses(): List<InetAddress> = try {
        val found = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty().filter { it.isUp && !it.isLoopback }
            .flatMap { n -> n.inetAddresses.toList().filter(::isPrivateAddress).map { it to n.name } }
        byReach(found, routeAddresses())
    } catch (_: SocketException) { emptyList() }
}

/** What a QR says: the request id, the one-time key, 1 to 4 private addresses, one port, and for a signed-in wanting device the hash of its token. */
class LocalQr(val id: String, val key: ByteArray, val addresses: List<String>, val port: Int, val hash: String?) {
    override fun toString() = "LocalQr"
}

/** 1.49 (11.12): the QR is the library's link, so the phone's own camera opens the product's app; the lbq4 text is in the fragment and never reaches a server. */
const val JOIN_PREFIX = "https://login-billing.kitepon.dev/join/"
internal val JOIN_APP_ID = Regex("[A-Za-z0-9._-]{1,128}")

/** The QR text for [appId]: the join link when the app id fits a path segment, else the bare lbq4 text. */
internal fun joinLink(appId: String?, lbq4: String): String = if (appId != null && JOIN_APP_ID.matches(appId)) "$JOIN_PREFIX$appId#$lbq4" else lbq4

fun makeQr(id: String, key: ByteArray, addresses: List<String>, port: Int, hash: String?): String {
    val json = buildJsonObject {
        put("v", 1); put("id", id); put("k", Binding.b64u(key))
        put("a", buildJsonArray { addresses.forEach { add(JsonPrimitive(it)) } })
        put("p", port)
        if (hash != null) put("h", hash)
    }
    return "lbq4:" + Binding.b64u(json.toString().toByteArray(Charsets.UTF_8))
}

/**
 * 1.53 (11.12): true for exactly what the library's own scanners accept: a local-form payload ([isLocalFormQR]) or a team QR ([isTeamQR]).
 * An in-app reader routes every scanned text with these, it never matches the library's forms itself: if [isTeamQR], hand it to TeamClient.join; else if this, to LocalForm.answer (an lbr1 return link to LocalForm.take).
 */
fun isLibraryQR(text: String): Boolean = isLocalFormQR(text) || isTeamQR(text)

/** True for exactly the local form's payloads: what LocalForm.answer takes (the join link of a browser lbw1 or of a join code lbc1, and the lbq4 text, bare or as a join link), and the return link lbr1, which goes to LocalForm.take. */
fun isLocalFormQR(text: String): Boolean =
    isBrowserQR(text) || isCodeQR(text) || isReturnQR(text) || ((text.startsWith("lbq4:") || text.startsWith(JOIN_PREFIX)) && runCatching { parseQr(text) }.isSuccess)

/** 1.57: true for a browser's join link that [parseBrowserQr] takes (the bare lbw1 text is not one). */
fun isBrowserQR(text: String): Boolean = text.startsWith(JOIN_PREFIX) && runCatching { parseBrowserQr(text) }.isSuccess

/** 1.59: the browser's own consent to be admitted: its signature [s] (b64u of 64 bytes) with its key over lbk1/admit-consent/<appId>/<key>/<id>/<exp>. The phone carries it unchanged; the server checks it. */
class AdmitConsent(val id: String, val exp: Long, val s: String) {
    override fun toString() = "AdmitConsent"
}

/** What a browser's QR says (1.57): the app id of the join link, the request id, the browser's public key (b64u of the 65-byte point), "google" or "apple", the browser's [consent] (1.59), and the identity token the browser made for them. The role is always child. */
class BrowserQr(val appId: String, val id: String, val key: String, val provider: String, val consent: AdmitConsent, val token: String) {
    override fun toString() = "BrowserQr"
}

private val CONSENT_EXP = Regex("[1-9][0-9]{0,14}")

/** The phone's reading of a browser's QR: the join link whose fragment is lbw1:<id>.<key>.<provider>.<exp>.<s>.<token> (1.59); anything else is qr_invalid. */
fun parseBrowserQr(text: String): BrowserQr {
    fun bad(): Nothing = throw LoginBillingException("qr_invalid")
    if (!text.startsWith(JOIN_PREFIX)) bad()
    val (path, fragment) = text.removePrefix(JOIN_PREFIX).split('#', limit = 2).takeIf { it.size == 2 } ?: bad()
    if (!JOIN_APP_ID.matches(path) || !fragment.startsWith("lbw1:")) bad()
    val parts = fragment.removePrefix("lbw1:").split('.', limit = 6)
    if (parts.size != 6) bad()
    val (id, key, provider, exp, s) = parts
    val token = parts[5]
    if (Keyholes.unb64u(id)?.size != 16 || !Keyholes.isPoint(key) || (provider != "google" && provider != "apple")) bad()
    if (!CONSENT_EXP.matches(exp) || Keyholes.unb64u(s)?.size != 64) bad()
    if (token.split('.').let { it.size != 3 || it.any(String::isEmpty) }) bad()
    return BrowserQr(path, id, key, provider, AdmitConsent(id, exp.toLong(), s), token)
}

/** The phone's reading of a QR; anything that is not a 1.36 QR is qr_invalid. */
fun parseQr(text: String): LocalQr = parseQr(text, ::isPrivateAddress)

// [addressOk] is for tests that listen on 127.0.0.1; the public function always applies the private rule.
internal fun parseQr(text: String, addressOk: (InetAddress) -> Boolean): LocalQr {
    fun bad(): Nothing = throw LoginBillingException("qr_invalid")
    // 1.49: the join link carries the lbq4 text in its fragment; the bare text is still taken
    val lbq4 = if (text.startsWith(JOIN_PREFIX)) {
        val (path, fragment) = text.removePrefix(JOIN_PREFIX).split('#', limit = 2).takeIf { it.size == 2 } ?: bad()
        if (!JOIN_APP_ID.matches(path)) bad()
        fragment
    } else text
    if (!lbq4.startsWith("lbq4:")) bad()
    try {
        val o = localJsonOf(String(Binding.fromB64u(lbq4.removePrefix("lbq4:")) ?: bad(), Charsets.UTF_8))
        return qrFromJson(o, addressOk, true)
    } catch (e: LoginBillingException) { throw e } catch (_: Exception) { bad() }
}

/** The fields the lbq4 text and the 1.60 code share (v, id, k, a, p), and the QR's hash when [withHash]; anything else is qr_invalid. */
private fun qrFromJson(o: JsonObject, addressOk: (InetAddress) -> Boolean, withHash: Boolean): LocalQr {
    fun bad(): Nothing = throw LoginBillingException("qr_invalid")
    if (o.num("v") != 1L) bad()
    val id = o.str("id") ?: bad()
    // 1.48: id, k and h are read only in their canonical spelling (a spare bit set is another text for the same bytes).
    val key = Keyholes.unb64u(o.str("k") ?: bad())?.takeIf { it.size == 16 } ?: bad()
    if (Keyholes.unb64u(id)?.size != 16) bad()
    val addresses = (o["a"] as? JsonArray ?: bad()).map { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content ?: bad() }
    if (addresses.size !in 1..4 || addresses.any { a -> addressLiteral(a)?.let(addressOk) != true }) bad()
    val port = o.num("p")?.toInt()?.takeIf { it in 1..65535 } ?: bad()
    val hash = if (withHash) o.str("h")?.also { if (Keyholes.unb64u(it)?.size != 32) bad() } else null
    return LocalQr(id, key, addresses, port, hash)
}

/** 1.60: what a join code carries: the QR's fields (no hash), the hello's token, device key and role, and the wanting app's own app id (null: no return link). */
class LocalCode(val qr: LocalQr, val token: String, val deviceKey: String?, val role: String?, val wantingAppId: String?) {
    internal val identityNonce: String get() =
        if (deviceKey != null && role != null) codeIdentityNonce(qr.id, deviceKey, role) else localNonce("lbl2", qr.id)

    override fun toString() = "LocalCode"
}

internal fun codeIdentityNonce(id: String, deviceKey: String, role: String): String =
    localNonce("lbl2-code", "$id|$deviceKey|$role")

/** 1.60: the code text, [token] and the device key and role being the hello's. The join link of [parentAppId]; null when it does not fit an app id (a code needs the link). */
fun makeCode(parentAppId: String?, id: String, key: ByteArray, addresses: List<String>, port: Int, token: String, deviceKey: String?, role: String?, wantingAppId: String?): String? {
    if (parentAppId == null || !JOIN_APP_ID.matches(parentAppId)) return null
    val json = buildJsonObject {
        put("v", 1); put("id", id); put("k", Binding.b64u(key))
        put("a", buildJsonArray { addresses.forEach { add(JsonPrimitive(it)) } })
        put("p", port); put("t", token)
        if (deviceKey != null && role != null) { put("dk", deviceKey); put("r", role) }
        if (wantingAppId != null && JOIN_APP_ID.matches(wantingAppId)) put("w", wantingAppId)
    }
    return "$JOIN_PREFIX$parentAppId#lbc1:" + Binding.b64u(json.toString().toByteArray(Charsets.UTF_8))
}

/** The fragment of a join link of [prefix] ("lbc1:" or "lbr1:"), after the prefix; anything else is qr_invalid. 1.60: no bare form. */
private fun joinFragment(text: String, prefix: String): String {
    fun bad(): Nothing = throw LoginBillingException("qr_invalid")
    if (!text.startsWith(JOIN_PREFIX)) bad()
    val (path, fragment) = text.removePrefix(JOIN_PREFIX).split('#', limit = 2).takeIf { it.size == 2 } ?: bad()
    if (!JOIN_APP_ID.matches(path) || !fragment.startsWith(prefix)) bad()
    return fragment.removePrefix(prefix)
}

/** 1.60: the phone's reading of a join code (the join link whose fragment is lbc1:); anything else is qr_invalid. */
fun parseCode(text: String): LocalCode = parseCode(text, ::isPrivateAddress)

internal fun parseCode(text: String, addressOk: (InetAddress) -> Boolean): LocalCode {
    fun bad(): Nothing = throw LoginBillingException("qr_invalid")
    try {
        val o = localJsonOf(String(Binding.fromB64u(joinFragment(text, "lbc1:")) ?: bad(), Charsets.UTF_8))
        val qr = qrFromJson(o, addressOk, false)
        val t = o.str("t") ?: bad()
        if (t.split('.').let { it.size != 3 || it.any(String::isEmpty) }) bad()
        val dk = o.str("dk"); val role = o.str("r")
        if ((o["dk"] == null) != (o["r"] == null) || (o["dk"] != null && (dk == null || role == null))) bad()
        if (dk != null && (!Keyholes.isPoint(dk) || (role != "parent" && role != "child"))) bad()
        val w = o.str("w")?.also { if (!JOIN_APP_ID.matches(it)) bad() }
        if (o["w"] != null && w == null) bad()
        return LocalCode(qr, t, dk, role, w)
    } catch (e: LoginBillingException) { throw e } catch (_: Exception) { bad() }
}

/** 1.60: what a return link carries: the request id and the sealed reply (nonce, ciphertext, tag). */
class LocalReturn(val id: String, val sealed: ByteArray) {
    override fun toString() = "LocalReturn"
}

/** 1.60: the return link of the wanting app [wantingAppId]: the reply sealed under the request's one-time key, in base64url. */
fun makeReturnLink(wantingAppId: String, id: String, key: ByteArray, reply: String): String =
    "$JOIN_PREFIX$wantingAppId#lbr1:$id." + Binding.b64u(LocalFrames.sealBody(key, id, "reply", reply))

/** 1.60: the wanting device's reading of a return link (the join link whose fragment is lbr1:<id>.<sealed>); anything else is qr_invalid. */
fun parseReturn(text: String): LocalReturn {
    fun bad(): Nothing = throw LoginBillingException("qr_invalid")
    val parts = joinFragment(text, "lbr1:").split('.')
    if (parts.size != 2 || Keyholes.unb64u(parts[0])?.size != 16) bad()
    val sealed = Keyholes.unb64u(parts[1])?.takeIf { it.size in 28..LocalFrames.MAX_FRAME } ?: bad()
    return LocalReturn(parts[0], sealed)
}

/** 1.60: true for a join code the phone's [parseCode] takes. */
fun isCodeQR(text: String): Boolean = text.startsWith(JOIN_PREFIX) && runCatching { parseCode(text) }.isSuccess

/** 1.60: true for a return link [parseReturn] takes. */
fun isReturnQR(text: String): Boolean = text.startsWith(JOIN_PREFIX) && runCatching { parseReturn(text) }.isSuccess

private fun localJsonOf(text: String): JsonObject = kotlinx.serialization.json.Json.parseToJsonElement(text).jsonObject
private fun JsonObject.str(key: String) = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
private fun JsonObject.num(key: String) = (this[key] as? JsonPrimitive)?.takeIf { !it.isString }?.let { it.contentOrNull?.toLongOrNull() }

/** Reads [s] with the time left of one [ms] deadline as each read's timeout: a per-read timeout lets a peer that drips bytes hold a slot (1.38, L1). */
private class DeadlineInput(private val s: Socket, ms: Int) : InputStream() {
    private val input = s.getInputStream()
    private val end = System.nanoTime() + ms * 1_000_000L
    override fun read(): Int = ByteArray(1).let { if (read(it, 0, 1) < 0) -1 else it[0].toInt() and 0xFF }
    override fun read(b: ByteArray, off: Int, len: Int): Int {
        val left = (end - System.nanoTime()) / 1_000_000
        if (left <= 0) throw SocketTimeoutException()
        s.soTimeout = left.toInt()
        return input.read(b, off, len)
    }
}

/**
 * The wanting device's side: one ServerSocket on one port for every interface (0.22.1, contract 1.50: per-address sockets on one port can be refused, and the QR lost
 * the address silently); a connection is taken only when its local address is one of [addresses] (the QR's private addresses, at most 4), any other is closed at once before
 * anything is read or written. For one request. One reply is taken, the first
 * whose frame opens under the key and that [serve]'s accept takes; a connection whose sealed "open" frame does not come within [openMs] (5 s)
 * or does not open is dropped and the wait goes on (so a device with no key cannot hold a slot; 1.38: one wall-clock deadline per connection, not per read), as is a
 * reply that does not parse or names another request; a "none" reply is taken (taken is sent, then it ends not_paid), and so is a refused reply for which [serve]'s takenOnRefusal holds; at most 8 connections at once; closed after [lifetime] by [clock] (request_expired). No address: unreachable_same_wifi at once.
 */
class LocalListener private constructor(
    val id: String,
    private val key: ByteArray,
    internal val sockets: List<ServerSocket>,
    /** The QR's private addresses: the only local addresses a connection is taken on. */
    val addresses: List<String>,
    private val clock: Clock,
    private val lifetime: Duration,
    private val openMs: Int,
) : Closeable {
    /** 1.44 F6: the lifetime counts from when listening starts ([serve]), after any sign-in sheet; before that it counts from the bind. */
    @Volatile var expiresAt: Instant = clock.instant().plus(lifetime)
        private set
    private val allowed = addresses.toSet()
    val port: Int = sockets[0].localPort
    private val outcome = CompletableDeferred<Unit>()
    private val closed = AtomicBoolean()
    internal fun isOpen(): Boolean = !closed.get() && clock.instant().isBefore(expiresAt)
    private val claimed = AtomicBoolean()
    private var settled = false // under this monitor: the reply was written, so no failure may replace it (1.44 F2)
    private val live = AtomicInteger() // loops still accepting (1.44 F1)
    private val active = AtomicInteger()
    private val connections = ConcurrentHashMap.newKeySet<Socket>()
    // What [serve] was given, for [takeSealed] (1.60): a reply taken by a return link is claimed and checked exactly as one that came over a connection.
    @Volatile private var servedTaken: () -> Boolean = { false }
    @Volatile private var servedAccept: ((String) -> Unit)? = null
    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "lb-local").apply { isDaemon = true } }

    companion object {
        const val MAX_CONNECTIONS = 8
        const val MAX_ADDRESSES = 4

        /** [log]: an address left out of the QR (more than four) is counted there, with no address value. */
        fun open(id: String, key: ByteArray, source: AddressSource = PrivateAddresses, clock: Clock = Clock.systemUTC(), lifetime: Duration = Duration.ofMinutes(10), pollMs: Int = 200, openMs: Int = 5_000, log: (String) -> Unit = {}): LocalListener {
            val all = source.addresses().map(::addressText).distinct()
            if (all.isEmpty()) throw LoginBillingException("unreachable_same_wifi")
            if (all.size > MAX_ADDRESSES) log("login-billing local: ${all.size - MAX_ADDRESSES} private addresses left out of the QR (at most $MAX_ADDRESSES)")
            val s = ServerSocket()
            try {
                s.bind(InetSocketAddress(0)) // every interface; only the QR's addresses are served (see loop)
                s.soTimeout = pollMs
            } catch (_: IOException) { s.close(); throw LoginBillingException("unreachable_same_wifi") }
            return LocalListener(id, key, listOf(s), all.take(MAX_ADDRESSES), clock, lifetime, openMs)
        }
    }

    /** Starts listening. [hello] is the plain hello each connection gets first; [accept] checks a reply that opened (throws to refuse it, which ends the request; a not_paid for a "none" reply is still taken). */
    fun serve(hello: String, takenOnRefusal: () -> Boolean = { false }, accept: (String) -> Unit) {
        servedTaken = takenOnRefusal; servedAccept = accept
        expiresAt = clock.instant().plus(lifetime)
        live.set(sockets.size)
        // 1.44 F1: every exit of a loop counts; the last one ends the request (a no-op when it already ended or was settled).
        sockets.forEach { s -> pool.execute { try { loop(s, hello, takenOnRefusal, accept) } finally { if (live.decrementAndGet() == 0) fail(LoginBillingException("request_expired")) } } }
    }

    /** 1.44 F2: runs [write] only while the request is still open, as one step with that check: closed is request_gone, past the lifetime request_expired. After it the request is settled and fail does nothing. */
    @Synchronized fun settle(write: () -> Unit) {
        if (closed.get()) throw LoginBillingException("request_gone")
        if (!clock.instant().isBefore(expiresAt)) throw LoginBillingException("request_expired")
        write()
        settled = true
    }

    /** Returns when a reply was taken; throws the refusal of the reply, request_expired, or request_gone when closed first. */
    suspend fun await() = outcome.await()

    private fun loop(server: ServerSocket, hello: String, takenOnRefusal: () -> Boolean, accept: (String) -> Unit) {
        while (!closed.get()) {
            if (!clock.instant().isBefore(expiresAt)) return fail(LoginBillingException("request_expired"))
            val s = try { server.accept() } catch (_: SocketTimeoutException) { continue } catch (_: IOException) { return }
            if (addressText(s.localAddress) !in allowed) { try { s.close() } catch (_: IOException) {}; continue } // 1.50: not one of the QR's addresses: closed before anything
            if (active.incrementAndGet() > MAX_CONNECTIONS) { active.decrementAndGet(); s.close(); continue }
            connections += s
            try { pool.execute { handle(s, hello, takenOnRefusal, accept) } } catch (_: RejectedExecutionException) { connections -= s; active.decrementAndGet(); s.close() }
            if (closed.get()) s.close()
        }
    }

    private fun handle(s: Socket, hello: String, takenOnRefusal: () -> Boolean, accept: (String) -> Unit) {
        try {
            val opened = try { LocalFrames.read(DeadlineInput(s, openMs), key, id, "open") } catch (_: LoginBillingException) { return }
            // 1.44 F5: an open that does not parse or is not v 1 is dropped.
            if ((try { localJsonOf(opened) } catch (_: Exception) { return }).num("v") != 1L) return
            // A phone that holds the key may take minutes for its person to confirm: from here the connection lives as long as the request.
            s.soTimeout = Duration.between(clock.instant(), expiresAt).toMillis().coerceIn(1, Int.MAX_VALUE.toLong()).toInt()
            val out = s.getOutputStream()
            out.write(LocalFrames.seal(key, id, "hello", hello)); out.flush()
            val reply = try { LocalFrames.read(s.getInputStream(), key, id, "reply") } catch (_: LoginBillingException) { return }
            val (taken, refusal) = claim(reply, takenOnRefusal, accept, strict = false) ?: return
            if (!taken) return
            try { out.write(LocalFrames.seal(key, id, "taken", "{\"v\":1,\"taken\":true}")); out.flush(); s.shutdownOutput() } catch (_: IOException) {}
            end(refusal)
        } catch (_: IOException) {
        } finally {
            connections -= s; active.decrementAndGet(); try { s.close() } catch (_: IOException) {}
        }
    }

    /**
     * The reply's checks, its one claim and [accept] (one place for a connection and for [takeSealed]). Null: dropped and the wait goes on (1.38, 1.44 F5: a reply that does not parse, is not v 1,
     * has no string s or names another request; one that comes after the lifetime or after another claim); with [strict] a dropped reply is thrown as request_invalid or request_gone instead.
     * Otherwise whether taken goes out, and the refusal if accept refused: a "none" reply is taken (1.38), and so is a refused reply whose add was taken (1.57, [takenOnRefusal]); any other refusal ends the request here.
     */
    private fun claim(reply: String, takenOnRefusal: () -> Boolean, accept: (String) -> Unit, strict: Boolean): Pair<Boolean, LoginBillingException?>? {
        fun dropped(code: String): Pair<Boolean, LoginBillingException?>? = if (strict) throw LoginBillingException(code) else null
        val r = try { localJsonOf(reply) } catch (_: Exception) { return dropped("request_invalid") }
        if (r.num("v") != 1L || r.str("s") == null) return dropped("request_invalid")
        if (r.str("id") == null) return dropped("request_invalid")
        if (r.str("id") != id) return dropped("request_gone")
        if (!clock.instant().isBefore(expiresAt) || !claimed.compareAndSet(false, true)) return dropped("request_gone")
        val refusal = try { accept(reply); null } catch (e: LoginBillingException) { e } catch (_: Exception) { LoginBillingException("internal") }
        if (refusal != null && !(r.str("s") == "none" && refusal.code == "not_paid") && !takenOnRefusal()) { fail(refusal); return false to refusal }
        return true to refusal
    }

    private fun end(refusal: LoginBillingException?) { if (refusal != null) fail(refusal) else { outcome.complete(Unit); close() } }

    /**
     * 1.60: a reply that came in a return link ([sealed] = nonce, ciphertext, tag), opened under this request's key and claimed like one from a connection. Returns once the request ended
     * as taken; throws sealed_invalid, request_gone (no served request, another request's reply, a second reply, past the lifetime) or the refusal, as [await] does.
     */
    suspend fun takeSealed(sealed: ByteArray) {
        val accept = servedAccept ?: throw LoginBillingException("request_gone")
        val reply = LocalFrames.openBody(key, id, "reply", sealed)
        val (taken, refusal) = withContext(Dispatchers.IO) { claim(reply, servedTaken, accept, strict = true)!! } // accept may fetch keys: blocking
        if (taken) end(refusal)
        await()
    }

    /**
     * SEC-152: runs [write] only while the request stands (closed: request_gone, past the lifetime: request_expired), as one step with that check, without ending it:
     * for what is recorded about a reply before the request ends in that reply's own result (the add, the outcome).
     */
    @Synchronized fun commitIfOpen(write: () -> Unit) {
        if (closed.get()) throw LoginBillingException("request_gone")
        if (!clock.instant().isBefore(expiresAt)) throw LoginBillingException("request_expired")
        write()
    }

    @Synchronized private fun fail(e: LoginBillingException) {
        if (settled) return
        outcome.completeExceptionally(e); close()
    }

    @Synchronized override fun close() {
        if (!closed.compareAndSet(false, true)) return
        if (!settled) outcome.completeExceptionally(LoginBillingException("request_gone")) // a written reply stands, as on desktop (1.44 F2)
        sockets.forEach { try { it.close() } catch (_: IOException) {} }
        connections.forEach { try { it.close() } catch (_: IOException) {} }
        pool.shutdownNow()
    }
}

/**
 * 1.61: the networks the phone itself is on, each as one interface address and its prefix length; a QR address inside one of them is on the phone's own network. Loopback and down interfaces are not networks.
 * Tests give their own.
 */
fun interface PhoneNetworks {
    fun networks(): List<Pair<InetAddress, Int>>

    companion object {
        val system = PhoneNetworks {
            try {
                NetworkInterface.getNetworkInterfaces()?.toList().orEmpty().filter { it.isUp && !it.isLoopback }
                    .flatMap { n -> n.interfaceAddresses.map { it.address to it.networkPrefixLength.toInt() } }
            } catch (_: SocketException) { emptyList() }
        }
    }
}

/** Whether [a] is inside [net] (the same family and the same leading [Pair.second] bits). */
internal fun insideNetwork(a: InetAddress, net: Pair<InetAddress, Int>): Boolean {
    val x = a.address; val y = net.first.address
    if (x.size != y.size) return false
    var bits = net.second.coerceIn(0, x.size * 8)
    for (i in x.indices) {
        if (bits <= 0) break
        val mask = if (bits >= 8) 0xFF else (0xFF shl (8 - bits)) and 0xFF
        if ((x[i].toInt() and mask) != (y[i].toInt() and mask)) return false
        bits -= 8
    }
    return true
}

/** 1.61: the code a phone gives when no address of [qr] answered: denied, else not_answering when an address is in a network the phone is on, else unreachable_same_wifi. */
internal fun noConnectionCode(qr: LocalQr, networks: PhoneNetworks, denied: Boolean): String = when {
    denied -> "local_network_denied"
    networks.networks().let { nets -> qr.addresses.any { a -> addressLiteral(a)?.let { ad -> nets.any { insideNetwork(ad, it) } } == true } } -> "not_answering"
    else -> "unreachable_same_wifi"
}

/**
 * 0.28.2: what the phone tells when it ends with not_answering or unreachable_same_wifi after a failed LAN try: counts only (the phone's networks by family, the QR's addresses, how many are inside a network,
 * the platform's refusal), never an address, a prefix or an interface name. It tells an empty list of phone networks (none found) from a phone that is on another network.
 */
internal fun networkDiagnostic(qr: LocalQr, networks: PhoneNetworks, denied: Boolean): String {
    val nets = try { networks.networks() } catch (_: Exception) { emptyList() }
    val inside = qr.addresses.count { a -> addressLiteral(a)?.let { ad -> nets.any { insideNetwork(ad, it) } } == true }
    return "phone networks v4=${nets.count { it.first.address.size == 4 }} v6=${nets.count { it.first.address.size == 16 }}, qr addresses ${qr.addresses.size}, inside $inside, denied $denied"
}

/** 0.28.2: the refusal of a failed LAN try as an exception: the code of [noConnectionCode], and for not_answering and unreachable_same_wifi the counts-only [networkDiagnostic] as its detail. */
internal fun noConnection(qr: LocalQr, networks: PhoneNetworks, denied: Boolean): LoginBillingException {
    val code = noConnectionCode(qr, networks, denied)
    return LoginBillingException(code, detail = if (code == "local_network_denied") null else networkDiagnostic(qr, networks, denied))
}

/** 1.61: a connect the platform refuses for this app's local network access: a SecurityException, or an EPERM / permission refusal. */
internal fun isDeniedConnect(e: Exception): Boolean =
    e is SecurityException || (e is IOException && (e.message ?: "").let { it.contains("EPERM") || it.contains("Operation not permitted") || it.contains("Permission denied") })

/** 1.61: the texts of the three codes a phone gives when it cannot reach the wanting device (vectors/words.json); a product shows them as they are. */
object LocalWords {
    private val ja = mapOf(
        "local_network_denied" to "このアプリに、ローカルネットワークを使う許可がありません。設定で、このアプリの「ローカルネットワーク」をオンにしてから、QRを出している端末で新しいQRを出して、もう一度読んでください。",
        "not_answering" to "同じネットワークにはつながっていますが、QRを出している端末が応答しません。その端末のセキュリティソフトやファイアウォールが、接続を止めているかもしれません。その端末で、QRを出しているアプリの通信を許可してください（Windowsでは、つないでいるネットワークを「プライベート」にしてください）。そのあと、新しいQRを出して、もう一度読んでください。",
        "unreachable_same_wifi" to "QRを出している端末と、同じネットワーク（同じLAN）につながっていません。両方を同じネットワークにつないでから、新しいQRを出して、もう一度読んでください。",
    )

    /** The Japanese text of [code] (local_network_denied, not_answering, unreachable_same_wifi); null for any other code. */
    fun ja(code: String): String? = ja[code]
}

/** The phone's side: connects to a QR's addresses in turn, reads the hello. Plain blocking calls: run them off the main thread. */
class LocalConnector(private val connectTimeoutMs: Int = 3_000, private val readTimeoutMs: Int = 60_000, private val quickMs: Int = 5_000, private val networks: PhoneNetworks = PhoneNetworks.system) {
    /** 1.61 (0.25.1): whether an address of [qr] is one of this phone's own interface addresses: the wanting app is then on this same phone, and no LAN try is made. */
    fun onThisPhone(qr: LocalQr): Boolean = networks.networks().let { nets ->
        qr.addresses.any { a -> addressLiteral(a)?.let { ad -> nets.any { it.first.address.contentEquals(ad.address) } } == true }
    }

    /** 0.28.2: the counts-only line for a LAN try that ended without an answer (see [networkDiagnostic]). */
    fun diagnostic(qr: LocalQr, denied: Boolean = false): String = networkDiagnostic(qr, networks, denied)

    fun connect(qr: LocalQr): LocalSession = connect(qr, null)

    /** [first]: the address that already worked for this QR, tried before the others. */
    internal fun connect(qr: LocalQr, first: String?): LocalSession {
        var denied = false
        for (a in first?.let { listOf(it) + (qr.addresses - it) } ?: qr.addresses) {
            val address = addressLiteral(a) ?: continue
            val s = Socket()
            try {
                try { s.connect(InetSocketAddress(address, qr.port), connectTimeoutMs) } catch (e: IOException) { s.close(); if (isDeniedConnect(e)) denied = true; continue } // a failed connect tries the next address
                // 1.44 F7: once connected, a peer that goes away is connection_closed, not another address.
                val input = EofSeen(s.getInputStream())
                try {
                    s.soTimeout = readTimeoutMs
                    s.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "open", "{\"v\":1}")); flush() }
                    return LocalSession(s, qr, LocalFrames.read(input, qr.key, qr.id, "hello"), a)
                } catch (_: IOException) {
                    throw LoginBillingException("connection_closed")
                } catch (e: LoginBillingException) {
                    throw if (e.code == "sealed_invalid" && input.eof) LoginBillingException("connection_closed") else e
                }
            } catch (e: SecurityException) {
                s.close(); throw LoginBillingException("local_network_denied")
            } catch (e: LoginBillingException) {
                s.close(); throw e
            }
        }
        throw noConnection(qr, networks, denied) // 1.61
    }

    /**
     * 1.60: the phone's try of the LAN when it holds the code already: the first address that connects, a sealed open and the hello read within [readMs]. Any failure is the cause as a code
     * (1.61: local_network_denied, not_answering, unreachable_same_wifi), thrown for the caller to carry beside the return link: nothing listens, the wanting app is suspended and never answers,
     * the platform refuses local network access.
     */
    fun connectQuick(qr: LocalQr, readMs: Int = quickMs): LocalSession {
        var denied = false
        for (a in qr.addresses) {
            val address = addressLiteral(a) ?: continue
            val s = Socket()
            try {
                try { s.connect(InetSocketAddress(address, qr.port), connectTimeoutMs) } catch (e: IOException) { s.close(); if (isDeniedConnect(e)) denied = true; continue }
                s.soTimeout = readMs
                s.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "open", "{\"v\":1}")); flush() }
                return LocalSession(s, qr, LocalFrames.read(s.getInputStream(), qr.key, qr.id, "hello"), a)
            } catch (e: Exception) {
                try { s.close() } catch (_: IOException) {}
                throw if (e is SecurityException) LoginBillingException("local_network_denied")
                else LoginBillingException("not_answering", detail = diagnostic(qr)) // connected, then silent or closed: it is on the phone's own network and does not answer
            }
        }
        throw noConnection(qr, networks, denied)
    }
}

/** Remembers that the stream ended: the frame reader answers sealed_invalid for a short frame, and a frame cut by the peer's end is connection_closed (1.44 F7). */
private class EofSeen(private val input: InputStream) : InputStream() {
    @Volatile var eof = false
    override fun read(): Int = input.read().also { if (it < 0) eof = true }
    override fun read(b: ByteArray, off: Int, len: Int): Int = input.read(b, off, len).also { if (it < 0) eof = true }
}

class LocalSession internal constructor(private val socket: Socket, private val qr: LocalQr, val hello: String, internal val address: String) : Closeable {
    fun send(reply: String) {
        try { socket.getOutputStream().apply { write(LocalFrames.seal(qr.key, qr.id, "reply", reply)); flush() } } catch (_: IOException) { throw LoginBillingException("connection_closed") } // 1.44 F7
    }

    /** 1.60: [readTaken] with a limit: true taken, false the wanting device closed or refused, null nothing came within [ms]. */
    fun readTakenWithin(ms: Int): Boolean? {
        socket.soTimeout = ms
        return try { localJsonOf(LocalFrames.read(socket.getInputStream(), qr.key, qr.id, "taken")).let { (it["taken"] as? JsonPrimitive)?.contentOrNull == "true" } }
        catch (_: SocketTimeoutException) { null } catch (_: Exception) { false }
    }

    /** The wanting device's sealed "taken"; anything else (it refused the reply, or closed) is device_refused. */
    fun readTaken() {
        val ok = try { localJsonOf(LocalFrames.read(socket.getInputStream(), qr.key, qr.id, "taken")).let { (it["taken"] as? JsonPrimitive)?.contentOrNull == "true" } } catch (_: Exception) { false }
        if (!ok) throw LoginBillingException("device_refused")
    }

    override fun close() { try { socket.close() } catch (_: IOException) {} }
}

/** What the phone's own store and sign-in made for one request: s "apple" | "google" | "none", with the proof fields and the token (pt: the phone's fresh token for this request). */
class PhoneReply(val s: String, val jws: String? = null, val data: String? = null, val sig: String? = null, val pt: String? = null)

/** The phone's answer. 1.60: [ReturnLink] when a join code was answered and the LAN did not end in taken: the product shows [link] as a button that opens the wanting app, and a copy button. */
sealed class LocalAnswered {
    object Taken : LocalAnswered() { override fun toString() = "Taken" }
    object NoPurchase : LocalAnswered() { override fun toString() = "NoPurchase" }
    object Declined : LocalAnswered() { override fun toString() = "Declined" }
    /** [cause] (1.61): why the LAN did not end in taken, as a code of [LocalWords] (local_network_denied, not_answering, unreachable_same_wifi); show its text beside the button. */
    class ReturnLink(val link: String, val cause: String? = null) : LocalAnswered() { override fun toString() = "ReturnLink" }
}

/**
 * The phone's whole answer to a QR (docs/local-form.md steps 3 to 5): connect, check the hello against the QR's hash (1.48 K2: over t, and k and r when the hello carries them;
 * a hello with only one of k and r is request_invalid) and the hello's token against the phone's own sign-in, [confirm], then the reply from [reply] (given the nonce for its
 * token and whether a pt is needed even with no purchase), sent and taken (1.38: also a "none" reply, answered [LocalAnswered.NoPurchase] once taken).
 * [own] reads the phone's own kept sign-in (provider and subject; null when none): it is read before the confirm (null: signin_required; another provider or subject than the token's: other_account)
 * and again after it (1.48: none: signin_required; another account than the one checked: other_account).
 * 1.47: a phone whose [keyholes] role is parent and whose kept key belongs to that kept sign-in's account (1.48: it never makes a key here) signs, after the confirm, the add of the key
 * and role the hello carried (k, r) and puts it in the reply (a "none" reply too); a k that is not a point, or an r that is neither parent nor child, is request_invalid before the
 * confirm. 1.48 K1: the pt of a reply that carries an add is made with the add's nonce, and is asked for on a "none" reply too. It keeps nothing. Any other phone sends no add.
 */
class LocalPhone(
    private val audiences: List<String>,
    private val jwks: JwksFetcher = HttpJwksFetcher(),
    private val clock: Clock = Clock.systemUTC(),
    private val connector: LocalConnector = LocalConnector(),
    private val keyholes: LocalKeyholes? = null,
    /** 0.28.2: the app's own log; one counts-only line when a LAN try ends in not_answering or unreachable_same_wifi (no address, prefix or interface name). */
    private val log: (String) -> Unit = {},
) {
    private fun logCause(code: String, detail: String?) { if (detail != null && (code == "not_answering" || code == "unreachable_same_wifi")) log("login-billing local: $code: $detail") }

    suspend fun answer(qr: LocalQr, own: () -> Pair<String, String>?, confirm: suspend () -> Boolean, reply: suspend (nonce: String, ptNeeded: Boolean) -> PhoneReply): LocalAnswered =
        answerWithRole(qr, own, { confirm() }, reply)

    /**
     * 1.54: [answer] whose confirm is given the role the wanting device asks for, as its hello says it: "parent" (a hand-over of the parent role) or "child" (a child's add);
     * null when the hello carried no key and role. The product's confirm screen can then tell a hand-over from an ordinary add. Nothing else differs.
     */
    suspend fun answerWithRole(qr: LocalQr, own: () -> Pair<String, String>?, confirm: suspend (role: String?) -> Boolean, reply: suspend (nonce: String, ptNeeded: Boolean) -> PhoneReply): LocalAnswered {
        suspend fun connect(first: String? = null): LocalSession = withContext(Dispatchers.IO) { try { connector.connect(qr, first) } catch (e: LoginBillingException) { logCause(e.code, e.detail); throw e } }
        // 0.31.8: the connection that gives the hello is closed before the confirm and any sign-in sheet (Android drops an idle socket while the app is away); the reply goes on a new one.
        val (helloText, address) = connect().use { it.hello to it.address }
        val hello = try { localJsonOf(helloText) } catch (_: Exception) { throw LoginBillingException("request_invalid") }
        val t = hello.str("t")
        // 1.46: every request carries its wanting device's own token: a hello without t, or a QR without its hash, is no request.
        if (t == null || qr.hash == null) throw LoginBillingException("request_invalid")
        // 1.48 K2: k and r come together or not at all, and h covers them; checked whether or not this phone will sign.
        val k = hello.str("k")
        val role = hello.str("r")
        if ((hello["k"] == null) != (hello["r"] == null) || (hello["k"] != null && (k == null || role == null))) throw LoginBillingException("request_invalid")
        if (Keyholes.helloHash(t, k, role) != qr.hash) throw LoginBillingException("request_invalid")
        val prepared = prepare(qr.id, t, k, role, own, confirm, reply) ?: return LocalAnswered.Declined
        connect(address).use { again ->
            if (again.hello != helloText) throw LoginBillingException("request_invalid") // the request this reply was made for
            withContext(Dispatchers.IO) { again.send(prepared.json); again.readTaken() } // 1.38: taken for "none" too
        }
        return if (prepared.none) LocalAnswered.NoPurchase else LocalAnswered.Taken
    }

    /** What the phone has made for one request: the reply's JSON, and whether it says "none". */
    private class Prepared(val json: String, val none: Boolean)

    /**
     * The steps both ways in share (docs/local-form.md steps 4 to 5), from the hello's token [t] and its [k] and [role] (null when it carried none; already checked together): the token against
     * the phone's own sign-in, [confirm] (null when declined: nothing is sent), the sign-in again, then the reply. [own] is read before the confirm (null: signin_required; another provider or subject than the token's: other_account)
     * and again after it (1.48: none: signin_required; another account than the one checked: other_account).
     */
    private suspend fun prepare(id: String, t: String, k: String?, role: String?, own: () -> Pair<String, String>?, confirm: suspend (role: String?) -> Boolean, reply: suspend (nonce: String, ptNeeded: Boolean) -> PhoneReply, tokenNonce: String = localNonce("lbl2", id)): Prepared? {
        val provider = identityProvider(t) ?: throw LoginBillingException("request_invalid") // the token's own provider, as Swift prepareReply
        val claims = withContext(Dispatchers.IO) {
            verifyIdentityToken(t, provider, jwks.keys(provider), audiences, tokenNonce, clock.instant())
        }
        val checked = own() ?: throw LoginBillingException("signin_required")
        if (checked.first != provider || claims.sub != checked.second) throw LoginBillingException("other_account")
        val parent = keyholes // 1.49: any phone of this account signs; the server takes the add only from the entry's parent
        if (parent != null && withContext(Dispatchers.IO) { parent.keys.keptFor(checked.first, checked.second) } != null && k != null) {
            if (!Keyholes.isPoint(k) || (role != "parent" && role != "child")) throw LoginBillingException("request_invalid")
        }
        if (!confirm(role)) return null
        // 1.48: the sign-in is read again; the key is read only after it.
        val now = own() ?: throw LoginBillingException("signin_required")
        if (now != checked) throw LoginBillingException("other_account")
        val signer = withContext(Dispatchers.IO) { parent?.keys?.keptFor(now.first, now.second) }
        val willAdd = signer != null && k != null && role != null && Keyholes.isPoint(k) && (role == "parent" || role == "child")
        val r = reply(if (willAdd) Keyholes.addNonce(id, signer!!.pub())!! else localNonce("lbp2", id), willAdd)
        // 1.48 K1: an add goes only with its pt; a none reply without one is a plain none.
        val add = if (willAdd && r.pt != null) withContext(Dispatchers.IO) { Keyholes.signAdd(parent!!.appId, signer!!, k!!, role!!, clock.millis()) } else null
        val json = buildJsonObject {
            put("v", 1); put("id", id); put("s", r.s)
            r.jws?.let { put("jws", it) }; r.data?.let { put("data", it) }; r.sig?.let { put("sig", it) }
            r.pt?.let { put("pt", it) }
            add?.let { put("add", wireJson.encodeToJsonElement(Add.serializer(), it)) }
        }
        return Prepared(json.toString(), r.s == "none")
    }

    /**
     * 1.60: the phone's whole answer to a join code (the join link with lbc1: as pasted or opened): the code is read ([parseCode]: qr_invalid) and answered as a QR plus its hello, with the same
     * checks, confirm, store, pt and add. Delivery: the LAN first ([LocalConnector.connectQuick], at most 5 s for the hello and 5 s for taken; no connection is no error), and taken ends it as
     * [LocalAnswered.Taken] or [LocalAnswered.NoPurchase]; a wanting device that closed with no taken is device_refused; otherwise [LocalAnswered.ReturnLink] (the code's wanting app id; none: unreachable_same_wifi). It keeps nothing.
     */
    suspend fun answerCode(text: String, own: () -> Pair<String, String>?, confirm: suspend (role: String?) -> Boolean, reply: suspend (nonce: String, ptNeeded: Boolean) -> PhoneReply): LocalAnswered =
        answerCode(parseCode(text), own, confirm, reply)

    /** [answerCode] for a code that was read already. */
    suspend fun answerCode(code: LocalCode, own: () -> Pair<String, String>?, confirm: suspend (role: String?) -> Boolean, reply: suspend (nonce: String, ptNeeded: Boolean) -> PhoneReply): LocalAnswered {
        val prepared = prepare(code.qr.id, code.token, code.deviceKey, code.role, own, confirm, reply, code.identityNonce) ?: return LocalAnswered.Declined
        if (connector.onThisPhone(code.qr)) { // 1.61 (0.25.1): the wanting app is on this phone and suspended: no LAN try, no wait, no cause; with no way back there is nothing to give
            val w = code.wantingAppId ?: throw LoginBillingException("qr_invalid")
            return LocalAnswered.ReturnLink(makeReturnLink(w, code.qr.id, code.qr.key, prepared.json))
        }
        var cause: String? = null
        val taken = withContext(Dispatchers.IO) {
            try {
                connector.connectQuick(code.qr).use { s -> try { s.send(prepared.json); s.readTakenWithin(5_000) } catch (_: LoginBillingException) { null } }
                    .also { if (it == null) { cause = "not_answering"; logCause("not_answering", connector.diagnostic(code.qr)) } } // sent, and no taken in time: it answers the network, not this
            } catch (e: LoginBillingException) { cause = e.code; logCause(e.code, e.detail); null } catch (_: SecurityException) { cause = "local_network_denied"; null }
        }
        if (taken == true) return if (prepared.none) LocalAnswered.NoPurchase else LocalAnswered.Taken
        if (taken == false) throw LoginBillingException("device_refused")
        val w = code.wantingAppId ?: throw LoginBillingException(cause ?: "not_answering")
        return LocalAnswered.ReturnLink(makeReturnLink(w, code.qr.id, code.qr.key, prepared.json), cause)
    }

    /**
     * 1.57: the phone's whole answer to a browser's QR (docs/keyholes.md, the browser as a child): reads [text] (qr_invalid), checks the token (the provider's keys, issuer, audience among
     * [audiences], expiry, nonce bound to the browser's key and request id: request_invalid, request_expired, other_request) and that its subject is this phone's own kept sign-in
     * (none: signin_required; another provider or subject: other_account), asks [confirm] for role "child", reads the sign-in again, signs the add of the browser's key with this
     * phone's kept key of that account (no_key) and sends it through [LocalKeyholes.admit] (admit_missing when none is configured, checked before anything else is asked).
     * Answers [LocalAnswered.Taken] once admitted, [LocalAnswered.Declined] when confirm said no (nothing is sent). It keeps nothing.
     */
    suspend fun answerBrowser(text: String, own: () -> Pair<String, String>?, confirm: suspend (role: String) -> Boolean): LocalAnswered {
        val qr = parseBrowserQr(text)
        val admit = keyholes?.admit ?: throw LoginBillingException("admit_missing")
        if (qr.appId != keyholes.appId) throw LoginBillingException("wrong_app") // 1.59: another app's link is never answered
        val claims = withContext(Dispatchers.IO) { verifyIdentityToken(qr.token, qr.provider, jwks.keys(qr.provider), audiences, localNonce("lbw1", "${qr.id}|${qr.key}"), clock.instant()) }
        val checked = own() ?: throw LoginBillingException("signin_required")
        if (checked.first != qr.provider || claims.sub != checked.second) throw LoginBillingException("other_account")
        if (!confirm("child")) return LocalAnswered.Declined
        // The sign-in is read again after the confirm, and the key only after it.
        val now = own() ?: throw LoginBillingException("signin_required")
        if (now != checked) throw LoginBillingException("other_account")
        val add = withContext(Dispatchers.IO) {
            val signer = keyholes.keys.keptFor(checked.first, checked.second) ?: throw LoginBillingException("no_key")
            Keyholes.signAdd(keyholes.appId, signer, qr.key, "child", clock.millis())
        }
        admit.admit(add, qr.consent)
        return LocalAnswered.Taken
    }

}

// The issuer only selects a verifier. The verifier checks it again after verifying the signature.
internal fun identityProvider(token: String): String? = try {
    val issuer = localJsonOf(String(Binding.fromB64u(token.split('.')[1])!!, Charsets.UTF_8)).str("iss")
    when (issuer) {
        "https://appleid.apple.com" -> "apple"
        "https://accounts.google.com", "accounts.google.com" -> "google"
        else -> null
    }
} catch (_: Exception) { null }
