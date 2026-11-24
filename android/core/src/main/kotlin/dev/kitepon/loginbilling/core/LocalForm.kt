package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.time.Clock
import java.time.Duration
import java.time.Instant

/*
 * The local form's wanting device (contract 1.36 section 10; docs/local-form.md): a request shown as a QR, one reply taken from the phone
 * over the local network, kept on this device. No server takes part. A token, a proof and a subject never reach a message, toString or log.
 */

/**
 * What the product names: its Google client ids, the stores' rules (a store it does not use stays null), Play's days (1.36: 31 when none), and
 * [freeAccounts] (1.43): lowercase hex SHA-256 of provider + ":" + subject, accounts outside billing (hashes, never raw subjects; compared case-insensitively),
 * checked against this device's own kept sign-in only (paidUntil); a reply's token is never used for it.
 * [appleWeb] (1.46): Apple's web sign-in for a device that is not Apple's; its Services ID must be one of [audiences].
 */
class LocalConfig(val audiences: List<String>, val apple: AppleRules? = null, val play: PlayRules? = null, val googleDays: Long = 31, val freeAccounts: List<String> = emptyList(), val appleWeb: AppleWeb? = null) {
    init {
        require(appleWeb == null || appleWeb.servicesId in audiences) { "appleWeb.servicesId must be one of audiences" }
        require(googleDays >= 1) { "googleDays must be at least 1" } // 1.38: a Play period of no whole day never passes accept
    }
    private val freeSet = freeAccounts.map { it.lowercase() }.toSet()
    internal fun isFree(provider: String, subject: String) = freeSet.isNotEmpty() && sha256Hex("$provider:$subject") in freeSet
    private fun sha256Hex(text: String) = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
}

/** Makes a Google identity token for [nonce] (Credential Manager on Android, the browser and a loopback address on desktops). */
fun interface GoogleTokenSource { suspend fun token(nonce: String): String }

/** A provider's published keys ("apple" or "google"); a plain blocking call. */
fun interface JwksFetcher { fun keys(provider: String): List<Jwk> }

/** The provider's published keys over https, cached [ttl] (shortcut: no forced refetch for an unknown kid; a rotation is picked up when the cache ends). */
class HttpJwksFetcher(private val clock: Clock = Clock.systemUTC(), private val ttl: Duration = Duration.ofHours(1)) : JwksFetcher {
    private class Cached(val keys: List<Jwk>, val at: Instant)
    private val cache = HashMap<String, Cached>()

    @Synchronized override fun keys(provider: String): List<Jwk> {
        cache[provider]?.takeIf { it.at.plus(ttl).isAfter(clock.instant()) }?.let { return it.keys }
        val url = when (provider) {
            "apple" -> "https://appleid.apple.com/auth/keys"
            "google" -> "https://www.googleapis.com/oauth2/v3/certs"
            else -> throw LoginBillingException("request_invalid")
        }
        val c = URL(url).openConnection() as HttpURLConnection
        try {
            c.connectTimeout = 10_000; c.readTimeout = 10_000; c.instanceFollowRedirects = false
            if (c.responseCode != 200) throw LoginBillingException("request_invalid")
            val keys = parseJwks(c.inputStream.readNBytes(256 * 1024).toString(Charsets.UTF_8))
            cache[provider] = Cached(keys, clock.instant())
            return keys
        } catch (e: java.io.IOException) {
            throw LoginBillingException("offline")
        } finally { c.disconnect() }
    }
}

/** shortcut: the JVM store is one plain file the product names (protect it as the platform allows); Android passes its Keystore-backed store. */
class FileLocalStore(file: File) : PassStore {
    private val files = LibraryFiles(file.absoluteFile.parentFile)
    private val name = file.name
    override fun get(): String? = files.read(name)?.toString(Charsets.UTF_8)
    override fun set(pass: String) = files.write(name, pass.toByteArray(Charsets.UTF_8))
    override fun delete() = files.delete(name)
}

/** Paid until [until] (null for a one-time purchase), in [store] ("apple" or "google"; "free" for an account of [LocalConfig.freeAccounts], with no product). */
class LocalPaid(val productId: String, val until: Instant?, val store: String)

/** One request: show [qr], then [awaitPaid]; [close] ends it (awaitPaid then fails with request_gone). */
class LocalRequest internal constructor(val qr: String, val expiresAt: Instant, private val wait: suspend () -> LocalPaid, private val stop: () -> Unit) {
    suspend fun awaitPaid(): LocalPaid = wait()
    fun close() = stop()
    override fun toString() = "LocalRequest"
}

class LocalForm(
    private val config: LocalConfig,
    private val tokens: GoogleTokenSource?,
    private val appleTokens: AppleTokenSource? = null,
    private val store: PassStore,
    private val jwks: JwksFetcher = HttpJwksFetcher(),
    private val addresses: AddressSource = PrivateAddresses,
    private val clock: Clock = Clock.systemUTC(),
    private val lifetime: Duration = Duration.ofMinutes(10),
    private val pollMs: Int = 200,
    private val openMs: Int = 5_000,
    private val connector: LocalConnector = LocalConnector(),
) {
    /** [provider] and [sub]: the provider and subject of this request's own token (1.46: every request has one); the phone's pt must be the same account. */
    private class Open(val id: String, val provider: String, val sub: String, val listener: LocalListener) { @Volatile var paid: LocalPaid? = null }

    @Volatile private var current: Open? = null
    // 1.38 (L3): one lock for signInLocal, signOutLocal, accept and a new request; [epoch] counts the sign-ins and sign-outs that end an account, so a reply
    // verified before one of them is never written after it. The lock is never held while a token or key is fetched.
    private val lock = Any()
    private var epoch = 0
    private val json = Json { ignoreUnknownKeys = true }

    private fun JsonObject.str(key: String) = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonObject.num(key: String) = (this[key] as? JsonPrimitive)?.takeIf { !it.isString }?.contentOrNull?.toLongOrNull()

    // What this device keeps: provider "p" and subject "sub", and the accepted reply ("s", the proof, and for Google the pt's "iat").
    private fun kept(): JsonObject? = store.get()?.let { try { json.parseToJsonElement(it).jsonObject } catch (_: Exception) { null } }

    private fun sha256(text: String) = Binding.b64u(MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)))

    /** This device's own token of [provider] for [nonce]: Google's, or (1.46) Apple's by web sign-in where [appleTokens] is given (Apple is native on Apple's devices). */
    private suspend fun ownToken(provider: String, nonce: String): String = when (provider) {
        "google" -> (tokens ?: throw LoginBillingException("signin_failed")).token(nonce)
        "apple" -> (appleTokens ?: throw LoginBillingException("provider_unsupported")).token(nonce)
        else -> throw LoginBillingException("provider_unsupported")
    }

    /** Signs in with Google, or with Apple where [appleTokens] is given (else provider_unsupported). Keeps provider and subject. */
    suspend fun signInLocal(provider: String) {
        if (provider != "google" && provider != "apple") throw LoginBillingException("provider_unsupported")
        val nonce = Binding.b64u(randomBytes(16))
        val claims = withContext(Dispatchers.IO) { verifyIdentityToken(ownToken(provider, nonce), provider, jwks.keys(provider), config.audiences, nonce, clock.instant()) }
        synchronized(lock) {
            val old = kept()
            // The same account again keeps what it was paid for; another account starts clean and ends the open request.
            if (old?.str("p") == provider && old.str("sub") == claims.sub) return
            endOpen()
            store.set(buildJsonObject { put("p", provider); put("sub", claims.sub) }.toString())
        }
    }

    // Under [lock]: ends the open request and every reply of it already being checked.
    private fun endOpen() {
        epoch++
        current?.listener?.close()
        current = null
    }

    /**
     * Listens on this device's private addresses and returns the request to show. [provider] makes a fresh token of its own for this request
     * (a sign-in, also with nothing kept: the token must be made for this request; 1.37 as ruled on Anis's reading; "apple" by web sign-in, 1.46, provider_unsupported
     * without [appleTokens]); a subject other than the kept one replaces it when the reply is accepted. The hello carries the token, the QR its hash.
     * No private address: unreachable_same_wifi, before any sign-in sheet.
     */
    suspend fun makeRequest(provider: String): LocalRequest {
        if (provider != "google" && provider != "apple") throw LoginBillingException("bad_request")
        if (provider == "apple" && appleTokens == null) throw LoginBillingException("provider_unsupported")
        val id = Binding.b64u(randomBytes(16))
        val key = randomBytes(16)
        val listener = LocalListener.open(id, key, addresses, clock, lifetime, pollMs, openMs) // bound before any sheet: no private address fails before it
        val seen = synchronized(lock) { epoch } // 1.44 F6: a sign-out or another account's sign-in while the sheet is open ends this request
        try {
            val token = ownToken(provider, localNonce("lbl2", id))
            val sub = withContext(Dispatchers.IO) { verifyIdentityToken(token, provider, jwks.keys(provider), config.audiences, localNonce("lbl2", id), clock.instant()) }.sub
            val open = Open(id, provider, sub, listener)
            synchronized(lock) {
                if (epoch != seen) throw LoginBillingException("request_gone") // the catch below closes the listener; nothing is registered
                current?.listener?.close(); current = open
            }
            listener.serve(buildJsonObject { put("v", 1); put("t", token) }.toString()) { accept(it) }
            val qr = makeQr(id, key, listener.addresses, listener.port, sha256(token))
            return LocalRequest(qr, listener.expiresAt, { listener.await(); open.paid ?: throw LoginBillingException("request_gone") }, listener::close)
        } catch (e: Throwable) {
            listener.close(); throw e
        }
    }

    /**
     * Checks a reply for the open request (a plain blocking call: it may fetch keys). One reply only: any reply of this request's id uses it up.
     * request_gone: no open request, another id, already taken, or the device signed out (or signed in as another account) meanwhile: then nothing is written.
     */
    fun accept(reply: String): LocalPaid {
        val (open, r, seen) = synchronized(lock) {
            val open = current ?: throw LoginBillingException("request_gone")
            val r = try { json.parseToJsonElement(reply).jsonObject } catch (_: Exception) { throw LoginBillingException("request_invalid") }
            if (r.str("id") != open.id) throw LoginBillingException("request_gone")
            current = null
            Triple(open, r, epoch)
        }
        val now = clock.instant()
        val s = r.str("s")
        if (s == "none") throw LoginBillingException("not_paid")
        if (s != "apple" && s != "google") throw LoginBillingException("request_invalid")
        // 1.46: pt is required, of this request's own provider and subject; the kept sign-in is replaced by it below (1.37 as ruled).
        val provider = open.provider
        val claims = verifyIdentityToken(r.str("pt") ?: throw LoginBillingException("proof_invalid"), provider, jwks.keys(provider), config.audiences, localNonce("lbp2", open.id), now)
        if (claims.sub != open.sub) throw LoginBillingException("other_account")
        val paid: LocalPaid
        val record = buildJsonObject {
            put("p", provider); put("sub", claims.sub); put("s", s)
            if (s == "apple") {
                val jws = r.str("jws") ?: throw LoginBillingException("proof_invalid")
                paid = applePaid(jws, now)
                put("jws", jws)
            } else {
                val data = r.str("data") ?: throw LoginBillingException("proof_invalid")
                val sig = r.str("sig") ?: throw LoginBillingException("proof_invalid")
                // A Play proof states no end: it counts from pt's iat, so only a Google request (Google's pt) can be answered by one.
                if (provider != "google") throw LoginBillingException("request_invalid")
                paid = googlePaid(data, sig, claims.iat, now)
                put("data", data); put("sig", sig); put("iat", claims.iat.epochSecond)
            }
        }
        synchronized(lock) {
            if (epoch != seen) throw LoginBillingException("request_gone")
            open.listener.settle { store.set(record.toString()) } // 1.44 F2: written only while the request is open; a reply that ends after the 10 minutes writes nothing
        }
        open.paid = paid
        return paid
    }

    private fun applePaid(jws: String, now: Instant): LocalPaid {
        val p = verifyAppleTransaction(jws, config.apple ?: throw LoginBillingException("not_this_app"), now)
        return LocalPaid(p.productId, p.until, "apple")
    }

    private fun googlePaid(data: String, sig: String, iat: Instant, now: Instant): LocalPaid {
        val p = verifyPlayPurchase(data, sig, config.play ?: throw LoginBillingException("not_this_app"))
        val until = iat.plus(Duration.ofDays(config.googleDays))
        if (!until.isAfter(now)) throw LoginBillingException("ended")
        return LocalPaid(p.productId, until, "google")
    }

    /** The kept reply checked again against now (call at every app opening); null when none or ended, or no sign-in is kept (1.40): then make a new request. */
    fun paidUntil(): LocalPaid? {
        val k = kept() ?: return null
        // 1.40: a paid record never pays without its sign-in (1.31: a sign-out always leaves the device signed out).
        val p = k.str("p"); val sub = k.str("sub")
        if (p.isNullOrEmpty() || sub.isNullOrEmpty()) return null
        if (config.isFree(p, sub)) return LocalPaid("", null, "free") // 1.43: a listed account counts as paid with no purchase and no reply
        val now = clock.instant()
        return try {
            when (k.str("s")) {
                "apple" -> applePaid(k.str("jws") ?: return null, now)
                "google" -> googlePaid(k.str("data") ?: return null, k.str("sig") ?: return null, Instant.ofEpochSecond(k.num("iat") ?: return null), now)
                else -> null
            }
        } catch (_: Exception) { null } // a record that does not read (a date no Instant holds) is no pass, never a crash (1.38)
    }

    /** The phone's role (see [LocalPhone]): this device's own Google subject is the one signInLocal kept. */
    suspend fun answer(qr: LocalQr, confirm: suspend () -> Boolean, reply: suspend (nonce: String, helloHadToken: Boolean) -> PhoneReply): LocalAnswered =
        LocalPhone(config.audiences, jwks, clock, connector).answer(qr, kept()?.takeIf { it.str("p") == "google" }?.str("sub"), confirm, reply)

    /** Removes provider, subject and the accepted reply; nothing to tell anyone. */
    fun signOutLocal() {
        synchronized(lock) {
            endOpen()
            store.delete()
        }
    }
}
