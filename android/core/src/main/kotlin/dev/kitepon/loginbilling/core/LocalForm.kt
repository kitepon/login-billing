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
class LocalConfig(val audiences: List<String>, val apple: AppleRules? = null, val play: PlayRules? = null, val googleDays: Long = 31, val freeAccounts: List<String> = emptyList(), val appleWeb: AppleWeb? = null, val appId: String? = null) {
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

/** 1.48 11.10: the kept sign-in as the product reads it: the provider and the account's hash (lowercase hex SHA-256 of provider + ":" + subject, as freeAccounts), never the subject. */
class LocalSignIn(val provider: String, val account: String) {
    override fun equals(other: Any?) = other is LocalSignIn && other.provider == provider && other.account == account
    override fun hashCode() = account.hashCode()
    override fun toString() = "LocalSignIn($provider)"
}

/** Paid until [until] (null for a one-time purchase), in [store] ("apple" or "google"; "free" for an account of [LocalConfig.freeAccounts], with no product). */
class LocalPaid(val productId: String, val until: Instant?, val store: String)

/**
 * 1.63: how a taken reply ended, for [LocalRequest.awaitOutcome] and [LocalForm.take]. [add] is the parent's add taken for this device's key (null: no keyholes, no add, or one that did not check);
 * [joined] is true exactly then, so a product reads [joined] and never an error code to know the device joined. [paid] is the counted purchase (null for a "none" reply or a refused proof).
 * [refused] is the store proof's own code when this device's rules refused it (not_this_app, product_unknown, sandbox_refused ...), else null: a refused proof is an answer here, never a throw.
 */
class LocalOutcome(val add: Add?, val paid: LocalPaid?, val refused: String?) {
    val joined: Boolean get() = add != null
}

/** 1.57: what a phone sends the add of a browser's key through (keys/admit); [KeyholeClient] is one. A plain interface, so no lambda can be taken for it. */
interface BrowserAdmit {
    /** 1.59: [consent] is the browser's own, from its QR, sent unchanged. */
    suspend fun admit(add: Add, consent: AdmitConsent)
}

/**
 * Contract 1.47 (docs/keyholes.md) in the local form: this device's keyholes setting. [appId] is the product's app id, [keys] the part's own store of the device key.
 * 1.49: no role here: the hello asks for child, or parent with makeRequest(handOver = true); the server knows the one parent of an entry. 1.48: the local form itself binds the key to each sign-in it makes (switchTo: another account's key leaves
 * with [leave], the product's KeyholeClient leave, then is deleted; with no [leave] the key is deleted with no server call), so the hello's k is the key of its own account.
 * 1.57: [admit] (the product's KeyholeClient) is how a phone sends the add of a browser's key; without it a browser's QR is admit_missing. [leave] stays last, so a trailing lambda is the leave.
 */
class LocalKeyholes(val appId: String, val keys: DeviceKeys, val admit: BrowserAdmit? = null, val leave: (suspend (DeviceKey) -> Unit)? = null) {
    init { Keyholes.checkAppId(appId) }
    override fun toString() = "LocalKeyholes"
}

/**
 * One request: show [qr], then [awaitPaid]; [close] ends it (awaitPaid then fails with request_gone). [add] (1.47): the parent's signed add of this device's key,
 * when the phone's reply carried one that verifies and names this device's own key and role; it is set before awaitPaid completes (also for a reply that ends not_paid),
 * and the product (or its KeyholeClient.sendAdd) sends it: LocalForm never does.
 */
class LocalRequest internal constructor(val qr: String, val expiresAt: Instant, private val wait: suspend () -> LocalPaid, private val stop: () -> Unit, private val addOf: () -> Add? = { null }, private val keep: () -> Unit = {},
    /** 1.60: the join code (docs/local-form.md): the join link to the parent app that carries the QR's fields and the hello; show it beside the QR with a copy button. Null when there is no app id to address it to. */
    val code: String? = null,
    private val outcomeOf: () -> LocalOutcome? = { null },
    private val bind: suspend () -> String = { throw LoginBillingException("request_gone") },
) {
    val add: Add? get() = addOf()
    suspend fun awaitPaid(): LocalPaid = wait()

    /** A join code with fresh identity proof bound to this request's device key and role. */
    suspend fun boundCode(): String = bind()

    /**
     * 1.63: the outcome of the reply once one was taken (over the LAN or by [LocalForm.take]): a refused store proof, a none reply and a paid reply all answer here. Throws only when no reply was taken
     * (request_gone, request_expired, the checks before the add is taken, other_account, device_refused ...), as [awaitPaid] does. [awaitPaid] is unchanged: it still ends with the proof's own code.
     */
    suspend fun awaitOutcome(): LocalOutcome {
        try { wait() } catch (e: LoginBillingException) { return outcomeOf() ?: throw e }
        return outcomeOf() ?: throw LoginBillingException("request_gone")
    }
    fun close() = stop()

    /**
     * 1.52 (11.12, one sign-in on the first-use path): keeps this request's own checked sign-in (provider and subject) as [LocalForm.signInLocal] keeps one, with no sheet
     * (the key was switched when the request was made), then ends the request. Call it when the person chooses "start here", then start. request_gone once the request is no longer open.
     */
    fun keepSignIn() = keep()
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
    private val keyholes: LocalKeyholes? = null,
    /** The app's own log: one line when a private address is left out of the QR (more than four), with no address value. */
    private val log: (String) -> Unit = {},
) {
    /**
     * [provider] and [sub]: the provider and subject of this request's own token (1.46: every request has one); the phone's pt must be the same account.
     * [k] and [role] (1.47): the key and role the hello carried, which a reply's add must name; null when the hello carried none.
     */
    private class Open(val id: String, val provider: String, val sub: String, val listener: LocalListener, val k: String?, val role: String?) {
        @Volatile var paid: LocalPaid? = null
        @Volatile var add: Add? = null
        @Volatile var outcome: LocalOutcome? = null // 1.63: set once the reply is past the point of no return (a none reply, a refused proof, or the written payment), never by a failure of the claim or the settle
    }

    @Volatile private var current: Open? = null
    /** SEC-152: the request whose reply [accept] is checking (it left [current] when the reply arrived). A sign-out, an account switch or a new request ends it too. Under [lock]. */
    private var inFlight: Open? = null
    // 1.38 (L3): one lock for signInLocal, signOutLocal, accept and a new request; [epoch] counts the sign-ins and sign-outs that end an account, so a reply
    // verified before one of them is never written after it. The lock is never held while a token or key is fetched.
    private val lock = Any()
    private var epoch = 0
    private val json = Json { ignoreUnknownKeys = true }

    private fun JsonObject.str(key: String) = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonObject.num(key: String) = (this[key] as? JsonPrimitive)?.takeIf { !it.isString }?.contentOrNull?.toLongOrNull()

    // What this device keeps: provider "p" and subject "sub", and the accepted reply ("s", the proof, and for Google the pt's "iat").
    private fun kept(): JsonObject? = store.get()?.let { try { json.parseToJsonElement(it).jsonObject } catch (_: Exception) { null } }

    /** This device's own token of [provider] for [nonce]: Google's, or (1.46) Apple's by web sign-in where [appleTokens] is given (Apple is native on Apple's devices). */
    private suspend fun ownToken(provider: String, nonce: String): String = when (provider) {
        "google" -> (tokens ?: throw LoginBillingException("provider_unsupported")).token(nonce)
        "apple" -> (appleTokens?.takeIf { config.appleWeb != null } ?: throw LoginBillingException("provider_unsupported")).token(nonce) // 1.46/1.48: Apple's web sign-in needs the Services ID
        else -> throw LoginBillingException("provider_unsupported")
    }

    // 1.48: this device's own Apple web token is for the Services ID alone, not for the other configured audiences (they are for the phones' tokens).
    private fun ownAudiences(provider: String): List<String> = if (provider == "apple") listOf(config.appleWeb?.servicesId ?: throw LoginBillingException("provider_unsupported")) else config.audiences

    /**
     * 1.48 (11.2): the device's key for the account of a sign-in this device made itself; another account's key leaves first (the product's leave, or none: deleted with no server call).
     * Null without keyholes, and when the key store fails (key_store_unavailable): the sign-in and the paid check go on with no key, so the hello carries no k and r. A failing leave never holds the switch back.
     */
    private suspend fun keyFor(provider: String, sub: String): DeviceKey? {
        val kh = keyholes ?: return null
        return try {
            kh.keys.switchTo(provider, sub) { old -> try { kh.leave?.invoke(old) } catch (_: LoginBillingException) {} }
        } catch (e: LoginBillingException) {
            if (e.code == "key_store_unavailable") null else throw e
        }
    }

    /** Signs in with Google, or with Apple where [appleTokens] is given (else provider_unsupported). Keeps provider and subject. */
    suspend fun signInLocal(provider: String) {
        if (provider != "google" && provider != "apple") throw LoginBillingException("provider_unsupported")
        val nonce = Binding.b64u(randomBytes(16))
        val (_, claims) = identify(provider, nonce)
        keyFor(provider, claims.sub)
        synchronized(lock) {
            // The same account again keeps what it was paid for; another account starts clean and ends the open request.
            if (isKept(provider, claims.sub)) return
            endOpen()
            setKept(provider, claims.sub)
        }
    }

    // Under [lock]: whether this account is the kept sign-in; setKept replaces it (and with it the paid record).
    private fun isKept(provider: String, sub: String) = kept()?.let { it.str("p") == provider && it.str("sub") == sub } == true
    private fun setKept(provider: String, sub: String) = store.set(buildJsonObject { put("p", provider); put("sub", sub) }.toString())

    /** Recover the same entry with the registered key and a fresh, read-only check of its bound account. */
    suspend fun recoverParent(provider: String, client: KeyholeClient): KeyholeEntry {
        val keys = keyholes?.keys ?: throw LoginBillingException("no_key")
        keys.requireStoreCapable()
        val pub = withContext(Dispatchers.IO) { keys.current()?.pub() } ?: throw LoginBillingException("no_key")
        val seen = synchronized(lock) { epoch } // SEC-293: a sign-out or another account meanwhile ends this recovery
        val before = client.recovery(pub)
        // 1.71: already parent and this key's account is the kept sign-in: as before, no sheet.
        if (before.role == "parent") {
            val own = synchronized(lock) { kept() }?.let { k -> k.str("p")?.let { p -> k.str("sub")?.let { p to it } } }
            if (own != null && withContext(Dispatchers.IO) { keys.keptFor(own.first, own.second)?.pub() } == pub) return before.result()
        }
        val (_, claims) = identify(provider, localNonce("lbk1-recover", Binding.b64u(randomBytes(16))))
        if (withContext(Dispatchers.IO) { keys.keptFor(provider, claims.sub)?.pub() } != pub) throw LoginBillingException("other_account")
        synchronized(lock) { if (epoch != seen) throw LoginBillingException("request_gone") }
        // 1.71: the checked sign-in is kept (also when the server already shows parent: a device promoted before this repair).
        val entry = if (before.role == "parent") before.result() else client.recover(before, pub, provider, claims.sub)
        synchronized(lock) {
            if (epoch != seen) throw LoginBillingException("request_gone")
            if (!isKept(provider, claims.sub)) { endOpen(); setKept(provider, claims.sub) }
        }
        return entry
    }

    private suspend fun identify(provider: String, nonce: String): Pair<String, IdentityClaims> = withContext(Dispatchers.IO) {
        val token = ownToken(provider, nonce)
        token to verifyIdentityToken(token, provider, jwks.keys(provider), ownAudiences(provider), nonce, clock.instant())
    }

    /** Answer a pasted replacement code with a sealed key-only return link after confirmation. */
    suspend fun answerReplacementCode(text: String, confirm: suspend (role: String) -> Boolean): String? {
        keyholes?.keys?.requireStoreCapable()
        val code = parseCode(text)
        val w = code.wantingAppId ?: throw LoginBillingException("request_invalid")
        val target = code.deviceKey ?: throw LoginBillingException("request_invalid")
        val role = code.role ?: throw LoginBillingException("request_invalid")
        val provider = identityProvider(code.token) ?: throw LoginBillingException("request_invalid")
        val subject = withContext(Dispatchers.IO) {
            verifyIdentityToken(code.token, provider, jwks.keys(provider), config.audiences, code.identityNonce, clock.instant()).sub
        }
        val kh = keyholes ?: throw LoginBillingException("no_key")
        val pub = withContext(Dispatchers.IO) { kh.keys.keptFor(provider, subject)?.pub() } ?: throw LoginBillingException("other_account")
        if (!confirm(role)) return null
        val nonce = Keyholes.addNonce(code.qr.id, pub) ?: throw LoginBillingException("no_key")
        val (token, own) = identify(provider, nonce)
        val add = withContext(Dispatchers.IO) {
            val signer = kh.keys.keptFor(provider, subject)?.takeIf { own.sub == subject && it.pub() == pub }
                ?: throw LoginBillingException("other_account")
            Keyholes.signAdd(kh.appId, signer, target, role, clock.millis())
        }
        val reply = buildJsonObject {
            put("v", 1); put("id", code.qr.id); put("s", "none"); put("pt", token)
            put("add", wireJson.encodeToJsonElement(Add.serializer(), add))
        }
        return makeReturnLink(w, code.qr.id, code.qr.key, reply.toString())
    }

    /** 1.52: the open request's own sign-in kept through signInLocal's keep (same account: the paid record stays; another: it replaces it), then the request ends. */
    private fun keepRequestSignIn(open: Open) {
        synchronized(lock) {
            if (current !== open) throw LoginBillingException("request_gone")
            val same = isKept(open.provider, open.sub)
            endOpen()
            if (!same) setKept(open.provider, open.sub)
        }
    }

    // Under [lock]: ends the open request and every reply of it already being checked.
    private fun endOpen() {
        epoch++
        current?.listener?.close()
        inFlight?.listener?.close() // SEC-152: a reply already being checked ends with its request
        current = null
    }

    /**
     * Listens on this device's private addresses and returns the request to show. [provider] makes a fresh token of its own for this request
     * (a sign-in, also with nothing kept: the token must be made for this request; 1.37 as ruled on Anis's reading; "apple" by web sign-in, 1.46, provider_unsupported
     * without [appleTokens]); a subject other than the kept one replaces it when the reply is accepted. The hello carries the token, the QR its hash.
     * No private address: unreachable_same_wifi, before any sign-in sheet.
     * 1.62: [wantingAppId] is the app id the return link opens (the code's w); null keeps this app's own id. One that does not fit an app id is bad_request, before any sheet.
     */
    suspend fun makeRequest(provider: String, handOver: Boolean = false, parentAppId: String? = null, wantingAppId: String? = null): LocalRequest {
        if (handOver) keyholes?.keys?.requireStoreCapable() // a plain JVM (Linux) key is never a parent: parent_unsupported, before any sheet
        if (provider != "google" && provider != "apple") throw LoginBillingException("provider_unsupported")
        if (wantingAppId != null && !JOIN_APP_ID.matches(wantingAppId)) throw LoginBillingException("bad_request")
        if (provider == "apple" && (appleTokens == null || config.appleWeb == null)) throw LoginBillingException("provider_unsupported")
        val id = Binding.b64u(randomBytes(16))
        val key = randomBytes(16)
        val listener = LocalListener.open(id, key, addresses, clock, lifetime, pollMs, openMs, log) // bound before any sheet: no private address fails before it
        val seen = synchronized(lock) { epoch } // 1.44 F6: a sign-out or another account's sign-in while the sheet is open ends this request
        try {
            val token = ownToken(provider, localNonce("lbl2", id))
            val sub = withContext(Dispatchers.IO) { verifyIdentityToken(token, provider, jwks.keys(provider), ownAudiences(provider), localNonce("lbl2", id), clock.instant()) }.sub
            synchronized(lock) { if (epoch != seen) throw LoginBillingException("request_gone") } // before the key is switched
            val own = keyFor(provider, sub)?.pub() // 1.48 K2: the token first, then the key of its account, then the hash that covers both
            // 1.49: the hello asks for child; parent only on the person's choice to hand the parent role to this device
            val open = Open(id, provider, sub, listener, own, (if (handOver) "parent" else "child").takeIf { own != null })
            synchronized(lock) {
                if (epoch != seen) throw LoginBillingException("request_gone") // the catch below closes the listener; nothing is registered
                current?.listener?.close(); inFlight?.listener?.close(); current = open
            }
            listener.serve(buildJsonObject { put("v", 1); put("t", token); open.k?.let { put("k", it); put("r", open.role!!) } }.toString(), takenOnRefusal = { open.add != null }) { accept(it) }
            // 1.49: the join link of the product's app id (config, else the keyholes' one), the lbq4 text in its fragment
            val ownAppId = config.appId ?: keyholes?.appId
            val qr = joinLink(ownAppId, makeQr(id, key, listener.addresses, listener.port, Keyholes.helloHash(token, open.k, open.role)))
            // 1.60: the code goes to [parentAppId] (the app that will answer; else this app's own id) and names [wantingAppId] (else this app) for the return; the QR stays this app's
            fun buildCode(proof: String) = makeCode(parentAppId ?: ownAppId, id, key, listener.addresses, listener.port, proof, open.k, open.role, wantingAppId ?: ownAppId)
            val code = if (open.k == null) buildCode(token) else null
            return LocalRequest(qr, listener.expiresAt, { listener.await(); open.paid ?: throw LoginBillingException("request_gone") }, listener::close, { open.add }, { keepRequestSignIn(open) }, code, { open.outcome }) {
                if (current !== open || !listener.isOpen()) throw LoginBillingException("request_gone")
                if (code != null) return@LocalRequest code
                val pub = open.k ?: throw LoginBillingException("bad_request")
                val role = open.role ?: throw LoginBillingException("bad_request")
                if (buildCode("") == null) throw LoginBillingException("bad_request")
                val (proof, verified) = identify(provider, codeIdentityNonce(id, pub, role))
                if (current !== open || !listener.isOpen()) throw LoginBillingException("request_gone")
                if (verified.sub != sub || withContext(Dispatchers.IO) { keyholes?.keys?.keptFor(provider, sub)?.pub() } != pub) throw LoginBillingException("other_account")
                buildCode(proof) ?: throw LoginBillingException("bad_request")
            }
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
            inFlight = open
            Triple(open, r, epoch)
        }
        try {
            return acceptChecked(open, r, seen)
        } catch (e: LoginBillingException) {
            // SEC-152: a reply that met the end of its request (sign-out, another account, close, expiry) leaves nothing behind: no add, no outcome, no taken
            if (e.code == "request_gone" || e.code == "request_expired") synchronized(lock) { open.add = null; open.outcome = null; open.paid = null }
            throw e
        } finally {
            synchronized(lock) { if (inFlight === open) inFlight = null }
        }
    }

    /** SEC-152: records [write] on [open] only while its request still stands: no sign-out or account switch since [seen], and the listener open and inside its lifetime, as one step. */
    private fun commit(open: Open, seen: Int, write: () -> Unit) = synchronized(lock) {
        if (epoch != seen) throw LoginBillingException("request_gone")
        open.listener.commitIfOpen(write)
    }

    /** 1.71, under [lock]: the taken request's own sign-in kept as [signInLocal] keeps one (same account: the paid record stays; another replaces it). */
    private fun keepJoined(open: Open) { if (!isKept(open.provider, open.sub)) setKept(open.provider, open.sub) }

    private fun acceptChecked(open: Open, r: JsonObject, seen: Int): LocalPaid {
        val now = clock.instant()
        val s = r.str("s")
        if (s == "none") { // 1.47: the add is readable on the request before it ends not_paid
            val add = noneAdd(open, r, now)
            // 1.71: a none reply whose add counts joins this device: its own sign-in is kept in the same step (the request already left [current]).
            commit(open, seen) { open.add = add; open.outcome = LocalOutcome(add, null, null); if (add != null) keepJoined(open) }
            throw LoginBillingException("not_paid")
        }
        if (s != "apple" && s != "google") throw LoginBillingException("request_invalid")
        // 1.46: pt is required, of this request's own provider and subject; the kept sign-in is replaced by it below (1.37 as ruled).
        val provider = open.provider
        // 1.48 K1: a reply that carries an add has a pt made with that add's nonce (its signer a canonical point), else the plain one.
        val ptNonce = (r["add"] as? JsonObject)?.str("signer")?.let { Keyholes.addNonce(open.id, it) } ?: localNonce("lbp2", open.id)
        val claims = verifyIdentityToken(r.str("pt") ?: throw LoginBillingException("proof_invalid"), provider, jwks.keys(provider), config.audiences, ptNonce, now)
        if (claims.sub != open.sub) throw LoginBillingException("other_account")
        val taken = replyAdd(open, r)
        commit(open, seen) { open.add = taken; if (taken != null) keepJoined(open) } // 1.71: joined keeps its sign-in, also when the proof is refused below. 1.56: taken as soon as the pt has verified, before the store proof is judged; SEC-152: only while the request stands
        val paid: LocalPaid
        val record = try { buildJsonObject {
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
        } } catch (e: LoginBillingException) { commit(open, seen) { open.outcome = LocalOutcome(open.add, null, e.code) }; throw e } // 1.63: the store proof's own refusal, after the add was taken: an answer of awaitOutcome
        synchronized(lock) {
            if (epoch != seen) throw LoginBillingException("request_gone")
            open.listener.settle { store.set(record.toString()) } // 1.44 F2: written only while the request is open; a reply that ends after the 10 minutes writes nothing
            open.paid = paid
            open.outcome = LocalOutcome(open.add, paid, null)
        }
        return paid
    }

    /** 1.47: the reply's add when it verifies and names this request's own key and role; any other add is ignored (it never fails a result). */
    private fun replyAdd(open: Open, r: JsonObject): Add? {
        val kh = keyholes ?: return null
        val a = r["add"] as? JsonObject ?: return null
        val add = Add(a.str("key") ?: return null, a.str("role") ?: return null, a.num("issued") ?: return null, a.str("signer") ?: return null, a.str("s") ?: return null)
        if (open.k == null || add.key != open.k || add.role != open.role) return null
        return add.takeIf { Keyholes.verifyAdd(kh.appId, it) }
    }

    /**
     * 1.48 K1: the add of a "none" reply, kept only when keyholes are configured and the hello carried k, the add checks of [replyAdd] pass, and the reply's pt is a token of the
     * request's own provider with that add's nonce whose subject is this request's own. Anything else (no pt, a failing pt, keys that cannot be fetched) is no add, never an error.
     */
    private fun noneAdd(open: Open, r: JsonObject, now: Instant): Add? {
        val add = replyAdd(open, r) ?: return null
        val pt = r.str("pt") ?: return null
        return try {
            val nonce = Keyholes.addNonce(open.id, add.signer) ?: return null
            add.takeIf { verifyIdentityToken(pt, open.provider, jwks.keys(open.provider), config.audiences, nonce, now).sub == open.sub }
        } catch (_: Exception) { null }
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

    /** Blocking (the key store, signature checks): on Android call it off the UI thread. The kept reply checked again against now (call at every app opening); null when none or ended, or no sign-in is kept (1.40): then make a new request. */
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

    /**
     * 1.60: the wanting device takes the phone's reply from a return link ([text]: the join link with lbr1:, opened in this app or pasted): qr_invalid, request_gone (no open request of that id, or it ended: it lives in memory),
     * sealed_invalid, then every check of [accept] and the same single claim as a reply over the LAN; the request then ends as if taken. Answers what [LocalRequest.awaitOutcome] answers (1.63; a refused store proof is an answer, not a throw) and throws the checks before the reply was taken.
     */
    suspend fun take(text: String): LocalOutcome {
        val ret = parseReturn(text)
        val open = synchronized(lock) { current?.takeIf { it.id == ret.id } } ?: throw LoginBillingException("request_gone")
        try { open.listener.takeSealed(ret.sealed) } catch (e: LoginBillingException) { return open.outcome ?: throw e }
        return open.outcome ?: throw LoginBillingException("request_gone")
    }

    /** The phone's role (see [LocalPhone]): this device's own Google subject is the one signInLocal kept. */
    suspend fun answer(qr: LocalQr, confirm: suspend () -> Boolean, reply: suspend (nonce: String, ptNeeded: Boolean) -> PhoneReply): LocalAnswered =
        LocalPhone(config.audiences, jwks, clock, connector, keyholes, log).answer(qr, { kept()?.let { k -> k.str("p")?.let { p -> k.str("sub")?.let { p to it } } } }, confirm, reply)

    /** 1.54: [answer] whose confirm receives the hello's role, "parent" (a hand-over) or "child"; null when the hello carried none. */
    suspend fun answerWithRole(qr: LocalQr, confirm: suspend (role: String?) -> Boolean, reply: suspend (nonce: String, ptNeeded: Boolean) -> PhoneReply): LocalAnswered =
        LocalPhone(config.audiences, jwks, clock, connector, keyholes, log).answerWithRole(qr, { kept()?.let { k -> k.str("p")?.let { p -> k.str("sub")?.let { p to it } } } }, confirm, reply)

    /** 1.57: [answer] for the text a scanner gave: a browser's join link (lbw1) goes to [answerBrowser] (confirm is asked for role child), any other text is read by [parseQr]. */
    suspend fun answer(text: String, confirm: suspend () -> Boolean, reply: suspend (nonce: String, ptNeeded: Boolean) -> PhoneReply): LocalAnswered =
        if (isBrowserQR(text)) answerBrowser(text) { confirm() } else if (isCodeQR(text)) answerCode(text, { confirm() }, reply) else answer(parseQr(text), confirm, reply)

    /** 1.57: [answerWithRole] for the text a scanner gave, as [answer] does. */
    suspend fun answerWithRole(text: String, confirm: suspend (role: String?) -> Boolean, reply: suspend (nonce: String, ptNeeded: Boolean) -> PhoneReply): LocalAnswered =
        if (isBrowserQR(text)) answerBrowser(text) { confirm(it) } else if (isCodeQR(text)) answerCode(text, confirm, reply) else answerWithRole(parseQr(text), confirm, reply)

    /** 1.60: the phone's role for a join code (see [LocalPhone.answerCode]); this device's own kept sign-in is the one signInLocal kept. Answers [LocalAnswered.ReturnLink] when the LAN does not end in taken. */
    suspend fun answerCode(text: String, confirm: suspend (role: String?) -> Boolean, reply: suspend (nonce: String, ptNeeded: Boolean) -> PhoneReply): LocalAnswered =
        LocalPhone(config.audiences, jwks, clock, connector, keyholes, log).answerCode(text, { kept()?.let { k -> k.str("p")?.let { p -> k.str("sub")?.let { p to it } } } }, confirm, reply)

    /** 1.57: the phone's role for a browser's QR (see [LocalPhone.answerBrowser]); this device's own kept sign-in is the one signInLocal kept. */
    suspend fun answerBrowser(text: String, confirm: suspend (role: String) -> Boolean): LocalAnswered =
        LocalPhone(config.audiences, jwks, clock, connector, keyholes, log).answerBrowser(text, { kept()?.let { k -> k.str("p")?.let { p -> k.str("sub")?.let { p to it } } } }, confirm)

    /** 1.48 11.10: whether this device is signed in, with which provider, and the account's hash; null when no sign-in is kept. */
    fun keptSignIn(): LocalSignIn? {
        val k = kept() ?: return null
        val p = k.str("p"); val sub = k.str("sub")
        if (p.isNullOrEmpty() || sub.isNullOrEmpty()) return null
        return LocalSignIn(p, Keyholes.account(p, sub))
    }

    /** Removes provider, subject and the accepted reply; nothing to tell anyone. */
    fun signOutLocal() {
        synchronized(lock) {
            endOpen()
            store.delete()
        }
    }
}
