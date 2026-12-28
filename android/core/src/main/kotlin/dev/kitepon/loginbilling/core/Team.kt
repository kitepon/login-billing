package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECPrivateKeySpec
import java.text.Normalizer
import java.time.Clock
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Contract 1.64 section 12 (docs/team.md): the device's keys of its team memberships, one key D per membership, apart from the account keys of [DeviceKeys].
 * The entry of a membership is the server's, so a new key is made in one pending slot and adopted under its label from the create, join or recover answer.
 */
interface TeamKeys {
    /** A new key in the pending slot (a pending key left from before is deleted first). */
    fun makePending(): DeviceKey

    /** Moves the pending key to the membership of [team] (its entry and [label], see [TeamCodec.label]; [nameHash] is a hash, never the name, kept so that cancelRecovery and rekey can derive their secrets); a key kept for that team before is deleted. */
    fun adopt(team: String, entry: String, label: String, nameHash: String)

    /** Deletes the pending key; nothing pending is deleted already. */
    fun dropPending()

    /** The key of the membership in [team], or null. */
    fun keyOf(team: String): DeviceKey?

    /** The name hash kept with the membership in [team], or null. */
    fun nameHashOf(team: String): String?

    /** Deletes the key of the membership in [team]; nothing kept is deleted already. */
    fun delete(team: String)
}

/** For tests. */
class MemoryTeamKeys : TeamKeys {
    private var pending: DeviceKey? = null
    private class Kept(val label: String, val key: DeviceKey, val nameHash: String)
    private val kept = HashMap<String, Kept>()

    /** team to label of what is kept. */
    @get:Synchronized val labels: Map<String, String> get() = kept.mapValues { it.value.label }
    @get:Synchronized val hasPending: Boolean get() = pending != null

    @Synchronized override fun makePending(): DeviceKey = Keyholes.newSoftwareKey().let { (priv, pub) -> JcaDeviceKey(priv, pub) }.also { pending = it }
    @Synchronized override fun adopt(team: String, entry: String, label: String, nameHash: String) { kept[team] = Kept(label, pending ?: throw LoginBillingException("key_store_unavailable"), nameHash); pending = null }
    @Synchronized override fun dropPending() { pending = null }
    @Synchronized override fun keyOf(team: String) = kept[team]?.key
    @Synchronized override fun nameHashOf(team: String) = kept[team]?.nameHash
    @Synchronized override fun delete(team: String) { kept.remove(team) }
}

/** How a member proves who they are (docs/team.md): a password, or a provider ("google" or "apple") with [signIn], which gives the identity token asked for with the given nonce. */
sealed interface TeamProof {
    /** Ready Google and Apple proofs of the phone parts are extensions of this companion (android: `TeamProof.google(activity, serverClientId)`, `TeamProof.apple(activity, web)`). */
    companion object

    class Password(val password: String) : TeamProof { override fun toString() = "Password" }
    class Provider(val provider: String, val signIn: suspend (nonce: String) -> String) : TeamProof { override fun toString() = "Provider($provider)" }
}

/** The team and the member's entry a create, join or recover made; [role] is what the server answered (null at recover). */
data class TeamMembership(val team: String, val entry: String, val role: String?)

@Serializable
data class TeamInvite(val id: String, val team: String, val secret: String) {
    override fun toString() = "TeamInvite"
}

@Serializable
data class InviteInfo(val id: String, val member: String, val created: Long)

/** The representative's signed writable-until (docs/team.md 12.5); [s] is a signature and is never printed. */
@Serializable
data class UntilStatement(val until: Long, val issued: Long = 0, val signer: String = "", val s: String = "", val source: String? = null) {
    override fun toString() = "UntilStatement"
}

/** 12.9: one member as the representative and administrators see it in team/me: [claimed] is false until the person took the place (no keys). */
@Serializable
data class TeamMember(val member: String, val role: String, val claimed: Boolean)

@Serializable
data class TeamMe(
    val team: String,
    val entry: String,
    val role: String,
    val until: UntilStatement? = null,
    val writableUntil: Long? = null,
    val writable: Boolean = false,
    val representativeKeys: List<String> = emptyList(),
    /** Answered to the representative and administrators only (12.9). */
    val members: List<TeamMember>? = null,
)

/** One purchase of the device's own store account as the team's date needs it (12.5): the token it carries (Play obfuscatedProfileId) and whether it renews. */
data class TeamPurchase(val profileId: String?, val autoRenewing: Boolean) { override fun toString() = "TeamPurchase" }

internal const val TEAM_PLAY_PERIOD_MS = 31L * 86_400_000

/** The parsed lbt1 join link: the team and the QR's q (kept 10 minutes by the server). */
class TeamLink(val team: String, val q: String) { override fun toString() = "TeamLink" }

/** The parsed lbi1 invite: the team and the bearer secret. */
class InviteLink(val team: String, val secret: String) { override fun toString() = "InviteLink" }

/** The parsed lbs1 self-only device-add link (12.3): the team and the replacement reference. */
class SelfDeviceLink(val team: String, val replacement: String) { override fun toString() = "SelfDeviceLink" }

private fun twoIds(text: String, code: String): Pair<String, String> {
    val parts = text.split('.')
    if (parts.size != 2 || parts.any { it.length != 22 || Keyholes.unb64u(it)?.size != 16 }) throw LoginBillingException(code)
    return parts[0] to parts[1]
}

/** The text after the last [tag], or after a leading [bare]; anything else is null. */
private fun afterTag(text: String, tag: String): String? =
    if (tag in text) text.substringAfterLast(tag) else text.takeIf { it.startsWith(tag.removePrefix("#")) }?.removePrefix(tag.removePrefix("#"))

/** docs/team.md Links: the text after the last "#lbt1:" (or after a leading "lbt1:") is exactly team.q, two canonical 22-char b64u parts; anything else is qr_invalid. */
fun parseTeamLink(text: String): TeamLink =
    twoIds(afterTag(text, "#lbt1:") ?: throw LoginBillingException("qr_invalid"), "qr_invalid").let { TeamLink(it.first, it.second) }

/** docs/team.md Links: the invite text (the URL, or the fragment alone) is exactly team.secret after "#lbi1:" (or a leading "lbi1:"); anything else is invite_invalid. */
fun parseInvite(text: String): InviteLink =
    twoIds(afterTag(text, "#lbi1:") ?: throw LoginBillingException("invite_invalid"), "invite_invalid").let { InviteLink(it.first, it.second) }

/** docs/team.md Links: the text after the last "#lbs1:" (or after a leading "lbs1:") is exactly team.replacement; anything else is qr_invalid. */
fun parseSelfDeviceLink(text: String): SelfDeviceLink =
    twoIds(afterTag(text, "#lbs1:") ?: throw LoginBillingException("qr_invalid"), "qr_invalid").let { SelfDeviceLink(it.first, it.second) }

/** 1.77: true for the member's own device-add link, which goes to [TeamClient.recover], never to join; not part of [isTeamQR]. */
fun isSelfDeviceQR(text: String): Boolean = runCatching { parseSelfDeviceLink(text) }.isSuccess

/** section 12.2: true for any text [parseInvite] takes (the https URL with a #lbi1: fragment, or bare lbi1:); the product hands it to [TeamClient.join], which uses only its configured origin, never the URL's host. */
fun isInviteQR(text: String): Boolean = runCatching { parseInvite(text) }.isSuccess

/** True for a team QR, which goes to [TeamClient.join], never to answer: the lbt1 join link or bare lbt1: text, and any lbi1 invite [parseInvite] takes. */
fun isTeamQR(text: String): Boolean =
    (text.startsWith("lbt1:") || (text.startsWith(JOIN_PREFIX) && JOIN_APP_ID.matches(text.removePrefix(JOIN_PREFIX).substringBefore('#')))) &&
        runCatching { parseTeamLink(text) }.isSuccess || isInviteQR(text)

/** The encodings, keys and records of docs/team.md. Nothing here logs; a key, a scalar, a password, a signature and a nonce never go into an error. */
internal object TeamCodec {
    const val ITERATIONS = 600_000
    private const val BAD_NAME = "name_invalid"

    private fun sha256(vararg parts: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").run { parts.forEach(::update); digest() }
    private fun utf8(s: String) = s.toByteArray(Charsets.UTF_8)

    private fun isWhite(c: Int) = c in 0x09..0x0d || c == 0x20 || c == 0x85 || c == 0xa0 || c == 0x1680 || c in 0x2000..0x200a || c == 0x2028 || c == 0x2029 || c == 0x202f || c == 0x205f || c == 0x3000

    /** NFKC, runs of white space as one space, trimmed, no control character, ASCII A-Z lower-cased, 1 to 32 code points; else name_invalid. */
    fun norm(name: String): String {
        val out = StringBuilder()
        var space = false
        for (c in Normalizer.normalize(name, Normalizer.Form.NFKC).codePoints().toArray()) {
            if (isWhite(c)) { space = true; continue }
            if (space && out.isNotEmpty()) out.append(' ')
            space = false
            if (c <= 0x1f || c in 0x7f..0x9f) throw LoginBillingException(BAD_NAME)
            out.appendCodePoint(if (c in 'A'.code..'Z'.code) c + 32 else c)
        }
        if (out.codePointCount(0, out.length) !in 1..32) throw LoginBillingException(BAD_NAME)
        return out.toString()
    }

    /** The password as the client takes it: NFKC, at least 8 code points (else password_too_short). */
    fun password(password: String): String = Normalizer.normalize(password, Normalizer.Form.NFKC).also {
        if (it.codePointCount(0, it.length) < 8) throw LoginBillingException("password_too_short")
    }

    fun nameHash(appId: String, team: String, norm: String) = Keyholes.b64u(sha256(utf8("lbt1/name|$appId|$team|$norm")))

    /** The label of a membership's key: lower-case hex SHA-256 of "lbt1:" + appId + ":" + team + ":" + entry. */
    fun label(appId: String, team: String, entry: String) = sha256(utf8("lbt1:$appId:$team:$entry")).joinToString("") { "%02x".format(it) }

    /** (Kenc, Kauth) of the password path. The password is normalised again here, so a caller may pass it as typed. */
    fun passwordKeys(password: String, appId: String, team: String, nameHash: String, v: String): Pair<ByteArray, ByteArray> {
        val chars = Normalizer.normalize(password, Normalizer.Form.NFKC).toCharArray()
        val spec = PBEKeySpec(chars, utf8("lbt1/pw|$appId|$team|$nameHash|$v"), ITERATIONS, 256)
        val m = try { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded } finally { spec.clearPassword(); chars.fill(0.toChar()) }
        try { return sha256(utf8("lbt1/enc|"), m) to sha256(utf8("lbt1/auth|"), m) } finally { m.fill(0) }
    }

    /** 12.5: SHA-256("lbt1/slot|" + appId + "|" + team): the team's token on both stores. */
    fun slot(appId: String, team: String): ByteArray = sha256(utf8("lbt1/slot|$appId|$team"))

    fun providerKenc(appId: String, v: String, provider: String, sub: String) = sha256(utf8("lbt1/k|$appId|$v|$provider:$sub"))

    fun tokenNonce(op: String, q: String, d: String) = Keyholes.b64u(sha256(utf8("lbt1|$op|$q|$d")))

    /** The sub of an identity token, read from its payload without checking (the server checks); a token that does not read is token_invalid. */
    fun subOf(token: String): String = try {
        val payload = Base64.getUrlDecoder().decode(token.split('.').takeIf { it.size == 3 }!![1])
        ((wireJson.parseToJsonElement(String(payload, Charsets.UTF_8)) as JsonObject)["sub"] as JsonPrimitive).takeIf { it.isString }!!.content.also { check(it.isNotEmpty()) }
    } catch (_: Exception) {
        throw LoginBillingException("token_invalid")
    }

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: String, input: ByteArray): ByteArray = Cipher.getInstance("AES/GCM/NoPadding").run {
        init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        updateAAD(utf8(aad))
        doFinal(input)
    }

    /** nonce(12) ‖ ciphertext ‖ tag(16): the blob of the R scalar and of the window. */
    fun seal(key: ByteArray, nonce: ByteArray, aad: String, plain: ByteArray): ByteArray = nonce + gcm(Cipher.ENCRYPT_MODE, key, nonce, aad, plain)

    /** The plain of a [seal] blob, or null when it does not open (wrong key, aad or bytes). */
    fun open(key: ByteArray, blob: ByteArray, aad: String): ByteArray? =
        if (blob.size < 28) null else try { gcm(Cipher.DECRYPT_MODE, key, blob.copyOfRange(0, 12), aad, blob.copyOfRange(12, blob.size)) } catch (_: GeneralSecurityException) { null }

    fun rAad(appId: String, team: String, rpub: String) = "lbt1/r|$appId|$team|$rpub"

    /** R as a JCA key from its 32-byte scalar. */
    fun rKey(scalar: ByteArray, pub: String): DeviceKey =
        JcaDeviceKey(KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(1, scalar), Keyholes.curve)), pub)

    /** A fresh R: its key and its scalar (the caller zeroes the scalar). */
    fun newR(): Pair<DeviceKey, ByteArray> {
        val (priv, pub) = Keyholes.newSoftwareKey()
        return JcaDeviceKey(priv, pub) to Keyholes.fixed((priv as ECPrivateKey).s)
    }

    fun untilText(appId: String, team: String, until: Long, issued: Long, signer: String): String {
        Keyholes.checkAppId(appId)
        return listOf("lbk1", "until", appId, team, until.toString(), issued.toString(), signer).joinToString("\n")
    }

    /** True when [statement] is signed by one of [representativeKeys] over the until text rebuilt for [team] (canonical, low s). */
    fun verifyUntil(appId: String, team: String, statement: UntilStatement, representativeKeys: List<String>): Boolean =
        if (statement.source == "migration") statement.until > 0 // 12.9: the operator's statement, the same trust as the keyholes
        else statement.signer in representativeKeys && Keyholes.verify(statement.signer, untilText(appId, team, statement.until, statement.issued, statement.signer), statement.s)

    private fun dataAad(appId: String, team: String, n: Int, context: String) = "lbt1/data|$appId|$team|$n|$context"
    private fun u32(n: Int) = byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())

    /** "lbd1" ‖ n (u32 big-endian) ‖ nonce(12) ‖ ciphertext ‖ tag(16). */
    fun sealRecord(appId: String, team: String, n: Int, dk: ByteArray, nonce: ByteArray, context: String, plain: ByteArray): ByteArray =
        "lbd1".toByteArray(Charsets.US_ASCII) + u32(n) + seal(dk, nonce, dataAad(appId, team, n, context), plain)

    /** The key version n of a record, or null when it has no lbd1 header. */
    fun versionOf(record: ByteArray): Int? =
        if (record.size < 36 || String(record, 0, 4, Charsets.US_ASCII) != "lbd1") null else record.copyOfRange(4, 8).fold(0) { a, b -> (a shl 8) or (b.toInt() and 0xff) }

    fun openRecord(appId: String, team: String, context: String, dk: ByteArray, record: ByteArray): ByteArray? =
        versionOf(record)?.let { open(dk, record.copyOfRange(8, record.size), dataAad(appId, team, it, context)) }
}

/**
 * Contract 1.64 section 12 (docs/team.md "Client calls"): the device's calls to a product server's `team/...` routes, each a POST of JSON signed with the membership's own key D
 * (docs/keyholes.md), and the keys and records it makes on the device. [http] must be the wire of [origin], its base being the product's prefix (the routes `team/...` and `keys/accept` lie under it).
 * R, the key derivations and the data keys are zeroed after use (a String the platform makes, such as a password or a token, cannot be). Errors are codes only.
 */
class TeamClient(origin: String, private val appId: String, private val keys: TeamKeys, private val http: WireClient, clock: Clock = Clock.systemUTC()) {
    private val caller: SignedCaller
    private val ownOrigin: String
    private val random = SecureRandom()
    private val pending = Mutex()
    private val held = HashMap<String, Map<Int, ByteArray>>()
    private var wipedAll = 0
    private val wipedTeam = HashMap<String, Int>()
    private fun wipeMark(team: String) = wipedAll to (wipedTeam[team] ?: 0) // under [held]

    /** Tests only: sees every buffer of key material the client makes, to check it is zeroed after use. */
    internal var trace: ((ByteArray) -> Unit)? = null

    init {
        Keyholes.checkAppId(appId)
        val o = Keyholes.origin(origin) ?: throw LoginBillingException("bad_request")
        if (!o.startsWith("https://") && !isLoopbackHost(java.net.URI(o).host)) throw LoginBillingException("bad_request")
        if (originOf(o) != http.origin) throw LoginBillingException("bad_request")
        ownOrigin = o
        caller = SignedCaller(o, appId, http, clock)
    }

    /**
     * 0.27.2 (12.3): for a product's own route that it checks with teams.verify: the [KEYHOLE_HEADER] value of this membership's device key for a request of [method] to [url] with [body] (null for none), signed now
     * with the clock offset this client keeps (learned from a time_off). Blocking (the key store reads and signs): on Android call it off the UI thread. Null for another origin than the configured one, and while the device holds no key of [team]. The header is single-use: sign each request again.
     */
    fun header(team: String, method: String, url: String, body: ByteArray? = null): String? {
        if (Keyholes.origin(url) != ownOrigin) return null
        val path = Keyholes.pathOf(url) ?: return null
        val key = keys.keyOf(team) ?: return null
        return caller.sign(key, method, path, body ?: ByteArray(0))
    }

    /** For a product that signs its own calls with [header]: when its own call is refused with 401 time_off, give the answer's "now" (the server's ms); every later header and call uses that clock. Then sign the call again with a new header, once. */
    fun useServerTime(nowMs: Long) = caller.useServerTime(nowMs)

    private fun ByteArray.tr(): ByteArray { trace?.invoke(this); return this }
    private fun bytes(n: Int) = ByteArray(n).also(random::nextBytes)
    private fun entryOf(a: JsonObject) = a.str("entry")?.takeIf { it.isNotEmpty() } ?: throw LoginBillingException("bad_response")
    private fun JsonObject.str(k: String) = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.content

    private class Proved(val kind: String, val kenc: ByteArray, val field: String, val value: String)

    private fun checkProof(proof: TeamProof) = when (proof) {
        is TeamProof.Password -> { TeamCodec.password(proof.password); Unit }
        is TeamProof.Provider -> if (proof.provider != "google" && proof.provider != "apple") throw LoginBillingException("provider_invalid") else Unit
    }

    private fun kindOf(proof: TeamProof) = when (proof) { is TeamProof.Password -> "password"; is TeamProof.Provider -> proof.provider }

    /** The key derivation and the proof field of [proof] for [op]; [q] is the QR's q, or the request's own nonce n. */
    private suspend fun prove(op: String, team: String, nameHash: String, v: String, q: String, dPub: String, proof: TeamProof): Proved = when (proof) {
        is TeamProof.Password -> withContext(Dispatchers.Default) { TeamCodec.passwordKeys(proof.password, appId, team, nameHash, v) }.let { (kenc, kauth) ->
            kauth.tr(); kenc.tr()
            Proved("password", kenc, "kauth", Keyholes.b64u(kauth)).also { kauth.fill(0) }
        }
        is TeamProof.Provider -> {
            val token = proof.signIn(TeamCodec.tokenNonce(op, q, dPub))
            Proved(proof.provider, TeamCodec.providerKenc(appId, v, proof.provider, TeamCodec.subOf(token)).tr(), "token", token)
        }
    }

    /** A pending key for [block]; it stays only when [block] ends well (the block adopts it). */
    private suspend fun <T> withPending(block: suspend (DeviceKey) -> T): T = pending.withLock {
        var done = false
        try { block(withContext(Dispatchers.IO) { keys.makePending() }).also { done = true } }
        finally { if (!done) withContext(NonCancellable + Dispatchers.IO) { keys.dropPending() } }
    }

    /** The server has taken the key by now, so a cancellation must not leave it in the pending slot. */
    private suspend fun adopt(team: String, entry: String, hash: String) =
        withContext(NonCancellable + Dispatchers.IO) { keys.adopt(team, entry, TeamCodec.label(appId, team, entry), hash) }

    private suspend fun keyOf(team: String): DeviceKey = withContext(Dispatchers.IO) { keys.keyOf(team) } ?: throw LoginBillingException("not_member")

    private fun addJson(add: Add) = wireJson.encodeToJsonElement(Add.serializer(), add)

    /** The R of a new secret record: its blob under [kenc], and the add of [dPub] signed by it. The scalar is zeroed after [block]. */
    private suspend fun <T> withNewR(team: String, kenc: ByteArray, dPub: String, block: suspend (rblob: String, add: () -> Add) -> T): T {
        val (r, scalar) = TeamCodec.newR().let { it.first to it.second.tr() }
        try {
            val rblob = Keyholes.b64u(TeamCodec.seal(kenc, bytes(12), TeamCodec.rAad(appId, team, r.pub()), scalar))
            return block(rblob) { Keyholes.signAdd(appId, r, dPub, "child", caller.nowMs()) }
        } finally { scalar.fill(0) }
    }

    /** team/create (the creator becomes the representative): [name] is the member's name in the team, [proof] the way back in. */
    suspend fun create(name: String, proof: TeamProof): TeamMembership = enter("create", Keyholes.b64u(bytes(16)), null, name, proof)

    /**
     * The lbt1 link as is, or (0.27.2, 12.2 same-phone path) the fixed lbi1 invite URL: then this asks the server for the current q itself (team/qr, unsigned), as the invite page does.
     * The invite's refusals are the server's: invite_invalid, team_not_paid.
     */
    private suspend fun linkOf(text: String): TeamLink {
        if (afterTag(text, "#lbi1:") == null) return parseTeamLink(text)
        val inv = parseInvite(text)
        val r = http.request(http.urlOf("team/qr"), "POST", wireJson.encodeToString(JsonObject.serializer(), buildJsonObject { put("team", inv.team); put("invite", inv.secret) }))
        val answer = try { wireJson.parseToJsonElement(r.body) as? JsonObject } catch (_: IllegalArgumentException) { null }
        if (r.status !in 200..299) throw LoginBillingException(errorCodeOf(r.body), r.status)
        val q = answer?.str("q")?.takeIf { Keyholes.unb64u(it)?.size == 16 } ?: throw LoginBillingException("bad_response", r.status)
        return TeamLink(inv.team, q)
    }

    /** team/join with the lbt1 [link] the QR gave, or with the fixed lbi1 invite URL (0.27.2: the current q is fetched from team/qr). */
    suspend fun join(link: String, name: String, proof: TeamProof): TeamMembership = linkOf(link).let { enter("join", it.team, it.q, name, proof) }

    // create has no q (the team is the client's, the request's own nonce n takes q's place in the token nonce); join has the QR's q.
    private suspend fun enter(op: String, team: String, q: String?, name: String, proof: TeamProof): TeamMembership {
        val hash = TeamCodec.nameHash(appId, team, TeamCodec.norm(name))
        checkProof(proof)
        return withPending { d ->
            val n = if (q == null) caller.newNonce() else null
            val v = Keyholes.b64u(bytes(32))
            val proved = prove(op, team, hash, v, q ?: n!!, d.pub(), proof)
            try {
                val answer = withNewR(team, proved.kenc, d.pub()) { rblob, add ->
                    caller.post("team/$op", {
                        buildJsonObject {
                            put("team", team)
                            if (q != null) put(if (op == "claim") "ticket" else "q", q)
                            put("add", addJson(add()))
                            put("nameHash", hash); put("kind", proved.kind); put("v", v); put(proved.field, proved.value); put("rblob", rblob)
                        }
                    }, d, n)
                }
                if (answer.str("team") != team) throw LoginBillingException("bad_response")
                val entry = entryOf(answer)
                adopt(team, entry, hash)
                TeamMembership(team, entry, answer.str("role"))
            } finally { proved.kenc.fill(0) }
        }
    }

    /**
     * 12.9 (0.27.2): a member of a migrated team takes its pre-registered place. [ticket] is what the product's server gave this app after its own check of the person's old login (teams.claimTicket);
     * [name] is the user name registered at the migration; [proof] sets the password or the provider as at join. Answers the team, the member's entry (the id the migration gave) and its role.
     */
    suspend fun claim(team: String, ticket: String, name: String, proof: TeamProof): TeamMembership {
        if (Keyholes.unb64u(team)?.size != 16 || Keyholes.unb64u(ticket)?.size != 16) throw LoginBillingException("qr_invalid")
        return enter("claim", team, ticket, name, proof)
    }

    /**
     * team/recover/begin and team/recover with the lbt1 [link] (or the lbi1 invite, or (1.77) the member's own lbs1 link): R comes back from the secret record, signs the add of this device's new key, which keys/accept takes; R is then wiped.
     * 1.64 12.3 (0.27.1): with [removeOthers] R also signs keys/others (a lost device): the server holds it for recoveryHoldHours after this recovery, an older device can cancel it, and the device recovered here stays.
     */
    suspend fun recover(link: String, name: String, proof: TeamProof, removeOthers: Boolean = false): TeamMembership {
        if (isSelfDeviceQR(link)) return parseSelfDeviceLink(link).let { own -> recoverWith(own.team, name, proof, removeOthers) { "replacement" to own.replacement } }
        val l = linkOf(link)
        return recoverWith(l.team, name, proof, removeOthers) { "q" to l.q }
    }

    /** From a surviving device: a replacement reference for this device's own membership, bound to [key] when given; without it the product makes the lbs1 link of it (12.3, 1.77). */
    suspend fun authorizeReplacement(team: String, key: String? = null): String =
        call(team, "recover/authorize") { buildJsonObject { put("team", team); if (key != null) put("key", key) } }
            .str("replacement")?.takeIf { Keyholes.unb64u(it)?.size == 16 } ?: throw LoginBillingException("bad_response")

    /** On the replacement: exchange the pending public key for the surviving device's reference, then prove the existing membership. */
    suspend fun recoverSponsored(team: String, name: String, proof: TeamProof, authorize: suspend (key: String) -> String, removeOthers: Boolean = false): TeamMembership {
        if (Keyholes.unb64u(team)?.size != 16) throw LoginBillingException("qr_invalid")
        return recoverWith(team, name, proof, removeOthers) { key ->
            val reference = authorize(key)
            if (Keyholes.unb64u(reference)?.size != 16) throw LoginBillingException("replacement_invalid")
            "replacement" to reference
        }
    }

    private suspend fun recoverWith(team: String, name: String, proof: TeamProof, removeOthers: Boolean,
                                    authorize: suspend (String) -> Pair<String, String>): TeamMembership {
        val hash = TeamCodec.nameHash(appId, team, TeamCodec.norm(name))
        checkProof(proof)
        return withPending { d ->
            val (field, reference) = authorize(d.pub())
            val body = buildJsonObject { put("team", team); put(field, reference); put("nameHash", hash) }
            val begin = caller.post("team/recover/begin", { body }, d)
            val v = begin.str("v")?.takeIf { Keyholes.unb64u(it)?.size == 32 } ?: throw LoginBillingException("bad_response")
            if (begin.str("kind") != kindOf(proof)) throw LoginBillingException("recover_failed")
            val proved = prove("recover", team, hash, v, reference, d.pub(), proof)
            var scalar: ByteArray? = null
            try {
                val answer = caller.post("team/recover", { buildJsonObject { body.forEach { (name, value) -> put(name, value) }; put(proved.field, proved.value) } }, d)
                val entry = entryOf(answer)
                val rpub = answer.str("rpub")?.takeIf { Keyholes.isPoint(it) } ?: throw LoginBillingException("bad_response")
                val blob = answer.str("rblob")?.let { Keyholes.unb64u(it) }?.takeIf { it.size == 60 } ?: throw LoginBillingException("bad_response")
                scalar = (TeamCodec.open(proved.kenc, blob, TeamCodec.rAad(appId, team, rpub))?.takeIf { it.size == 32 } ?: throw LoginBillingException("recover_failed")).tr()
                val r = TeamCodec.rKey(scalar, rpub)
                val accepted = caller.post("keys/accept", { buildJsonObject { put("add", addJson(Keyholes.signAdd(appId, r, d.pub(), "child", caller.nowMs()))) } }, d)
                if (entryOf(accepted) != entry) throw LoginBillingException("bad_response")
                adopt(team, entry, hash)
                if (removeOthers) caller.post("keys/others", { JsonObject(emptyMap()) }, r) // R signs it before it is wiped; the device is in already, so a refusal is thrown after the recovery stands
                TeamMembership(team, entry, null)
            } finally { scalar?.fill(0); proved.kenc.fill(0) }
        }
    }

    /** team/cancel-recovery, signed by an older device key of the member: a new R, a new varying key and a new secret record (the name hash kept at create, join or recover salts the password). The member's entry. */
    suspend fun cancelRecovery(team: String, proof: TeamProof): String = replaceSecret("cancel", "cancel-recovery", team, proof)

    /** team/rekey (change the password, or the provider's check) from a device key of the member, as [cancelRecovery]. */
    suspend fun rekey(team: String, proof: TeamProof): String = replaceSecret("rekey", "rekey", team, proof)

    private suspend fun replaceSecret(op: String, route: String, team: String, proof: TeamProof): String {
        checkProof(proof)
        val d = keyOf(team)
        val hash = withContext(Dispatchers.IO) { keys.nameHashOf(team) } ?: throw LoginBillingException("not_member")
        val n = caller.newNonce() // chosen before the provider is asked: the token is bound to it
        val v = Keyholes.b64u(bytes(32))
        val proved = prove(op, team, hash, v, n, d.pub(), proof)
        try {
            return entryOf(withNewR(team, proved.kenc, d.pub()) { rblob, add ->
                caller.post("team/$route", {
                    buildJsonObject { put("add", addJson(add())); put("kind", proved.kind); put("v", v); put(proved.field, proved.value); put("rblob", rblob) }
                }, d, n)
            })
        } finally { proved.kenc.fill(0) }
    }

    private suspend fun call(team: String, route: String, body: () -> JsonObject = { JsonObject(emptyMap()) }): JsonObject =
        caller.post("team/$route", body, keyOf(team))

    private fun <T> decode(a: JsonObject, s: kotlinx.serialization.KSerializer<T>): T =
        try { wireJson.decodeFromJsonElement(s, a) } catch (_: IllegalArgumentException) { throw LoginBillingException("bad_response") }

    suspend fun invite(team: String): TeamInvite = decode(call(team, "invite"), TeamInvite.serializer())

    suspend fun revokeInvite(team: String, id: String) { call(team, "invite/revoke") { buildJsonObject { put("id", id) } } }

    suspend fun listInvites(team: String): List<InviteInfo> {
        val answer = call(team, "invite/list")
        return try { (answer["invites"] as JsonArray).map { wireJson.decodeFromJsonElement(InviteInfo.serializer(), it) } } catch (_: Exception) { throw LoginBillingException("bad_response") }
    }

    /** [role]: "administrator", "member" or "representative" (a hand-over). */
    suspend fun setRole(team: String, member: String, role: String) {
        if (role != "administrator" && role != "member" && role != "representative") throw LoginBillingException("bad_request")
        call(team, "role") { buildJsonObject { put("member", member); put("role", role) } }
    }

    suspend fun remove(team: String, member: String) { call(team, "remove") { buildJsonObject { put("member", member) } } }

    /** team/leave; this device's key of the membership (and the data keys of the team) are deleted when the server took it. True when the last member left and the server deleted the whole team. */
    suspend fun leave(team: String): Boolean = forget(team, call(team, "leave"))

    /** team/delete (the representative's device): the server deletes the whole team; this device's key of the membership and its data keys are deleted too. True when the server answered deleted. */
    suspend fun deleteTeam(team: String): Boolean = forget(team, call(team, "delete"))

    private suspend fun forget(team: String, answer: JsonObject): Boolean {
        withContext(NonCancellable + Dispatchers.IO) { keys.delete(team) }
        wipe(team)
        return (answer["deleted"] as? JsonPrimitive)?.contentOrNull == "true"
    }

    suspend fun me(team: String): TeamMe = decode(call(team, "me"), TeamMe.serializer())

    /** team/key: the live versions of the data key, kept in memory only until [wipe]; the versions, oldest first. */
    suspend fun dataKeys(team: String): List<Int> {
        val mark = synchronized(held) { wipeMark(team) }
        val answer = call(team, "key")
        val fresh = HashMap<Int, ByteArray>()
        try {
            for (e in answer["keys"] as JsonArray) {
                val o = e.jsonObject
                val key = Keyholes.unb64u(o["key"]!!.jsonPrimitive.content)!!.tr()
                fresh[o["n"]!!.jsonPrimitive.longOrNull!!.toInt()] = key
                require(key.size == 32)
            }
            require(fresh.isNotEmpty())
        } catch (_: Exception) { fresh.values.forEach { it.fill(0) }; throw LoginBillingException("bad_response") }
        // SEC-293: an answer overtaken by a wipe, leave or delete is zeroed and not kept
        synchronized(held) {
            if (wipeMark(team) != mark) { fresh.values.forEach { it.fill(0) }; return emptyList() }
            held.put(team, fresh)?.values?.forEach { it.fill(0) }
        }
        return fresh.keys.sorted()
    }

    /** Zeroes the data keys of [team], or of every team. */
    fun wipe(team: String? = null) = synchronized(held) {
        if (team == null) wipedAll++ else wipedTeam[team] = (wipedTeam[team] ?: 0) + 1
        for (t in if (team == null) held.keys.toList() else listOf(team)) held.remove(t)?.values?.forEach { it.fill(0) }
    }

    private fun keyOfVersion(team: String, n: Int?): Pair<Int, ByteArray> = synchronized(held) {
        val m = held[team] ?: throw LoginBillingException("no_data_key")
        val v = n ?: m.keys.maxOrNull() ?: throw LoginBillingException("no_data_key")
        v to (m[v] ?: throw LoginBillingException("no_data_key"))
    }

    /** The record (b64u text, docs/team.md 12.6) of [plain] under the current data key; [context] is the product's record id. */
    fun seal(team: String, context: String, plain: ByteArray): String {
        val (n, dk) = keyOfVersion(team, null)
        return Keyholes.b64u(TeamCodec.sealRecord(appId, team, n, dk, bytes(12), context, plain))
    }

    /** The plain of a [record] made by [seal]; record_invalid when it does not open. */
    fun open(team: String, context: String, record: String): ByteArray {
        val raw = Keyholes.unb64u(record) ?: throw LoginBillingException("record_invalid")
        val (_, dk) = keyOfVersion(team, TeamCodec.versionOf(raw) ?: throw LoginBillingException("record_invalid"))
        return TeamCodec.openRecord(appId, team, context, dk, raw) ?: throw LoginBillingException("record_invalid")
    }

    /** [record] under the current data key. */
    fun reseal(team: String, context: String, record: String): String {
        val plain = open(team, context, record)
        try { return seal(team, context, plain) } finally { plain.fill(0) }
    }

    /** docs/team.md 12.5: the until statement of [me] (the answer of team/me for [team]) is signed by one of its representative keys, over the text rebuilt, canonical and low s. */
    fun verifyUntil(team: String, me: TeamMe): Boolean = me.until?.let { TeamCodec.verifyUntil(appId, team, it, me.representativeKeys) } ?: false

    /**
     * 0.27.2 (12.5): the token a team purchase carries so that the binding lives only in the person's own store records. Play: the purchase's obfuscatedProfileId (the product passes it to its purchase call;
     * the Android part's `purchase` takes it). A purchase made without it pays no team.
     */
    fun teamToken(team: String): String = Keyholes.b64u(TeamCodec.slot(appId, team))

    /**
     * 0.27.2 (12.5): the representative's device, from its own purchases: only a purchase carrying [teamToken] of [team] pays this team; Play gives no expiry on the device, so an auto-renewing one counts as now + 31 days
     * (a listed one that is not auto-renewing writes nothing: the kept date runs out). True when it posted. [purchases] is what [dev.kitepon.loginbilling.AndroidLocal.teamPurchases] read from the store.
     * [writeUntilIfDue] with a date stays for a team nobody pays through the store (a free account) and for a product that reads its purchases itself.
     */
    suspend fun writeUntilIfDue(team: String, purchases: List<TeamPurchase>): Boolean {
        val token = teamToken(team)
        val pays = purchases.any { it.profileId == token && it.autoRenewing }
        return writeUntilIfDue(team, if (pays) caller.nowMs() + TEAM_PLAY_PERIOD_MS else null)
    }

    /**
     * The representative's device: when [storeUntilMs] (the store's expiry, supplied by the product; null for none) is more than 1 hour beyond the kept date, posts team/until
     * (issued = now by this device's clock with the server-time offset; until at most 400 days ahead). True when it posted.
     */
    suspend fun writeUntilIfDue(team: String, storeUntilMs: Long?): Boolean {
        if (storeUntilMs == null) return false
        val me = me(team)
        if (me.role != "representative" || (me.writableUntil != null && storeUntilMs <= me.writableUntil + HOUR_MS)) return false
        val d = keyOf(team)
        withContext(Dispatchers.IO) { // the body below signs with the device key
            call(team, "until") {
                val issued = caller.nowMs()
                val until = minOf(storeUntilMs, issued + MAX_UNTIL_MS)
                buildJsonObject {
                    put("until", until); put("issued", issued); put("signer", d.pub())
                    put("s", d.sign(TeamCodec.untilText(appId, team, until, issued, d.pub())))
                }
            }
        }
        return true
    }

    private companion object {
        const val HOUR_MS = 3_600_000L
        const val MAX_UNTIL_MS = 400L * 86_400_000L
    }
}
