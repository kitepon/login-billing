package dev.kitepon.loginbilling.dotnet

import android.content.Context
import dev.kitepon.loginbilling.AndroidDeviceKeys
import dev.kitepon.loginbilling.DEFAULT_STORAGE
import dev.kitepon.loginbilling.core.Add
import dev.kitepon.loginbilling.core.KeyholeClient
import dev.kitepon.loginbilling.core.KeyholeEntry
import dev.kitepon.loginbilling.core.Keyholes
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.WireClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * The keyholes of contract 1.47 (docs/keyholes.md) for a .NET Android app: translation only; every rule stays in [KeyholeClient].
 * [baseUrl] is the product's keys prefix (the routes are <baseUrl>/keys/...). The key lives in the Android Keystore under the [storageName] instance (1.24); [DotnetLocalForm] under the same name uses the same store and, when another account signs in, this client's leave (1.48).
 * Keys, signatures and nonces never come out, except the public key and the header value for the product's own HTTP stack.
 */
class DotnetKeyholes(context: Context, baseUrl: String, appId: String, storageName: String?, transport: HttpsTransport?) {
    constructor(context: Context, baseUrl: String, appId: String, storageName: String?) : this(context, baseUrl, appId, storageName, null)

    private val wire = if (transport == null) WireClient(baseUrl) else WireClient(baseUrl, transport.asWire())
    private val name = storageName ?: DEFAULT_STORAGE
    private val keys = KeyRegistry.process.keysFor(name) { AndroidDeviceKeys(context.applicationContext, name) } // 1.48: shared with DotnetLocalForm under this name (one lock)
    internal val client = KeyholeClient(Keyholes.origin(baseUrl) ?: throw LoginBillingException("bad_request"), appId, keys, wire)
        .also { c ->
            KeyRegistry.process.registerLeave(name) { c.leave() } // 1.48: the local form's key binding leaves through this client
            KeyRegistry.process.registerAdmit(name, c) // 1.57: the phone admits a browser's key through this client
        }
    private val bridge = Bridge(CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate))
    private val json = Json { ignoreUnknownKeys = true }

    /** For the product's own HTTP stack: the Login-Billing-Key value for a URL of the configured origin, else null (also while no key is kept). */
    fun header(method: String, url: String, body: ByteArray?): String? = client.header(method, url, body)

    /** keys/start: { entry, role }. */
    fun start(cb: Callback) = bridge.run(cb) { entry(client.start()) }

    /** keys/me: { entry, role }. */
    fun me(cb: Callback) = bridge.run(cb) { entry(client.me()) }

    /** keys/accept with the reply's add, as { key, role, issued, signer, s }: { entry, role }. */
    fun sendAdd(addJson: String, cb: Callback) = bridge.run(cb) {
        val add = try { json.decodeFromString(Add.serializer(), addJson) } catch (_: IllegalArgumentException) { throw LoginBillingException("bad_request") }
        entry(client.sendAdd(add))
    }

    /** keys/others: { removed }. */
    fun signOutOthers(cb: Callback) = bridge.run(cb) { buildJsonObject { put("removed", client.signOutOthers()) }.toString() }

    /** keys/leave, then the key is deleted either way: "removed" when the server took it out, else "not_removed". */
    fun leave(cb: Callback) = bridge.run(cb) { if (client.leave()) "removed" else "not_removed" }

    /** This device's public key (b64u point) of the kept key, or null when none. */
    fun publicKey(): String? = keys.current()?.pub()

    /** 1.48 11.10: the server's now (ms) from a time_off answer of the product's own call; the next header is signed with it. */
    fun useServerTime(nowMs: Long) = client.useServerTime(nowMs)

    /** The public key for this account. Another account's key is left first (keys/leave), deleted, and a new one made. */
    fun switchTo(provider: String, subject: String, cb: Callback) = bridge.run(cb) { keys.switchTo(provider, subject) { client.leave() }.pub() }

    /**
     * 1.73 (11.2): the key of a parent that has not signed in yet, made with no sign-in (the kept key when there is one); its public key (b64u point).
     * [start] and the signed calls use it at once; the first sign-in binds this same key to its account in place (no new key, no leave).
     */
    fun ensureUnboundKey(): String = keys.ensureUnboundKey().pub()

    /** The product's account deletion: after [leave]. */
    fun deleteKey() = keys.deleteKey()

    private fun entry(e: KeyholeEntry) = buildJsonObject { put("entry", e.entry); put("role", e.role) }.toString()
}
