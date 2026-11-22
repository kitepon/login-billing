package dev.kitepon.loginbilling.core

import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** Holds the one current pass in the platform's protected storage. */
interface PassStore {
    fun get(): String?
    fun set(pass: String)
    fun delete()
}

/** A device this store device logged in; kept on the store device only (never on the server). */
@Serializable
data class LinkedDevice(val passId: String, val label: String, val linkedAt: String) {
    // A pass id is never printed (a product that logs this object logs no pass id).
    override fun toString() = "LinkedDevice(label=$label, linkedAt=$linkedAt)"
}

interface LinkedDevicesStore {
    fun list(): List<LinkedDevice>
    fun add(device: LinkedDevice)
    fun remove(passId: String)
    fun clear()
}

/**
 * What sign-in handed out for this account: [purchaseMark] goes on every purchase. Neither is a secret, but both are removed at sign-out.
 * [kind] (1.20): "signed" after a web sign-in; null for a native sign-in and for an install from before 1.20 (read as store, as before).
 * [origin] (1.29): the base origin of the instance that wrote it; null in a record from before 0.18.6 (read as the instance's own).
 */
@Serializable
data class Account(val k: String, val purchaseMark: String, val kind: String? = null, val origin: String? = null) {
    // K is the account number: never printed (contract 1.14).
    override fun toString() = "Account(…)"
}

interface AccountStore {
    fun get(): Account?
    fun set(account: Account)
    fun delete()
}

class MemoryAccountStore : AccountStore {
    private var account: Account? = null
    override fun get() = account
    override fun set(account: Account) { this.account = account }
    override fun delete() { account = null }
}

class MemoryPassStore : PassStore {
    private var pass: String? = null
    override fun get() = pass
    override fun set(pass: String) { this.pass = pass }
    override fun delete() { pass = null }
}

class MemoryLinkedDevicesStore : LinkedDevicesStore {
    private var devices = emptyList<LinkedDevice>()
    override fun list() = devices
    override fun add(device: LinkedDevice) { devices = devices.filter { it.passId != device.passId } + device }
    override fun remove(passId: String) { devices = devices.filter { it.passId != passId } }
    override fun clear() { devices = emptyList() }
}

/** For stores that keep one string (a file). A damaged string reads as an empty list. */
object LinkedDevices {
    fun encode(devices: List<LinkedDevice>): String = wireJson.encodeToString(ListSerializer(LinkedDevice.serializer()), devices)
    fun decode(text: String?): List<LinkedDevice> =
        if (text == null) emptyList() else try { wireJson.decodeFromString(ListSerializer(LinkedDevice.serializer()), text) } catch (_: IllegalArgumentException) { emptyList() }
}

/** Small files in one directory; a write replaces the file whole (write aside, then rename). On Android the directory is under noBackupFilesDir. */
class LibraryFiles(private val dir: File) {
    @Synchronized fun read(name: String): ByteArray? = File(dir, name).takeIf { it.exists() }?.readBytes()

    @Synchronized fun write(name: String, bytes: ByteArray) {
        dir.mkdirs()
        val aside = File(dir, "$name.tmp")
        aside.writeBytes(bytes)
        Files.move(aside.toPath(), File(dir, name).toPath(), StandardCopyOption.ATOMIC_MOVE)
    }

    /** Contract 1.23: nothing there (no file, no folder) is deleted already; a file that stays is pass_store_unavailable, never "removed". */
    @Synchronized fun delete(name: String) {
        val f = File(dir, name)
        if (!f.delete() && f.exists()) throw LoginBillingException("pass_store_unavailable")
    }
}

class FileAccountStore(private val files: LibraryFiles) : AccountStore {
    override fun get(): Account? = files.read(NAME)?.let {
        try { wireJson.decodeFromString(Account.serializer(), String(it, Charsets.UTF_8)) } catch (_: IllegalArgumentException) { null }
    }
    override fun set(account: Account) = files.write(NAME, wireJson.encodeToString(Account.serializer(), account).toByteArray(Charsets.UTF_8))
    override fun delete() = files.delete(NAME)
    private companion object { const val NAME = "account.json" }
}

class FileLinkedDevicesStore(private val files: LibraryFiles) : LinkedDevicesStore {
    @Synchronized override fun list() = LinkedDevices.decode(files.read(NAME)?.toString(Charsets.UTF_8))
    @Synchronized override fun add(device: LinkedDevice) = save(list().filter { it.passId != device.passId } + device)
    @Synchronized override fun remove(passId: String) = save(list().filter { it.passId != passId })
    override fun clear() = files.delete(NAME)
    private fun save(devices: List<LinkedDevice>) = files.write(NAME, LinkedDevices.encode(devices).toByteArray(Charsets.UTF_8))
    private companion object { const val NAME = "linked.json" }
}

/**
 * Contract 1.29: what an instance keeps carries its base origin, and an instance uses only a record of its own origin. A record of another
 * origin is neither sent nor overwritten: reading it for a call answers pass_store_unavailable (detail other_origin). A record from before
 * 0.18.6 has no origin: it is read as before and gets the origin at its next write. The pass is kept as "o1 <origin> <pass>".
 */
internal class OriginPassStore private constructor(val inner: PassStore, val origin: String) : PassStore {
    override fun get(): String? {
        val raw = inner.get() ?: return null
        if (!raw.startsWith(PREFIX)) return raw
        val rest = raw.substring(PREFIX.length)
        val at = rest.indexOf(' ')
        if (at < 0) throw LoginBillingException("pass_store_unavailable")
        if (rest.substring(0, at) != origin) throw otherOrigin()
        return rest.substring(at + 1)
    }

    override fun set(pass: String) { ownOrUnreadable(); inner.set("$PREFIX$origin $pass") }
    override fun delete() { ownOrUnreadable(); inner.delete() }

    // An unreadable record may still be replaced or removed as before; only another origin's record is left alone.
    private fun ownOrUnreadable() {
        try { get() } catch (e: LoginBillingException) { if (e.detail == OTHER_ORIGIN) throw e }
    }

    companion object {
        private const val PREFIX = "o1 "
        fun of(store: PassStore, origin: String): PassStore = if (store is OriginPassStore && store.origin == origin) store else OriginPassStore(innerOf(store), origin)
        fun innerOf(store: PassStore): PassStore = if (store is OriginPassStore) store.inner else store
    }
}

internal class OriginAccountStore private constructor(private val inner: AccountStore, private val origin: String) : AccountStore {
    override fun get(): Account? = inner.get()?.also { if (it.origin != null && it.origin != origin) throw otherOrigin() }
    override fun set(account: Account) { get(); inner.set(account.copy(origin = origin)) }
    override fun delete() { get(); inner.delete() }

    companion object {
        fun of(store: AccountStore, origin: String): AccountStore = if (store is OriginAccountStore && store.origin == origin) store else OriginAccountStore(store, origin)
    }
}

internal const val OTHER_ORIGIN = "other_origin"
private fun otherOrigin() = LoginBillingException("pass_store_unavailable", detail = OTHER_ORIGIN)

/**
 * Contract 1.29: in one process, an instance on a store that a live instance of another origin uses is refused when it is made (store_in_use,
 * a programming error). The same origin may make it again (an app that re-creates its instance). Owners are held weakly: a dropped instance
 * frees its store. Stores are told apart by equals: the library's own stores by their place, a product's store object by itself.
 */
internal object StoreClaims {
    private class Claim(val origin: String, owner: Any) { val owner = java.lang.ref.WeakReference(owner) }
    private val claims = java.util.WeakHashMap<Any, MutableList<Claim>>()

    @Synchronized fun claim(store: Any, origin: String, owner: Any) {
        val list = claims.getOrPut(store) { mutableListOf() }
        list.removeAll { it.owner.get() == null }
        if (list.any { it.origin != origin }) throw IllegalStateException("store_in_use")
        list += Claim(origin, owner)
    }
}
