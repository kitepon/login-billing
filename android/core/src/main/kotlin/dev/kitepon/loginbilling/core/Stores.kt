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
 */
@Serializable
data class Account(val k: String, val purchaseMark: String, val kind: String? = null) {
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
