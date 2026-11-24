package dev.kitepon.loginbilling.core

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.spec.InvalidKeySpecException
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/**
 * Contract 1.47: the device keeps one key per account (account = [Keyholes.account]). Signing out keeps it; signing in as the same account goes on with it;
 * another account means leave (the old key signs the server's removal of its keyhole), then the old key is deleted and a new one made.
 */
interface DeviceKeys {
    /** The kept key whatever its account, or null (signed out keeps it; the library does not sign while there is none). */
    fun current(): DeviceKey?

    /** The key of this account: the kept one, or a new one when none is kept. Another account's key is kept: account_changed, use [switchTo]. */
    fun keyFor(provider: String, subject: String): DeviceKey

    /**
     * The key of this account. When another account's key is kept, [leave] runs with that old key first (while it still exists); it is then
     * deleted, even when [leave] fails (the failure is passed on), and a new key is made on the next call.
     */
    suspend fun switchTo(provider: String, subject: String, leave: suspend (DeviceKey) -> Unit): DeviceKey

    /** The product's account deletion calls this after leave. Nothing kept is deleted already. */
    fun deleteKey()
}

/** One key slot with its account; a store supplies only [read], [make] and [clear]. */
abstract class SlotDeviceKeys : DeviceKeys {
    class Slot(val account: String, val key: DeviceKey)

    protected abstract fun read(): Slot?
    protected abstract fun make(account: String): DeviceKey
    protected abstract fun clear()

    private val switching = Mutex()

    @Synchronized override fun current(): DeviceKey? = read()?.key

    @Synchronized override fun keyFor(provider: String, subject: String): DeviceKey {
        val account = Keyholes.account(provider, subject)
        val slot = read() ?: return make(account)
        if (slot.account != account) throw LoginBillingException("account_changed")
        return slot.key
    }

    override suspend fun switchTo(provider: String, subject: String, leave: suspend (DeviceKey) -> Unit): DeviceKey = switching.withLock {
        val account = Keyholes.account(provider, subject)
        val old = synchronized(this) { read() }
        if (old != null && old.account != account) {
            try { leave(old.key) } finally { deleteKey() }
        }
        keyFor(provider, subject)
    }

    @Synchronized override fun deleteKey() = clear()
}

/** For tests. */
class MemoryDeviceKeys : SlotDeviceKeys() {
    private var slot: Slot? = null
    override fun read() = slot
    override fun make(account: String): DeviceKey {
        val (priv, pub) = Keyholes.newSoftwareKey()
        return JcaDeviceKey(priv, pub).also { slot = Slot(account, it) }
    }
    override fun clear() { slot = null }
}

/**
 * JVM and desktop on Linux: one file in [dir] that only its user can read (0600; a folder made here is 0700).
 * The file is three lines: the account, the public point and the PKCS8 private key (base64). Written aside, then renamed over the old one.
 * A file that cannot be read back is no key (a new one is made at the next sign-in). A file that cannot be written or removed: key_store_unavailable.
 */
class FileDeviceKeys(private val dir: File) : SlotDeviceKeys() {
    override fun read(): Slot? {
        val lines = try { File(dir, NAME).takeIf { it.exists() }?.readLines() } catch (_: IOException) { null } ?: return null
        if (lines.size < 3) return null
        return try {
            val priv = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(lines[2])))
            Slot(lines[0], JcaDeviceKey(priv, lines[1]))
        } catch (_: InvalidKeySpecException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    override fun make(account: String): DeviceKey {
        val (priv, pub) = Keyholes.newSoftwareKey()
        val text = "$account\n$pub\n${Base64.getEncoder().encodeToString(priv.encoded)}\n"
        try {
            if (!dir.exists()) {
                try { Files.createDirectories(dir.toPath(), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))) }
                catch (_: UnsupportedOperationException) { dir.mkdirs() }
            }
            val aside = try { Files.createTempFile(dir.toPath(), "key", ".tmp", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))) }
                catch (_: UnsupportedOperationException) { Files.createTempFile(dir.toPath(), "key", ".tmp") }
            try {
                Files.write(aside, text.toByteArray(Charsets.UTF_8))
                Files.move(aside, File(dir, NAME).toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (e: IOException) {
                Files.deleteIfExists(aside)
                throw e
            }
        } catch (_: IOException) {
            throw LoginBillingException("key_store_unavailable")
        }
        return JcaDeviceKey(priv, pub)
    }

    override fun clear() {
        try { Files.deleteIfExists(File(dir, NAME).toPath()) } catch (_: IOException) { throw LoginBillingException("key_store_unavailable") }
    }

    private companion object { const val NAME = "device-key" }
}
