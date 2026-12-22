package dev.kitepon.loginbilling.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.spec.InvalidKeySpecException
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import kotlin.coroutines.CoroutineContext

/**
 * Contract 1.47: the device keeps one key per account (account = [Keyholes.account]). Signing out keeps it; signing in as the same account goes on with it;
 * another account means leave (the old key signs the server's removal of its keyhole), then the old key is deleted and a new one made.
 */
interface DeviceKeys {
    /** The kept key whatever its account, or null (signed out keeps it; the library does not sign while there is none). */
    fun current(): DeviceKey?

    /** The kept key only when its account is this one (1.48: the phone signs with no other, and never makes a key while answering); else null. */
    fun keptFor(provider: String, subject: String): DeviceKey?

    /** The key of this account: the kept one, or a new one when none is kept. Another account's key is kept: account_changed, use [switchTo]. */
    fun keyFor(provider: String, subject: String): DeviceKey

    /**
     * The key of this account. When another account's key is kept, [leave] runs with that old key first (while it still exists); it is then
     * deleted, even when [leave] fails (the failure is passed on), and a new key is made on the next call.
     * A [KeyholeClient.leave] called inside [leave] only signs here: it is sent in the background (10 s at most), so the switch does not wait for the server.
     */
    suspend fun switchTo(provider: String, subject: String, leave: suspend (DeviceKey) -> Unit): DeviceKey

    /** The product's account deletion calls this after leave. Nothing kept is deleted already. */
    fun deleteKey()

    /**
     * 1.73 (11.2): the key of a store-capable parent that has not signed in yet. The kept key whatever its account, else a new one under the [UNBOUND_ACCOUNT] slot, made with
     * no Apple or Google sign-in. [KeyholeClient.start] and signed requests use it at once. The first [keyFor] / [switchTo] of an account binds this very key to it in place.
     * A key store that cannot be a parent (a plain JVM, Linux) refuses with parent_unsupported.
     */
    fun ensureUnboundKey(): DeviceKey = throw LoginBillingException("parent_unsupported")

    /**
     * True only for a store-capable device (the Android part): only then may this key become a parent (start, handOver, recoverParent, answerReplacementCode).
     * A Linux or other plain JVM key is never a parent: those calls refuse with parent_unsupported. Only the Android part says true.
     */
    val storeCapable: Boolean get() = false
}

/** Marks an account switch's leave: [KeyholeClient.leave] pre-signs with the old key and does not wait for the answer. */
internal object LeaveInBackground : CoroutineContext.Element, CoroutineContext.Key<LeaveInBackground> {
    override val key: CoroutineContext.Key<*> get() = this
}

/** The account text of a key that belongs to no sign-in yet (1.73). Never equal to an account hash ([Keyholes.account] is hex). */
const val UNBOUND_ACCOUNT = "unbound"

internal fun DeviceKeys.requireStoreCapable() { if (!storeCapable) throw LoginBillingException("parent_unsupported") }

/** One key slot with its account; a store supplies only [read], [make] and [clear]. */
abstract class SlotDeviceKeys : DeviceKeys {
    class Slot(val account: String, val key: DeviceKey)

    protected abstract fun read(): Slot?
    protected abstract fun make(account: String): DeviceKey
    protected abstract fun clear()
    /** 1.73: the kept key stays, its account text becomes [account] (the key, and so the keyhole on the server, is not changed). */
    protected abstract fun bind(account: String)

    private val switching = Mutex()

    @Synchronized override fun current(): DeviceKey? = read()?.key

    @Synchronized override fun keptFor(provider: String, subject: String): DeviceKey? =
        read()?.takeIf { it.account == Keyholes.account(provider, subject) }?.key

    @Synchronized override fun keyFor(provider: String, subject: String): DeviceKey {
        val account = Keyholes.account(provider, subject)
        val slot = read() ?: return make(account)
        if (slot.account == UNBOUND_ACCOUNT) { bind(account); return slot.key } // 1.73: the first sign-in binds the unbound key in place
        if (slot.account != account) throw LoginBillingException("account_changed")
        return slot.key
    }

    @Synchronized override fun ensureUnboundKey(): DeviceKey {
        requireStoreCapable()
        return read()?.key ?: make(UNBOUND_ACCOUNT)
    }

    override suspend fun switchTo(provider: String, subject: String, leave: suspend (DeviceKey) -> Unit): DeviceKey = switching.withLock {
        val account = Keyholes.account(provider, subject)
        val old = withContext(Dispatchers.IO) { synchronized(this@SlotDeviceKeys) { read() } }
        if (old != null && old.account != account && old.account != UNBOUND_ACCOUNT) {
            try { withContext(LeaveInBackground) { leave(old.key) } } finally { withContext(NonCancellable + Dispatchers.IO) { deleteKey() } }
        }
        withContext(Dispatchers.IO) { keyFor(provider, subject) }
    }

    @Synchronized override fun deleteKey() = clear()
}

/** For tests. [storeCapable] true plays an Android device. */
class MemoryDeviceKeys(override val storeCapable: Boolean = false) : SlotDeviceKeys() {
    private var slot: Slot? = null
    override fun read() = slot
    override fun make(account: String): DeviceKey {
        val (priv, pub) = Keyholes.newSoftwareKey()
        return JcaDeviceKey(priv, pub).also { slot = Slot(account, it) }
    }
    override fun clear() { slot = null }
    override fun bind(account: String) { slot = slot?.let { Slot(account, it.key) } }
}

/**
 * JVM and desktop on Linux: one file in [dir] that only its user can read (0600; a folder made here is 0700).
 * The file is three lines: the account, the public point and the PKCS8 private key (base64). Written aside, then renamed over the old one.
 * No file is no key. A file that is there but cannot be read back, is short or is malformed, one that cannot be written, one that cannot be removed: key_store_unavailable
 * (1.48; [deleteKey] never reads, so it is the way out of a damaged file).
 */
class FileDeviceKeys(private val dir: File) : SlotDeviceKeys() {
    override fun read(): Slot? {
        val file = File(dir, NAME)
        if (!file.exists()) return null
        // 1.48: a file that is there but cannot be read, is short or is malformed is key_store_unavailable, never "no key" (a new key over it would leave the old keyhole on the server).
        val lines = try { file.readLines() } catch (_: IOException) { throw LoginBillingException("key_store_unavailable") }
        if (lines.size < 3 || !Keyholes.isPoint(lines[1])) throw LoginBillingException("key_store_unavailable")
        return try {
            val priv = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(lines[2])))
            Slot(lines[0], JcaDeviceKey(priv, lines[1]))
        } catch (_: InvalidKeySpecException) {
            throw LoginBillingException("key_store_unavailable")
        } catch (_: IllegalArgumentException) {
            throw LoginBillingException("key_store_unavailable")
        }
    }

    override fun make(account: String): DeviceKey {
        val (priv, pub) = Keyholes.newSoftwareKey()
        write("$account\n$pub\n${Base64.getEncoder().encodeToString(priv.encoded)}\n")
        return JcaDeviceKey(priv, pub)
    }

    override fun bind(account: String) {
        val lines = try { File(dir, NAME).readLines() } catch (_: IOException) { throw LoginBillingException("key_store_unavailable") }
        if (lines.size < 3) throw LoginBillingException("key_store_unavailable")
        write("$account\n${lines[1]}\n${lines[2]}\n")
    }

    private fun write(text: String) {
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
    }

    override fun clear() {
        try { Files.deleteIfExists(File(dir, NAME).toPath()) } catch (_: IOException) { throw LoginBillingException("key_store_unavailable") }
    }

    private companion object { const val NAME = "device-key" }
}
