package dev.kitepon.loginbilling

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.kitepon.loginbilling.core.LibraryFiles
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.PassStore
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Contract 1.24: the storage name of the one instance before 0.18.0; it keeps that folder and that key alias. */
const val DEFAULT_STORAGE = "login_billing"
private val STORAGE_NAME = Regex("^[a-z0-9_]{1,40}$")

/** Contract 1.24: each instance (one per deployment) keeps everything in its own folder; a name is [a-z0-9_]{1,40}. */
internal fun storageFolder(base: File, storageName: String): File {
    require(STORAGE_NAME.matches(storageName)) { "storageName must be [a-z0-9_]{1,40}" }
    return File(base, storageName)
}

internal fun keyAlias(storageName: String) = "${storageName}_pass_key"

/**
 * Where the library data of one instance lives: files under noBackupFilesDir, which Auto Backup and device transfer leave out.
 * The library ships no backup rules on purpose: it cannot set them without forcing them on the app.
 */
internal fun libraryFiles(context: Context, storageName: String = DEFAULT_STORAGE) =
    LibraryFiles(storageFolder(context.applicationContext.noBackupFilesDir, storageName))

/** AES-256-GCM; the sealed bytes are iv (12) followed by ciphertext and tag. */
internal class AesGcmBox(private val key: SecretKey) {
    fun seal(plain: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key) // the Keystore (and the JDK) picks a fresh random iv
        return c.iv + c.doFinal(plain)
    }

    fun open(sealed: ByteArray): ByteArray {
        if (sealed.size < IV_BYTES + TAG_BYTES) throw AEADBadTagException("too short")
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, sealed, 0, IV_BYTES))
        return c.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES)
    }

    private companion object { const val IV_BYTES = 12; const val TAG_BYTES = 16 }
}

internal interface KeyProvider {
    /** The key under the alias, or null when there is none. Any other trouble throws. */
    fun find(): SecretKey?
    fun create(): SecretKey
}

/**
 * The pass, sealed with a key that never leaves the key provider, in one file.
 * The pass is deleted only when its key is really missing or the ciphertext fails authentication (AEADBadTagException):
 * then nobody can open it any more and the user signs in again. Any other security error is a fault of the moment,
 * so it is thrown (pass_store_unavailable) and the pass stays. The key is created once, under the lock.
 */
internal class SealedPassStore(private val files: LibraryFiles, private val keys: KeyProvider) : PassStore {
    @Synchronized override fun get(): String? {
        val sealed = files.read(NAME) ?: return null
        return try {
            val key = keys.find() ?: return drop()
            String(AesGcmBox(key).open(sealed), Charsets.UTF_8)
        } catch (_: AEADBadTagException) {
            drop()
        } catch (_: GeneralSecurityException) {
            throw LoginBillingException("pass_store_unavailable")
        }
    }

    private fun drop(): String? { delete(); return null }

    @Synchronized override fun set(pass: String) {
        try {
            files.write(NAME, AesGcmBox(keys.find() ?: keys.create()).seal(pass.toByteArray(Charsets.UTF_8)))
        } catch (_: GeneralSecurityException) {
            throw LoginBillingException("pass_store_unavailable")
        }
    }

    @Synchronized override fun delete() = files.delete(NAME)

    private companion object { const val NAME = "pass" }
}

internal class AndroidKeys(private val alias: String) : KeyProvider {
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun find() = keyStore().getKey(alias, null) as? SecretKey

    override fun create(): SecretKey = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
        init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        generateKey()
    }
}

/**
 * The pass, sealed with an AES/GCM key that lives in AndroidKeyStore and never leaves it; the ciphertext is a file under noBackupFilesDir.
 * [storageName] (contract 1.24): the instance's folder and, unless [alias] is given, its key alias "<storageName>_pass_key".
 * Not unit-testable (needs a device); the sealing is tested through AesGcmBox and the keep/delete rules through SealedPassStore.
 */
class KeystorePassStore internal constructor(private val folder: File, keys: KeyProvider) : PassStore by SealedPassStore(LibraryFiles(folder), keys) {
    constructor(context: Context, alias: String? = null, storageName: String = DEFAULT_STORAGE) :
        this(storageFolder(context.applicationContext.noBackupFilesDir, storageName), AndroidKeys(alias ?: keyAlias(storageName)))

    // Contract 1.29: two stores on one folder are one store, so a second instance of another origin on it is refused (StoreClaims).
    override fun equals(other: Any?) = other is KeystorePassStore && other.folder.absoluteFile == folder.absoluteFile
    override fun hashCode() = folder.absoluteFile.hashCode()
}
