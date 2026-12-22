package dev.kitepon.loginbilling

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.kitepon.loginbilling.core.DeviceKey
import dev.kitepon.loginbilling.core.JcaDeviceKey
import dev.kitepon.loginbilling.core.Keyholes
import dev.kitepon.loginbilling.core.LibraryFiles
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.SlotDeviceKeys
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/** Contract 1.47: the alias of an instance's device key, per storage name (contract 1.24). */
internal fun deviceKeyAlias(storageName: String) = "${storageName}_device_key"

/** The one EC P-256 key under an alias; the real one lives in the Android Keystore and never leaves it. */
internal interface EcKeyProvider {
    /** The key, or null when there is none. Any other trouble throws. */
    fun find(): JcaDeviceKey?
    fun create(): JcaDeviceKey
    /** Nothing there is deleted already. */
    fun delete()
}

internal class AndroidEcKeys(private val alias: String) : EcKeyProvider {
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun find(): JcaDeviceKey? {
        val ks = keyStore()
        val priv = ks.getKey(alias, null) as? PrivateKey ?: return null
        val pub = ks.getCertificate(alias)?.publicKey as? ECPublicKey ?: return null
        return JcaDeviceKey(priv, Keyholes.pointOf(pub))
    }

    override fun create(): JcaDeviceKey {
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        gen.initialize(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build(),
        )
        val pair = gen.generateKeyPair()
        return JcaDeviceKey(pair.private, Keyholes.pointOf(pair.public as ECPublicKey))
    }

    override fun delete() = keyStore().deleteEntry(alias)
}

/** A Keystore or file failure is key_store_unavailable (contract 1.56). */
internal fun <T> keystore(block: () -> T): T = try { block() } catch (_: GeneralSecurityException) {
    throw LoginBillingException("key_store_unavailable")
} catch (_: IOException) {
    throw LoginBillingException("key_store_unavailable")
}

/**
 * Contract 1.47: the device key as an EC P-256 key in the Android Keystore (non-exportable), alias "<storageName>_device_key"; which account it belongs to
 * is a small file beside the library's others under noBackupFilesDir. A key without that file belongs to no known account: signing in as any account leaves it.
 * Not unit-testable (needs a device); the keep/replace rules are tested through [SlotDeviceKeys] with a software [EcKeyProvider].
 */
class AndroidDeviceKeys internal constructor(private val files: LibraryFiles, private val keys: EcKeyProvider) : SlotDeviceKeys() {
    constructor(context: Context, storageName: String = DEFAULT_STORAGE) : this(libraryFiles(context, storageName), AndroidEcKeys(deviceKeyAlias(storageName)))

    override val storeCapable: Boolean get() = true // the Android part: the one place a key may become a parent

    override fun read(): Slot? = keystore {
        keys.find()?.let { Slot(files.read(ACCOUNT)?.toString(Charsets.UTF_8).orEmpty(), it) }
    }

    override fun make(account: String): DeviceKey = keystore {
        keys.delete()
        keys.create().also { files.write(ACCOUNT, account.toByteArray(Charsets.UTF_8)) }
    }

    override fun bind(account: String) = keystore { files.write(ACCOUNT, account.toByteArray(Charsets.UTF_8)) } // 1.73: the Keystore key stays

    override fun clear() {
        keystore { keys.delete() }
        files.delete(ACCOUNT)
    }

    private companion object { const val ACCOUNT = "keyhole_account" }
}
