package dev.kitepon.loginbilling

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.kitepon.loginbilling.core.LinkedDevice
import dev.kitepon.loginbilling.core.LinkedDevices
import dev.kitepon.loginbilling.core.LinkedDevicesStore
import dev.kitepon.loginbilling.core.PassStore
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** AES-256-GCM; the sealed bytes are iv (12) followed by ciphertext and tag. */
internal class AesGcmBox(private val key: SecretKey) {
    fun seal(plain: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key) // the Keystore (and the JDK) picks a fresh random iv
        return c.iv + c.doFinal(plain)
    }

    fun open(sealed: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, 0, IV_BYTES))
        return c.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES)
    }

    private companion object { const val IV_BYTES = 12 }
}

/**
 * The pass, sealed with an AES/GCM key that lives in AndroidKeyStore and never leaves it; the ciphertext is in SharedPreferences.
 * The app must exclude this file ("login_billing_pass") from Auto Backup: a restored ciphertext has no key and is dropped.
 * Not unit-testable (needs a device); the sealing itself is tested through AesGcmBox.
 */
class KeystorePassStore(context: Context, private val alias: String = "login_billing_pass_key") : PassStore {
    private val prefs = context.applicationContext.getSharedPreferences("login_billing_pass", Context.MODE_PRIVATE)

    private fun box(): AesGcmBox {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = keyStore.getKey(alias, null) as? SecretKey ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
            generateKey()
        }
        return AesGcmBox(key)
    }

    override fun get(): String? {
        val stored = prefs.getString("pass", null) ?: return null
        return try {
            String(box().open(Base64.getDecoder().decode(stored)), Charsets.UTF_8)
        } catch (_: GeneralSecurityException) {
            drop()
        } catch (_: IllegalArgumentException) {
            drop()
        }
    }

    // A pass nobody can open any more (key lost, data damaged) is the same as no pass: the user signs in again.
    private fun drop(): String? { delete(); return null }

    override fun set(pass: String) {
        prefs.edit().putString("pass", Base64.getEncoder().encodeToString(box().seal(pass.toByteArray(Charsets.UTF_8)))).apply()
    }

    override fun delete() { prefs.edit().remove("pass").apply() }
}

/** The devices this phone logged in, as JSON in app storage (labels and pass ids only, no secret). */
class PrefsLinkedDevicesStore(context: Context) : LinkedDevicesStore {
    private val prefs = context.applicationContext.getSharedPreferences("login_billing_devices", Context.MODE_PRIVATE)

    override fun list() = LinkedDevices.decode(prefs.getString("list", null))
    override fun add(device: LinkedDevice) = save(list().filter { it.passId != device.passId } + device)
    override fun remove(passId: String) = save(list().filter { it.passId != passId })

    private fun save(devices: List<LinkedDevice>) { prefs.edit().putString("list", LinkedDevices.encode(devices)).apply() }
}
