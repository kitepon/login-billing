package dev.kitepon.loginbilling

import android.content.Context
import dev.kitepon.loginbilling.core.DeviceKey
import dev.kitepon.loginbilling.core.Keyholes
import dev.kitepon.loginbilling.core.LibraryFiles
import dev.kitepon.loginbilling.core.LoginBillingException
import dev.kitepon.loginbilling.core.TeamKeys
import java.security.GeneralSecurityException
import java.security.SecureRandom

/** Contract 1.64 (docs/team.md): the alias of a team device key, per storage name; the Keystore cannot rename a key, so the alias is random and the membership's label is kept in the library's own file. */
internal fun teamKeyAlias(storageName: String, random: String) = "${storageName}_lbt1-$random"

/**
 * Contract 1.64: one EC P-256 key D per team membership in the Android Keystore (non-exportable), apart from the account key of [AndroidDeviceKeys].
 * A new key is made under a random alias and named by the pending file; [adopt] writes the membership file for its team ("label", alias and name hash, one per line)
 * and clears the pending file, [keyOf] reads the key back through it. Not unit-testable against the real Keystore (needs a device); the rules are tested with a software [EcKeyProvider].
 */
class AndroidTeamKeys internal constructor(private val files: LibraryFiles, private val storageName: String, private val keysOf: (alias: String) -> EcKeyProvider) : TeamKeys {
    constructor(context: Context, storageName: String = DEFAULT_STORAGE) : this(libraryFiles(context, storageName), storageName, { AndroidEcKeys(it) })

    private val random = SecureRandom()

    private fun lines(name: String) = files.read(name)?.toString(Charsets.UTF_8)?.split('\n')
    // The team becomes part of a file name: only a canonical 22-char b64u id is one.
    private fun fileOf(team: String): String {
        if (Keyholes.unb64u(team)?.size != 16) throw LoginBillingException("bad_request")
        return "lbt1_t_$team"
    }
    private fun <T> keystore(block: () -> T): T = try { block() } catch (_: GeneralSecurityException) { throw LoginBillingException("key_store_unavailable") }

    @Synchronized override fun makePending(): DeviceKey = keystore {
        dropPending()
        val alias = teamKeyAlias(storageName, ByteArray(8).also(random::nextBytes).joinToString("") { "%02x".format(it) })
        val key = keysOf(alias).create()
        files.write(PENDING, alias.toByteArray(Charsets.UTF_8))
        key
    }

    @Synchronized override fun adopt(team: String, entry: String, label: String, nameHash: String) = keystore {
        val file = fileOf(team)
        val alias = lines(PENDING)?.first() ?: throw LoginBillingException("key_store_unavailable")
        val old = lines(file)?.getOrNull(1)
        files.write(file, "$label\n$alias\n$nameHash".toByteArray(Charsets.UTF_8))
        files.delete(PENDING)
        if (old != null) keysOf(old).delete()
    }

    @Synchronized override fun dropPending() = keystore {
        lines(PENDING)?.first()?.let { keysOf(it).delete() }
        files.delete(PENDING)
    }

    @Synchronized override fun keyOf(team: String): DeviceKey? = keystore { lines(fileOf(team))?.getOrNull(1)?.let { keysOf(it).find() } }

    @Synchronized override fun nameHashOf(team: String): String? = lines(fileOf(team))?.getOrNull(2)

    @Synchronized override fun delete(team: String) = keystore {
        val file = fileOf(team)
        lines(file)?.getOrNull(1)?.let { keysOf(it).delete() }
        files.delete(file)
    }

    private companion object { const val PENDING = "lbt1_pending" }
}
