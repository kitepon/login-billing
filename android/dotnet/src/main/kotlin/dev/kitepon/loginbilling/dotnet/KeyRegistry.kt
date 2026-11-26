package dev.kitepon.loginbilling.dotnet

import dev.kitepon.loginbilling.core.Add
import dev.kitepon.loginbilling.core.AdmitConsent
import dev.kitepon.loginbilling.core.BrowserAdmit
import dev.kitepon.loginbilling.core.DeviceKey
import dev.kitepon.loginbilling.core.DeviceKeys
import dev.kitepon.loginbilling.core.LoginBillingException
import java.util.concurrent.ConcurrentHashMap

/**
 * 1.48: one [DeviceKeys] (so one lock) per storage name in the whole process, shared by [DotnetKeyholes] and [DotnetLocalForm]; and the leave of the KeyholeClient made under that name,
 * which the local form's key binding runs when another account's key must go. A name with no client has no leave: the key is then deleted with no server call.
 * 1.57: the same for the client's admit, which the phone sends a browser's add through; a name with no client has no admit: admit_missing.
 */
internal class KeyRegistry {
    private val keys = ConcurrentHashMap<String, DeviceKeys>()
    private val leaves = ConcurrentHashMap<String, suspend (DeviceKey) -> Unit>()
    private val admits = ConcurrentHashMap<String, BrowserAdmit>()

    fun keysFor(storageName: String, make: () -> DeviceKeys): DeviceKeys = keys.computeIfAbsent(storageName) { make() }

    fun registerLeave(storageName: String, leave: suspend (DeviceKey) -> Unit) { leaves[storageName] = leave }

    /** Looked up when it runs, so the order in which the two facades are made does not matter. */
    fun leaveFor(storageName: String): suspend (DeviceKey) -> Unit = { key -> leaves[storageName]?.invoke(key) }

    fun registerAdmit(storageName: String, admit: BrowserAdmit) { admits[storageName] = admit }

    fun admitFor(storageName: String): BrowserAdmit = object : BrowserAdmit {
        override suspend fun admit(add: Add, consent: AdmitConsent) { (admits[storageName] ?: throw LoginBillingException("admit_missing")).admit(add, consent) }
    }

    companion object { val process = KeyRegistry() }
}
