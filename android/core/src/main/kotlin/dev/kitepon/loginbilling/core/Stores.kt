package dev.kitepon.loginbilling.core

import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer

/** Holds the one current pass in the platform's protected storage. */
interface PassStore {
    fun get(): String?
    fun set(pass: String)
    fun delete()
}

/** A device this store device logged in; kept on the store device only (never on the server). */
@Serializable
data class LinkedDevice(val passId: String, val label: String, val linkedAt: String)

interface LinkedDevicesStore {
    fun list(): List<LinkedDevice>
    fun add(device: LinkedDevice)
    fun remove(passId: String)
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
}

/** For stores that keep one string (SharedPreferences, a file). A damaged string reads as an empty list. */
object LinkedDevices {
    fun encode(devices: List<LinkedDevice>): String = wireJson.encodeToString(ListSerializer(LinkedDevice.serializer()), devices)
    fun decode(text: String?): List<LinkedDevice> =
        if (text == null) emptyList() else try { wireJson.decodeFromString(ListSerializer(LinkedDevice.serializer()), text) } catch (_: IllegalArgumentException) { emptyList() }
}
