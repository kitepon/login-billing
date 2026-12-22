package dev.kitepon.loginbilling.core

import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.concurrent.Executors

/** F9: the key store (the Android Keystore) is read, signed with and cleared off the caller's (UI) thread. */
class KeyStoreThreadTest : ServerTest() {
    private val onUi = ArrayList<String>()
    private fun mark(what: String) { if (Thread.currentThread().name.startsWith("ui")) onUi += what }

    private inner class Watched : SlotDeviceKeys() {
        private var slot: Slot? = null
        private fun watched(key: DeviceKey) = object : DeviceKey {
            override fun pub() = key.pub()
            override fun sign(text: String) = key.sign(text).also { mark("sign") }
        }
        override fun read() = slot.also { mark("read") }
        override fun make(account: String): DeviceKey {
            mark("make")
            val (priv, pub) = Keyholes.newSoftwareKey()
            return watched(JcaDeviceKey(priv, pub)).also { slot = Slot(account, it) }
        }
        override fun clear() { mark("clear"); slot = null }
        override fun bind(account: String) { slot = slot?.let { Slot(account, it.key) } }
    }

    @Test fun signedCallsSwitchAndLeaveStayOffTheCallersThread() {
        val keys = Watched().also { it.keyFor("google", "sub-1") }
        val client = KeyholeClient(Keyholes.origin(server.url("/").toString())!!, "dev.example.app", keys, wire)
        repeat(4) { server.enqueue(reply(200, """{"entry":"E","role":"child"}""")) }
        Executors.newSingleThreadExecutor { Thread(it, "ui") }.asCoroutineDispatcher().use { ui ->
            runBlocking(ui) {
                client.me()
                keys.switchTo("google", "sub-2") { client.leave() }
                client.leave()
            }
        }
        assertEquals(emptyList<String>(), onUi)
    }
}
