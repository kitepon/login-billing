package dev.kitepon.loginbilling.core

import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest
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

    private inner class WatchedTeam(private val kept: MemoryTeamKeys = MemoryTeamKeys()) : TeamKeys {
        private fun watched(key: DeviceKey) = object : DeviceKey {
            override fun pub() = key.pub()
            override fun sign(text: String) = key.sign(text).also { mark("sign") }
        }
        override fun makePending() = watched(kept.makePending()).also { mark("makePending") }
        override fun adopt(team: String, entry: String, label: String, nameHash: String) { mark("adopt"); kept.adopt(team, entry, label, nameHash) }
        override fun dropPending() { mark("dropPending"); kept.dropPending() }
        override fun keyOf(team: String) = kept.keyOf(team)?.let(::watched).also { mark("keyOf") }
        override fun nameHashOf(team: String) = kept.nameHashOf(team).also { mark("nameHashOf") }
        override fun delete(team: String) { mark("delete"); kept.delete(team) }
    }

    @Test fun teamKeyStoreCallsStayOffTheCallersThread() {
        var refuse = false
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val team = Regex("\"team\":\"([^\"]+)\"").find(request.body?.utf8().orEmpty())?.groupValues?.get(1)
                return when {
                    refuse -> reply(403, """{"error":"name_taken"}""")
                    request.url.encodedPath.endsWith("/team/me") -> reply(200, """{"team":"t","entry":"E","role":"representative"}""")
                    else -> reply(200, """{"team":"$team","entry":"E","role":"representative"}""")
                }
            }
        }
        val client = TeamClient(Keyholes.origin(server.url("/").toString())!!, "dev.example.app", WatchedTeam(), wire)
        val proof = TeamProof.Password("correct horse battery")
        Executors.newSingleThreadExecutor { Thread(it, "ui") }.asCoroutineDispatcher().use { ui ->
            runBlocking(ui) {
                val team = client.create("alice", proof).team
                client.writeUntilIfDue(team, System.currentTimeMillis() + 86_400_000)
                client.rekey(team, proof)
                client.leave(team)
                refuse = true
                assertEquals("name_taken", try { client.create("bob", proof); "" } catch (e: LoginBillingException) { e.code })
            }
        }
        assertEquals(emptyList<String>(), onUi)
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
