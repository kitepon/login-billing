package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/**
 * Contract 1.34 as amended at the re-check of 0.19.2 (Mint's point 2): the JVM core's signed re-issue is written inside the guarded step,
 * as on the apple part (N01): a sign-in that lands after the take's answer was checked and before its pass is written leaves the new
 * sign-in in place, and the take answers pass_changed.
 */
class SignedReissueTest : ServerTest() {
    private val k = "11111111-1111-4111-8111-111111111111"

    private class FakeReturn : WebReturn {
        override val address = "http://127.0.0.1:5000/Qm9vdHN0cmFwUmV0dXJuUGF0aA"
        override suspend fun await(timeoutMs: Long) = mapOf("result" to "R")
        override fun close() {}
    }

    /** Runs [hook] once at the first read after it is armed. */
    private class HookStore : PassStore {
        val inner = MemoryPassStore()
        @Volatile var hook: (() -> Unit)? = null
        override fun get(): String? { hook?.let { hook = null; it() }; return inner.get() }
        override fun set(pass: String) = inner.set(pass)
        override fun delete() = inner.delete()
    }

    @Test fun aSignInBetweenTheCheckedAnswerAndTheWriteKeepsTheNewSignIn() = runBlocking {
        val store = HookStore()
        val device = OtherDevice(wire, store, pollMs = 1, clock = Clock.fixed(Instant.parse("2026-11-20T00:00:00Z"), ZoneOffset.UTC))
        var signIns = 0
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.url.encodedPath) {
                "/auth/v1/websignin/start" -> reply(200, """{"loginId":"LOGIN-ID-0000000000000","providerUrl":"https://appleid.apple.com/auth/authorize?x=1"}""")
                "/auth/v1/websignin/take" -> reply(200, """{"pass":"PASS-SIGNED-${++signIns}","k":"$k","entitlements":[]}""")
                "/auth/v1/check" -> reply(200, """{"k":"$k","kind":"signed","passId":"P","entitlements":[]}""")
                "/auth/v1/handoff/start" -> reply(200, """{"slotId":"$SLOT","qrPayload":"lbq1:$SLOT","shortCode":"ABCD-2345","takeSecret":"T","checkNumber":"07","expiresAt":"2026-11-20T00:05:00.000Z"}""")
                "/auth/v1/handoff/take" -> {
                    // The answer is about to be checked: the next read of the store is inside the guarded step or right after it.
                    store.hook = { runBlocking { device.signInWeb("apple", FakeReturn(), {}) } }
                    reply(200, """{"status":"ready","pass":"PASS-REISSUED-OF-1"}""")
                }
                else -> reply(404, "{}")
            }
        }
        device.signInWeb("apple", FakeReturn(), {})
        device.startLogin("Linux PC")
        val outcome = runCatching { device.waitForPass() }.exceptionOrNull()
        assertEquals("the later sign-in's pass stays", "PASS-SIGNED-2", store.inner.kept())
        assertEquals("pass_changed", (outcome as? LoginBillingException)?.code)
    }
}
