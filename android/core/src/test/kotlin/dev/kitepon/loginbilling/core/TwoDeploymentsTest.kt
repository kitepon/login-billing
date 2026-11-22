package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import mockwebserver3.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/** Contract 1.24 in the JVM core: two instances (home and foreign) with their own base origins and stores share nothing. */
class TwoDeploymentsTest {
    private val homeServer = MockWebServer().apply { start() }
    private val foreignServer = MockWebServer().apply { start() }
    @After fun stop() { homeServer.close(); foreignServer.close() }

    private val k = "11111111-1111-4111-8111-111111111111"
    private val homePasses = MemoryPassStore()
    private val homeAccount = MemoryAccountStore()
    private val homeLinked = MemoryLinkedDevicesStore()
    private val home = StoreDevice(WireClient(homeServer.url("/auth/v1").toString().trimEnd('/')), homePasses, homeLinked, account = homeAccount)
    private val foreignPasses = MemoryPassStore()
    private val foreign = StoreDevice(WireClient(foreignServer.url("/auth/v1").toString().trimEnd('/')), foreignPasses, MemoryLinkedDevicesStore(), account = MemoryAccountStore())

    private class Back(override val address: String) : WebReturn {
        override suspend fun await(timeoutMs: Long) = mapOf("result" to "R")
        override fun close() {}
    }

    private suspend fun signBothIn() {
        homeServer.enqueue(reply(200, """{"pass":"HOME-PASS","k":"$k","purchaseMark":"$k","entitlements":[],"credited":[],"receiptResults":[]}"""))
        home.signIn("google", "ID-TOKEN", "NONCE", emptyList(), "Pixel")
        homeLinked.add(LinkedDevice("pid-1", "Windows PC", "2026-11-22T00:00:00Z"))
        foreignServer.enqueue(reply(200, """{"loginId":"LOGIN-ID-0000000000000","providerUrl":"https://accounts.google.com/o/oauth2/v2/auth?x=1"}"""))
        foreignServer.enqueue(reply(200, """{"pass":"FOREIGN-PASS","k":"22222222-2222-4222-8222-222222222222","entitlements":[]}"""))
        foreign.signInWeb("google", Back("http://127.0.0.1:5000/Qm9vdHN0cmFwUmV0dXJuUGF0aA"), {})
    }

    @Test fun aForeignSignInAndSignOutLeaveTheHomeInstanceUntouched() = runBlocking {
        signBothIn()
        assertEquals(PassKind.STORE, home.passKind)
        assertEquals(PassKind.SIGNED, foreign.passKind)
        foreignServer.enqueue(reply(200, "{}"))
        foreign.signOut()
        assertNull(foreignPasses.kept())
        assertEquals("HOME-PASS", homePasses.kept())
        assertEquals(k, homeAccount.get()!!.k)
        assertEquals(listOf("pid-1"), homeLinked.list().map { it.passId })
        assertEquals("nothing went to the home deployment after its sign-in", 1, homeServer.requestCount)
    }

    @Test fun eachPassGoesOnlyToItsOwnBaseOrigin() = runBlocking {
        signBothIn()
        assertEquals("Bearer HOME-PASS", home.passHeader(homeServer.url("/api/x").toString()))
        assertNull(home.passHeader(foreignServer.url("/pc/v1/x").toString()))
        assertEquals("Bearer FOREIGN-PASS", foreign.passHeader(foreignServer.url("/pc/v1/x").toString()))
        assertNull(foreign.passHeader(homeServer.url("/api/x").toString()))
    }

    @Test fun aSignedInstanceSendsNoReceiptAndRefusesAPurchaseBeforeAnyRequest() = runBlocking {
        signBothIn()
        val before = foreignServer.requestCount
        assertEquals("not_store_device", failure { foreign.attachReceipts(listOf(Receipt("google", productId = "pro", purchaseToken = "TOK"))) }.code)
        assertEquals("not_store_device", failure { foreign.requirePurchaseMark() }.code)
        assertEquals(before, foreignServer.requestCount)
        assertNotNull(home.requirePurchaseMark())
    }
}
