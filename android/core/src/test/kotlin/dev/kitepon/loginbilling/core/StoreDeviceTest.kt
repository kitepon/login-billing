package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

class StoreDeviceTest : ServerTest() {
    private val passes = MemoryPassStore()
    private val linked = MemoryLinkedDevicesStore()
    private val account = MemoryAccountStore()
    private val device = StoreDevice(wire, passes, linked, Clock.fixed(Instant.parse("2026-11-20T00:00:00Z"), ZoneOffset.UTC), account)
    private val entitlement = """{"productId":"pro","kind":"subscription","store":"google","expiresAt":"2026-12-01T00:00:00Z"}"""
    private val signedIn = """{"pass":"PASS1","k":"11111111-1111-4111-8111-111111111111","purchaseMark":"11111111-1111-4111-8111-111111111111","entitlements":[$entitlement],"credited":[{"purchaseId":"google:o1","productId":"coins","quantity":3}],"receiptResults":[{"result":"attached"},{"result":"other_account"},{"result":"invalid"},{"result":"store_unreachable"},{"result":"whatever"}]}"""

    /** A signed-in store device: the pass and the account sign-in wrote (a pass alone is a handoff pass). */
    private fun storePass() { passes.set("PASS1"); account.set(Account("k", "m")) }

    @Test fun signInSendsTheBodyAndKeepsThePass() = runBlocking {
        server.enqueue(reply(200, signedIn))
        val r = device.signIn("google", "ID-TOKEN", "NONCE", listOf(Receipt("google", productId = "pro", purchaseToken = "TOK")), "Pixel")
        val req = server.takeRequest()
        assertEquals("/auth/v1/signin", req.url.encodedPath)
        assertNull(req.headers["Authorization"])
        val b = req.json()
        assertEquals(setOf("provider", "idToken", "nonce", "receipts", "deviceLabel"), b.keys)
        assertEquals("google", b["provider"]!!.jsonPrimitive.content)
        assertEquals("ID-TOKEN", b["idToken"]!!.jsonPrimitive.content)
        assertEquals("NONCE", b["nonce"]!!.jsonPrimitive.content)
        assertEquals("Pixel", b["deviceLabel"]!!.jsonPrimitive.content)
        // Receipt keys that are null are not sent.
        assertEquals(setOf("store", "productId", "purchaseToken"), b["receipts"]!!.jsonArray[0].jsonObject.keys)
        assertEquals("11111111-1111-4111-8111-111111111111", r.k)
        assertEquals(r.k, r.purchaseMark)
        assertEquals(listOf(Entitlement("pro", "subscription", "google", "2026-12-01T00:00:00Z")), r.entitlements)
        assertEquals(listOf(Credited("google:o1", "coins", 3)), r.credited)
        assertEquals(
            listOf(ReceiptOutcome.ATTACHED, ReceiptOutcome.OTHER_ACCOUNT, ReceiptOutcome.INVALID, ReceiptOutcome.STORE_UNREACHABLE, ReceiptOutcome.STORE_UNREACHABLE),
            r.receiptResults,
        )
        assertEquals("PASS1", passes.kept())
        assertEquals(r.entitlements, device.entitlements)
        assertEquals(Account(r.k, r.purchaseMark), account.get()!!.copy(origin = null))
    }

    @Test fun signInNonceAsksTheServerWithoutAPass() = runBlocking {
        storePass()
        server.enqueue(reply(200, """{"nonce":"N-1","expiresAt":"2026-11-20T00:05:00.000Z"}"""))
        assertEquals("N-1", device.signInNonce())
        val req = server.takeRequest()
        assertEquals("/auth/v1/signin/nonce", req.url.encodedPath)
        assertNull(req.headers["Authorization"])
        assertEquals("{}", req.body!!.utf8())
    }

    @Test fun signInSendsAtMostTwentyReceipts() = runBlocking {
        server.enqueue(reply(200, signedIn))
        device.signIn(idToken = "T", nonce = "N", receipts = (1..25).map { Receipt("google", productId = "p$it", purchaseToken = "t$it") })
        assertEquals(20, server.takeRequest().json()["receipts"]!!.jsonArray.size)
    }

    @Test fun attachReceiptsSendsChunksOfTwentyAndJoinsTheVerdicts() = runBlocking {
        storePass()
        val ok = """{"result":"attached"}"""
        server.enqueue(reply(200, """{"pass":"PASS2","entitlements":[],"credited":[{"purchaseId":"a","productId":"c","quantity":1}],"receiptResults":[${List(20) { ok }.joinToString(",")}]}"""))
        server.enqueue(reply(200, """{"pass":"PASS3","entitlements":[$entitlement],"credited":[],"receiptResults":[{"result":"invalid"}]}"""))
        val r = device.attachReceipts((1..21).map { Receipt("google", productId = "p$it", purchaseToken = "t$it") })
        assertEquals(20, server.takeRequest().json()["receipts"]!!.jsonArray.size)
        val second = server.takeRequest()
        assertEquals(1, second.json()["receipts"]!!.jsonArray.size)
        assertEquals("Bearer PASS2", second.headers["Authorization"])
        assertEquals("PASS3", passes.kept())
        assertEquals(21, r.receiptResults.size)
        assertEquals(ReceiptOutcome.INVALID, r.receiptResults.last())
        assertEquals(1, r.credited.size)
        assertEquals(1, r.entitlements.size)
    }

    @Test fun receiptsAreSentAlsoWhenThereIsNoneToAskForEntitlements() = runBlocking {
        storePass()
        server.enqueue(reply(200, """{"pass":"PASS2","entitlements":[$entitlement]}"""))
        assertEquals(1, device.attachReceipts(emptyList()).entitlements.size)
        assertEquals("[]", server.takeRequest().json()["receipts"]!!.jsonArray.toString())
    }

    @Test fun purchaseNeedsAPassAndAMark() = runBlocking {
        assertEquals("pass_invalid", failure { device.requirePurchaseMark() }.code)
        server.enqueue(reply(200, signedIn))
        device.signIn(idToken = "T", nonce = "N")
        assertEquals("11111111-1111-4111-8111-111111111111", device.requirePurchaseMark())
        passes.delete()
        assertEquals("pass_invalid", failure { device.requirePurchaseMark() }.code)
    }

    @Test fun deadPassAnswersDeleteTheStoredPass() = runBlocking {
        for (code in listOf("pass_invalid", "pass_expired", "pass_refused")) {
            storePass()
            server.enqueue(reply(401, """{"error":"$code"}"""))
            assertEquals(code, failure { device.attachReceipts(emptyList()) }.code)
            assertNull(passes.kept())
        }
        storePass()
        server.enqueue(reply(403, """{"error":"not_store_device"}"""))
        failure { device.stop("pid") }
        assertEquals("PASS1", passes.kept())
    }

    @Test fun anotherAccountDoesNotInheritTheLinkedDevices() = runBlocking {
        server.enqueue(reply(200, signedIn))
        device.signIn(idToken = "T", nonce = "N")
        linked.add(LinkedDevice("p1", "PC", "t"))
        server.enqueue(reply(200, signedIn))
        device.signIn(idToken = "T", nonce = "N2")
        assertEquals(1, linked.list().size)
        server.enqueue(reply(200, signedIn.replace("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")))
        device.signIn(idToken = "T", nonce = "N3")
        assertTrue(linked.list().isEmpty())
    }

    @Test fun idOnlySignInSendsTheAuthCodeOnly() = runBlocking {
        server.enqueue(reply(200, signedIn))
        val r = device.signInWithAuthCode("AUTH-CODE", deviceLabel = "Pixel")
        val b = server.takeRequest().json()
        assertEquals(setOf("provider", "authCode", "deviceLabel"), b.keys)
        assertEquals("AUTH-CODE", b["authCode"]!!.jsonPrimitive.content)
        assertEquals("PASS1", passes.kept())
        assertEquals("11111111-1111-4111-8111-111111111111", r.k)
    }

    @Test fun stopAllOthersIsASignInThatSendsStopOthersAndTheKeptPassAndClearsTheList() = runBlocking {
        account.set(Account("11111111-1111-4111-8111-111111111111", "m"))
        passes.set("PASS0")
        linked.add(LinkedDevice("p1", "PC", "2026-11-20T00:00:00Z"))
        server.enqueue(reply(200, signedIn))
        device.signIn(idToken = "T", nonce = "N", stopOthers = true)
        val req = server.takeRequest()
        assertEquals("/auth/v1/signin", req.url.encodedPath)
        assertNull("no pass authenticates a stop (SEC-058)", req.headers["Authorization"])
        assertEquals("true", req.json()["stopOthers"]!!.jsonPrimitive.content)
        assertEquals("PASS0", req.json()["replaces"]!!.jsonPrimitive.content)
        assertEquals("PASS1", passes.kept())
        assertTrue("same K, but every other login is stopped", linked.list().isEmpty())
    }

    @Test fun storeDeviceAuthorizedRequestKeepsARenewal() = runBlocking {
        storePass()
        server.enqueue(reply(200, "{}", "Login-Billing-Pass" to "PASS2"))
        val r = device.authorizedRequest(server.url("/api/me").toString())
        assertEquals(200, r.status)
        assertEquals("Bearer PASS1", server.takeRequest().headers["Authorization"])
        assertEquals("PASS2", passes.kept())
    }

    @Test fun passHeaderOnlyForTheBaseOrigin() {
        storePass()
        assertEquals("Bearer PASS1", device.passHeader(server.url("/api/items").toString()))
        assertNull(device.passHeader("https://evil.example/api/items"))
        passes.delete()
        assertNull(device.passHeader(server.url("/api/items").toString()))
    }

    @Test fun noteResponseKeepsARenewalDropsADeadPassAndIgnoresForeignOrStaleAnswers() {
        val base = server.url("/api/items").toString()
        storePass()
        device.noteResponse("https://evil.example/x", 200, { if (it == "Login-Billing-Pass") "EVIL" else null })
        assertEquals("PASS1", passes.kept())
        device.noteResponse(base, 200, { if (it == "Login-Billing-Pass") "PASS2" else null }, sent = "Bearer PASS1")
        assertEquals("PASS2", passes.kept())
        device.noteResponse(base, 200, { if (it == "Login-Billing-Pass") "STALE" else null }, sent = "Bearer PASS1")
        assertEquals("PASS2", passes.kept())
        device.noteResponse("https://evil.example/x", 401, { null }, "pass_refused")
        assertEquals("PASS2", passes.kept())
        device.noteResponse(base, 401, { null }, "pass_refused", sent = "Bearer PASS2")
        assertNull(passes.kept())
    }

    @Test fun signInWithoutOptionalFieldsOmitsThem() = runBlocking {
        server.enqueue(reply(200, signedIn))
        device.signIn(idToken = "T", nonce = "N")
        assertEquals(setOf("provider", "idToken", "nonce"), server.takeRequest().json().keys)
    }

    @Test fun signInErrorKeepsNoPass() = runBlocking {
        server.enqueue(reply(401, """{"error":"signin_invalid"}"""))
        assertEquals("signin_invalid", failure { device.signIn(idToken = "T", nonce = "N") }.code)
        assertNull(passes.kept())
    }

    @Test fun attachReceiptsReplacesThePass() = runBlocking {
        storePass()
        server.enqueue(reply(200, """{"pass":"PASS2","entitlements":[$entitlement],"credited":[]}"""))
        val r = device.attachReceipts(listOf(Receipt("google", productId = "pro", purchaseToken = "TOK")))
        val req = server.takeRequest()
        assertEquals("/auth/v1/receipt", req.url.encodedPath)
        assertEquals("Bearer PASS1", req.headers["Authorization"])
        assertEquals("pro", req.json()["receipts"]!!.jsonArray[0].jsonObject["productId"]!!.jsonPrimitive.content)
        assertEquals("PASS2", passes.kept())
        assertEquals(1, r.entitlements.size)
    }

    @Test fun callsWithoutAPassFailBeforeSending() = runBlocking {
        assertEquals("pass_invalid", failure { device.attachReceipts(emptyList()) }.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun approveByQrConfirmedRecordsTheIssuedDevice() = runBlocking {
        storePass()
        server.enqueue(reply(200, """{"slotId":"$SLOT","deviceLabel":"Linux PC","checkNumber":"42"}""", "Login-Billing-Pass" to "PASS-RENEWED"))
        server.enqueue(reply(200, """{"issuedPassId":"PID-9"}"""))
        var shown: Pair<String, String>? = null
        val id = device.approve("lbq1:$SLOT") { label, number -> shown = label to number; true }
        assertEquals("PID-9", id)
        assertEquals("Linux PC" to "42", shown)
        val approve = server.takeRequest()
        assertEquals("/auth/v1/handoff/approve", approve.url.encodedPath)
        assertEquals("Bearer PASS1", approve.headers["Authorization"])
        assertEquals(setOf("slotId"), approve.json().keys)
        val confirm = server.takeRequest()
        assertEquals("/auth/v1/handoff/confirm", confirm.url.encodedPath)
        assertEquals("Bearer PASS-RENEWED", confirm.headers["Authorization"])
        assertEquals(SLOT, confirm.json()["slotId"]!!.jsonPrimitive.content)
        assertEquals(listOf(LinkedDevice("PID-9", "Linux PC", "2026-11-20T00:00:00Z")), linked.list())
    }

    @Test fun approveByShortCodeSendsTheNormalizedCode() = runBlocking {
        storePass()
        server.enqueue(reply(200, """{"slotId":"$SLOT","deviceLabel":"Mac","checkNumber":"07"}"""))
        server.enqueue(reply(200, """{"issuedPassId":"PID-1"}"""))
        device.approve(" abcd-2345 ") { _, _ -> true }
        assertEquals("ABCD2345", server.takeRequest().json()["shortCode"]!!.jsonPrimitive.content)
    }

    @Test fun approveDeclinedConfirmsNothing() = runBlocking {
        storePass()
        server.enqueue(reply(200, """{"slotId":"$SLOT","deviceLabel":"Linux PC","checkNumber":"42"}"""))
        assertNull(device.approve("lbq1:$SLOT") { _, _ -> false })
        assertEquals(1, server.requestCount)
        assertTrue(linked.list().isEmpty())
    }

    @Test fun approveErrorsPassThroughAndBadInputIsNotSent() = runBlocking {
        storePass()
        server.enqueue(reply(402, """{"error":"no_entitlement"}"""))
        assertEquals("no_entitlement", failure { device.approve("lbq1:$SLOT") { _, _ -> true } }.code)
        assertEquals("bad_request", failure { device.approve("not a code!") { _, _ -> true } }.code)
        assertEquals(1, server.requestCount)
    }

    @Test fun stopRefusesAndForgetsTheDevice() = runBlocking {
        storePass()
        linked.add(LinkedDevice("PID-9", "Linux PC", "t"))
        server.enqueue(reply(200, """{"ok":true}"""))
        device.stop("PID-9")
        val req = server.takeRequest()
        assertEquals("/auth/v1/refuse", req.url.encodedPath)
        assertEquals("PID-9", req.json()["passId"]!!.jsonPrimitive.content)
        assertTrue(linked.list().isEmpty())
    }

    @Test fun stopFailureKeepsTheDeviceInTheList() = runBlocking {
        storePass()
        linked.add(LinkedDevice("PID-9", "Linux PC", "t"))
        server.enqueue(reply(400, """{"error":"bad_request"}"""))
        failure { device.stop("PID-9") }
        assertEquals(1, linked.list().size)
    }

    @Test fun signOutClearsEverythingOnceTheServerAnswered() = runBlocking {
        server.enqueue(reply(200, signedIn))
        device.signIn(idToken = "T", nonce = "N")
        server.takeRequest()
        linked.add(LinkedDevice("p1", "PC", "t"))
        server.enqueue(reply(200, """{"ok":true}"""))
        device.signOut()
        assertTrue(device.entitlements.isEmpty())
        assertEquals("/auth/v1/signout", server.takeRequest().url.encodedPath)
        assertNull(passes.kept())
        assertNull(account.get())
        assertNull(device.purchaseMark)
        assertTrue(linked.list().isEmpty())
    }

    @Test fun signOutWithoutAPassStillClearsTheLeftovers() = runBlocking {
        account.set(Account("k", "m"))
        linked.add(LinkedDevice("p1", "PC", "t"))
        device.signOut()
        assertNull(account.get())
        assertTrue(linked.list().isEmpty())
        assertEquals(0, server.requestCount)
    }

    @Test fun signOutOfADeadPassStillClears() = runBlocking {
        storePass()
        server.enqueue(reply(401, """{"error":"pass_expired"}"""))
        device.signOut()
        assertNull(passes.kept())
    }

    @Test fun signOutFailureKeepsThePassForARetry() = runBlocking {
        storePass()
        server.enqueue(reply(500, """{"error":"internal"}"""))
        account.set(Account("k", "m"))
        linked.add(LinkedDevice("p1", "PC", "t"))
        failure { device.signOut() }
        assertEquals("PASS1", passes.kept())
        assertEquals(Account("k", "m"), account.get())
        assertEquals(1, linked.list().size)
    }
}
