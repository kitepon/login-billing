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
    private val device = StoreDevice(wire, passes, linked, Clock.fixed(Instant.parse("2026-11-20T00:00:00Z"), ZoneOffset.UTC))
    private val entitlement = """{"productId":"pro","kind":"subscription","store":"google","expiresAt":"2026-12-01T00:00:00Z"}"""
    private val signedIn = """{"pass":"PASS1","k":"11111111-1111-4111-8111-111111111111","purchaseMark":"11111111-1111-4111-8111-111111111111","entitlements":[$entitlement],"credited":[{"purchaseId":"google:o1","productId":"coins","quantity":3}]}"""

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
        assertEquals("PASS1", passes.get())
        assertEquals(r.entitlements, device.entitlements)
    }

    @Test fun idOnlySignInSendsTheAuthCodeOnly() = runBlocking {
        server.enqueue(reply(200, signedIn))
        val r = device.signInWithAuthCode("AUTH-CODE", deviceLabel = "Pixel")
        val b = server.takeRequest().json()
        assertEquals(setOf("provider", "authCode", "deviceLabel"), b.keys)
        assertEquals("AUTH-CODE", b["authCode"]!!.jsonPrimitive.content)
        assertEquals("PASS1", passes.get())
        assertEquals("11111111-1111-4111-8111-111111111111", r.k)
    }

    @Test fun stopAllOthersKeepsTheReissuedPassAndClearsTheList() = runBlocking {
        passes.set("PASS1")
        linked.add(LinkedDevice("p1", "PC", "2026-11-20T00:00:00Z"))
        server.enqueue(reply(200, """{"ok":true,"pass":"PASS2"}"""))
        device.stopAllOthers()
        val req = server.takeRequest()
        assertEquals("/auth/v1/stop-all-others", req.url.encodedPath)
        assertEquals("Bearer PASS1", req.headers["Authorization"])
        assertEquals("PASS2", passes.get())
        assertTrue(linked.list().isEmpty())
    }

    @Test fun signInWithoutOptionalFieldsOmitsThem() = runBlocking {
        server.enqueue(reply(200, signedIn))
        device.signIn(idToken = "T", nonce = null)
        assertEquals(setOf("provider", "idToken"), server.takeRequest().json().keys)
    }

    @Test fun signInErrorKeepsNoPass() = runBlocking {
        server.enqueue(reply(401, """{"error":"signin_invalid"}"""))
        assertEquals("signin_invalid", failure { device.signIn(idToken = "T", nonce = "N") }.code)
        assertNull(passes.get())
    }

    @Test fun attachReceiptsReplacesThePass() = runBlocking {
        passes.set("PASS1")
        server.enqueue(reply(200, """{"pass":"PASS2","entitlements":[$entitlement],"credited":[]}"""))
        val r = device.attachReceipts(listOf(Receipt("google", productId = "pro", purchaseToken = "TOK")))
        val req = server.takeRequest()
        assertEquals("/auth/v1/receipt", req.url.encodedPath)
        assertEquals("Bearer PASS1", req.headers["Authorization"])
        assertEquals("pro", req.json()["receipts"]!!.jsonArray[0].jsonObject["productId"]!!.jsonPrimitive.content)
        assertEquals("PASS2", passes.get())
        assertEquals(1, r.entitlements.size)
    }

    @Test fun callsWithoutAPassFailBeforeSending() = runBlocking {
        assertEquals("pass_invalid", failure { device.attachReceipts(emptyList()) }.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun approveByQrConfirmedRecordsTheIssuedDevice() = runBlocking {
        passes.set("PASS1")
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
        passes.set("PASS1")
        server.enqueue(reply(200, """{"slotId":"$SLOT","deviceLabel":"Mac","checkNumber":"07"}"""))
        server.enqueue(reply(200, """{"issuedPassId":"PID-1"}"""))
        device.approve(" abcd-2345 ") { _, _ -> true }
        assertEquals("ABCD2345", server.takeRequest().json()["shortCode"]!!.jsonPrimitive.content)
    }

    @Test fun approveDeclinedConfirmsNothing() = runBlocking {
        passes.set("PASS1")
        server.enqueue(reply(200, """{"slotId":"$SLOT","deviceLabel":"Linux PC","checkNumber":"42"}"""))
        assertNull(device.approve("lbq1:$SLOT") { _, _ -> false })
        assertEquals(1, server.requestCount)
        assertTrue(linked.list().isEmpty())
    }

    @Test fun approveErrorsPassThroughAndBadInputIsNotSent() = runBlocking {
        passes.set("PASS1")
        server.enqueue(reply(402, """{"error":"no_entitlement"}"""))
        assertEquals("no_entitlement", failure { device.approve("lbq1:$SLOT") { _, _ -> true } }.code)
        assertEquals("bad_request", failure { device.approve("not a code!") { _, _ -> true } }.code)
        assertEquals(1, server.requestCount)
    }

    @Test fun stopRefusesAndForgetsTheDevice() = runBlocking {
        passes.set("PASS1")
        linked.add(LinkedDevice("PID-9", "Linux PC", "t"))
        server.enqueue(reply(200, """{"ok":true}"""))
        device.stop("PID-9")
        val req = server.takeRequest()
        assertEquals("/auth/v1/refuse", req.url.encodedPath)
        assertEquals("PID-9", req.json()["passId"]!!.jsonPrimitive.content)
        assertTrue(linked.list().isEmpty())
    }

    @Test fun stopFailureKeepsTheDeviceInTheList() = runBlocking {
        passes.set("PASS1")
        linked.add(LinkedDevice("PID-9", "Linux PC", "t"))
        server.enqueue(reply(400, """{"error":"bad_request"}"""))
        failure { device.stop("PID-9") }
        assertEquals(1, linked.list().size)
    }

    @Test fun signOutDropsThePassOnceTheServerAnswered() = runBlocking {
        server.enqueue(reply(200, signedIn))
        device.signIn(idToken = "T", nonce = null)
        server.takeRequest()
        server.enqueue(reply(200, """{"ok":true}"""))
        device.signOut()
        assertTrue(device.entitlements.isEmpty())
        assertEquals("/auth/v1/signout", server.takeRequest().url.encodedPath)
        assertNull(passes.get())
    }

    @Test fun signOutOfADeadPassStillClears() = runBlocking {
        passes.set("PASS1")
        server.enqueue(reply(401, """{"error":"pass_expired"}"""))
        device.signOut()
        assertNull(passes.get())
    }

    @Test fun signOutFailureKeepsThePassForARetry() = runBlocking {
        passes.set("PASS1")
        server.enqueue(reply(500, """{"error":"internal"}"""))
        failure { device.signOut() }
        assertEquals("PASS1", passes.get())
    }
}
