package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.util.Base64
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Clock
import java.time.Instant
import java.time.ZoneId

/**
 * r39b: the Kotlin TeamClient against the REAL team server (js/e2e/team-server.mjs: createTeams on MemoryTeamStore, keyWindow, a test JWKS for the provider path),
 * launched by each test. Skipped when node or js/dist is missing (a machine that has built the JS part runs it: \`cd js && npm run build\`; set LB_NODE for a node that is not on the PATH).
 */
class TeamServerE2ETest {
    private val appId = "dev.example.app"
    private val password = "correct horse battery"
    private var proc: Process? = null
    private lateinit var base: String
    private lateinit var keyholeOrigin: String
    private val http = HttpClient.newHttpClient()
    private val clock = SkewClock()

    private class SkewClock : Clock() {
        @Volatile var offset = 0L
        override fun getZone(): ZoneId = ZoneId.of("UTC")
        override fun withZone(zone: ZoneId?): Clock = this
        override fun instant(): Instant = Instant.now().plusMillis(offset)
    }

    private fun root(): File { var d: File? = File("").absoluteFile; while (d != null && !File(d, "js/e2e/team-server.mjs").exists()) d = d.parentFile; return d!! }

    @Before fun start() {
        val node = System.getenv("LB_NODE") ?: "node"
        assumeTrue("node is needed", try { ProcessBuilder(node, "-v").redirectErrorStream(true).start().waitFor() == 0 } catch (_: Exception) { false })
        assumeTrue("js/dist is not built", File(root(), "js/dist/server/index.js").exists())
        val p = ProcessBuilder(node, File(root(), "js/e2e/team-server.mjs").path).redirectError(ProcessBuilder.Redirect.INHERIT).start()
        proc = p
        val line = p.inputStream.bufferedReader().readLine() ?: error("the test server did not start")
        val fixture = Json.parseToJsonElement(line).jsonObject
        base = fixture["origin"]!!.jsonPrimitive.content
        keyholeOrigin = fixture["keyholeOrigin"]!!.jsonPrimitive.content
    }

    @After fun stop() { proc?.let { it.outputStream.close(); it.destroy(); it.waitFor() } }

    // ---- the test server's own routes (never the product's)

    private fun rawPost(path: String, body: String): Pair<Int, JsonObject> {
        val r = http.send(HttpRequest.newBuilder(URI(base + path)).POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString())
        return r.statusCode() to (Json.parseToJsonElement(r.body()) as JsonObject)
    }
    private fun obj(vararg kv: Pair<String, String>) = buildJsonObject { kv.forEach { (k, v) -> put(k, v) } }.toString()
    private fun token(sub: String, nonce: String, provider: String = "google") = rawPost("/test/token", obj("provider" to provider, "sub" to sub, "nonce" to nonce)).second["token"]!!.jsonPrimitive.content
    private fun advance(ms: Long) { rawPost("/test/clock", """{"advanceMs":$ms}"""); clock.offset += ms }
    private fun count(prefix: String) = http.send(HttpRequest.newBuilder(URI("$base/test/count?prefix=$prefix")).build(), HttpResponse.BodyHandlers.ofString()).body().let { (Json.parseToJsonElement(it) as JsonObject)["n"]!!.jsonPrimitive.content.toInt() }
    private fun unsignedQr(team: String, secret: String) = rawPost("/p/team/qr", obj("team" to team, "invite" to secret))

    private class Device(val client: TeamClient, val keys: MemoryTeamKeys)
    private fun device() = MemoryTeamKeys().let { k -> Device(TeamClient(base, appId, k, WireClient("$base/p/"), clock), k) }
    private fun google(sub: String) = TeamProof.Provider("google") { nonce -> token(sub, nonce) }
    private fun linkOf(team: String, q: String) = "https://login-billing.kitepon.dev/join/$appId#lbt1:$team.$q"
    private fun code(block: suspend () -> Unit): String = try { runBlocking { block() }; "none" } catch (e: LoginBillingException) { e.code }

    /** A paid team with the representative and one invite URL. */
    private fun paidTeam(): Triple<Device, String, TeamInvite> = runBlocking {
        val alice = device()
        val team = alice.client.create("Alice", TeamProof.Password(password)).team
        val inv = alice.client.invite(team)
        assertTrue(alice.client.writeUntilIfDue(team, clock.millis() + 31 * 86_400_000L))
        Triple(alice, team, inv)
    }
    private fun qrLink(team: String, inv: TeamInvite): String { val (s, b) = unsignedQr(team, inv.secret); assertEquals(b.toString(), 200, s); return linkOf(team, b["q"]!!.jsonPrimitive.content) }

    @Test fun existingChildrenRecoverAfterAReadOnlyProviderSignIn() = runBlocking {
        val driver = System.getenv("LB_TEST_DOTNET_TRANSPORT")
        if (driver == null) {
            recoverAndReplace(WireClient("$base/p/"))
            return@runBlocking
        }

        val dotnet = ProcessBuilder("dotnet", driver, keyholeOrigin).redirectError(ProcessBuilder.Redirect.INHERIT).start()
        try {
            val input = dotnet.outputStream.bufferedWriter()
            val output = dotnet.inputStream.bufferedReader()
            val paths = mutableListOf<String>()
            val transport = WireTransport { url, method, body, headers ->
                if (URI(url).path == "/p/keys/recover") {
                    val fields = Json.parseToJsonElement(body!!.toString(Charsets.UTF_8)).jsonObject.keys
                    assertTrue(fields == setOf("entry", "parent") || fields == setOf("entry", "parents"))
                }
                val request = buildJsonObject {
                    put("Url", url)
                    put("Method", method)
                    put("Body", body?.let { Base64.getEncoder().encodeToString(it) })
                    put("KeyHeader", headers[KEYHOLE_HEADER])
                }
                input.write(request.toString())
                input.newLine()
                input.flush()
                val result = Json.parseToJsonElement(output.readLine() ?: error("managed transport ended")).jsonObject
                val status = result["Status"]!!.jsonPrimitive.content.toInt()
                val error = result["Error"]?.jsonPrimitive?.contentOrNull
                if (error != null) throw LoginBillingException(error, status)
                paths.add(URI(url).path)
                WireClient.HttpResult(status, result["Body"]!!.jsonPrimitive.content)
            }
            val wire = WireClient("$keyholeOrigin/p/", transport)
            recoverAndReplace(wire)
            for (route in listOf("start", "me", "accept", "admit", "recovery", "recover", "leave")) {
                assertTrue("missing session route: $route", "/p/keys/$route" in paths)
            }
            assertEquals("bad_response", code {
                wire.request("$keyholeOrigin/p/redirect", "POST", "{}", mapOf(KEYHOLE_HEADER to "fixture"))
            })
        } finally {
            dotnet.outputStream.close()
            dotnet.destroy()
            dotnet.waitFor()
        }
    }

    private suspend fun recoverAndReplace(wire: WireClient) {
        for (provider in listOf("google", "apple")) {
            val oldKeys = MemoryDeviceKeys(storeCapable = true)
            val old = KeyholeClient(keyholeOrigin, appId, oldKeys, wire)
            val oldKey = oldKeys.keyFor(provider, "same")
            val entry = old.start().entry
            val legacyKeys = MemoryDeviceKeys(storeCapable = true)
            val legacy = KeyholeClient(keyholeOrigin, appId, legacyKeys, wire)
            if (provider == "google") {
                val legacyPub = legacyKeys.keyFor(provider, "same").pub()
                assertEquals(200, rawPost("/test/legacy", obj("entry" to entry, "key" to legacyPub)).first)
                assertEquals("parent", legacy.me().role)
            }
            val childKeys = MemoryDeviceKeys(storeCapable = true)
            val child = KeyholeClient(keyholeOrigin, appId, childKeys, wire)
            val childKey = childKeys.keyFor(provider, "same")
            child.sendAdd(Keyholes.signAdd(appId, oldKey, childKey.pub(), "child", clock.millis()))

            val keySet = rawPost("/test/jwks", "{}").second["keys"]!!.jsonArray.map {
                val j = it.jsonObject
                Jwk(j["kid"]!!.jsonPrimitive.content, j["n"]!!.jsonPrimitive.content, j["e"]!!.jsonPrimitive.content)
            }
            var subject = "other"
            var cancel = false
            var during: (() -> Unit)? = null
            val issue: suspend (String) -> String = { nonce ->
                if (cancel) throw LoginBillingException("signin_cancelled")
                during?.invoke()
                token(subject, nonce, provider)
            }
            val cfg = LocalConfig(listOf("g-aud", "a-aud"), appleWeb = AppleWeb("a-aud", "https://example.test/return"))
            val store = MemoryPassStore()
            val form = LocalForm(cfg, GoogleTokenSource(issue), AppleTokenSource(issue), store, JwksFetcher { keySet }, clock = clock, keyholes = LocalKeyholes(appId, childKeys))

            assertEquals("other_account", code { form.recoverParent(provider, child) })
            cancel = true
            assertEquals("signin_cancelled", code { form.recoverParent(provider, child) })
            cancel = false
            assertEquals("child", child.me().role)
            assertEquals(null, store.get())
            assertEquals(childKey.pub(), childKeys.current()?.pub())

            subject = "same"
            during = { form.signOutLocal() } // SEC-293: overtaken during the sheet: no recovery, nothing kept
            assertEquals("request_gone", code { form.recoverParent(provider, child) })
            during = null
            assertEquals("child", child.me().role)
            assertEquals(null, store.get())
            val recovered = form.recoverParent(provider, child)
            assertEquals(entry, recovered.entry)
            assertEquals("parent", recovered.role)
            assertEquals("not_signed_in", code { old.me() })
            if (provider == "google") assertEquals("not_signed_in", code { legacy.me() })
            // 1.71: the checked sign-in is kept; already parent with that account kept needs no sheet (cancel would fail it)
            assertEquals(Keyholes.account(provider, "same"), form.keptSignIn()?.account)
            cancel = true
            assertEquals("parent", form.recoverParent(provider, child).role)
            cancel = false
            // 1.71: a device promoted before this repair (server shows parent, no sign-in kept) keeps it from the fresh check
            form.signOutLocal()
            assertEquals("parent", form.recoverParent(provider, child).role)
            assertEquals(Keyholes.account(provider, "same"), form.keptSignIn()?.account)
            form.signOutLocal()

            val newKeys = MemoryDeviceKeys(storeCapable = true)
            val replacement = KeyholeClient(keyholeOrigin, appId, newKeys, wire)
            val target = newKeys.keyFor(provider, "same")
            val address = AddressSource { listOf(java.net.InetAddress.getByName("192.168.1.3")) }
            val wanting = LocalForm(cfg, GoogleTokenSource(issue), AppleTokenSource(issue), MemoryPassStore(), JwksFetcher { keySet }, addresses = address, clock = clock, keyholes = LocalKeyholes(appId, newKeys))
            val spare = MemoryDeviceKeys(storeCapable = true)
            val late = LocalForm(cfg, GoogleTokenSource(issue), AppleTokenSource(issue), MemoryPassStore(), JwksFetcher { keySet }, addresses = address, clock = clock, keyholes = LocalKeyholes(appId, spare))
            during = { late.signOutLocal() } // SEC-293: the overtaken request switches no key
            assertEquals("request_gone", code { late.makeRequest(provider) })
            during = null
            assertEquals(null, spare.current())
            val request = wanting.makeRequest(provider)
            val join = request.boundCode()
            assertEquals(null, request.code)
            val fields = parseCode(join)
            var asked = false
            for ((key, role) in listOf(target.pub() to "parent", childKey.pub() to "child")) {
                val altered = makeCode(appId, fields.qr.id, fields.qr.key, fields.qr.addresses, fields.qr.port, fields.token, key, role, appId)!!
                assertEquals("other_request", code { form.answerReplacementCode(altered) { asked = true; true } })
            }
            assertFalse(asked)
            val link = form.answerReplacementCode(join) { it == "child" }!!
            val add = wanting.take(link).add!!
            assertEquals(Keyholes.account(provider, "same"), wanting.keptSignIn()?.account) // 1.71: the none reply that joined keeps the sign-in
            assertEquals(childKey.pub(), add.signer)
            assertEquals(entry, replacement.sendAdd(add).entry)
            assertTrue(replacement.leave())

            val browserKeys = MemoryDeviceKeys(storeCapable = true)
            val browserKey = browserKeys.keyFor(provider, "same")
            val browser = KeyholeClient(keyholeOrigin, appId, browserKeys, wire)
            val id = Binding.b64u(randomBytes(16))
            val now = clock.millis()
            val exp = now + 60_000
            val consent = AdmitConsent(id, exp, browserKey.sign("lbk1/admit-consent/$appId/${browserKey.pub()}/$id/$exp"))
            child.admit(Keyholes.signAdd(appId, childKey, browserKey.pub(), "child", now), consent)
            assertEquals(KeyholeEntry(entry, "child"), browser.me())
        }
    }

    @Test fun aGoogleMemberReplacesItsDeviceWithoutALiveInvite() = runBlocking {
        val old = device().client
        val proof = google("same-account")
        val joined = old.create("Alice", proof)
        val invite = old.invite(joined.team)
        old.revokeInvite(joined.team, invite.id)
        assertTrue(old.listInvites(joined.team).isEmpty())

        val fresh = device().client
        val recovered = fresh.recoverSponsored(joined.team, "Alice", proof,
            authorize = { key -> old.authorizeReplacement(joined.team, key) }, removeOthers = true)
        assertEquals(joined.entry, recovered.entry)
        assertEquals("representative", fresh.me(joined.team).role)
        assertEquals(joined.entry, old.me(joined.team).entry)
        advance(73 * 3_600_000L)
        assertEquals("not_signed_in", code { old.me(joined.team) })
        assertEquals(joined.entry, fresh.me(joined.team).entry)
    }

    @Test fun aSelfOnlyDeviceAddLinkRecoversAndNeverJoins() = runBlocking {
        val old = device().client
        val proof = google("same-account")
        val joined = old.create("Alice", proof)
        val link = "https://app.example.com/add#lbs1:${joined.team}.${old.authorizeReplacement(joined.team)}"
        val fresh = device().client
        assertEquals("qr_invalid", code { fresh.join(link, "Alice", proof) })
        assertEquals(joined.entry, fresh.recover(link, "Alice", proof).entry)
        assertEquals(joined.entry, fresh.me(joined.team).entry)
        assertEquals("replacement_invalid", code { device().client.recover(link, "Alice", proof) })
    }

    @Test fun createInviteAndQrThenJoinByTheQrAndByTheSamePhoneLink() = runBlocking {
        val alice = device()
        val created = alice.client.create("Alice", TeamProof.Password(password))
        val team = created.team
        assertEquals("representative", created.role)
        assertFalse(alice.client.me(team).writable)
        val inv = alice.client.invite(team)
        assertEquals("no QR while unpaid", "team_not_paid", unsignedQr(team, inv.secret).second["error"]!!.jsonPrimitive.content)
        assertTrue(alice.client.writeUntilIfDue(team, clock.millis() + 31 * 86_400_000L))
        val me = alice.client.me(team)
        assertTrue(me.writable); assertTrue(me.until != null); assertTrue(alice.client.verifyUntil(team, me))
        // by the QR: a password; by the same-phone link (the same text, made from another q): a provider token
        val bob = device()
        assertEquals("member", bob.client.join(qrLink(team, inv), "Bob", TeamProof.Password("another long password")).role)
        val carol = device()
        assertEquals("member", carol.client.join(qrLink(team, inv), "Carol", google("sub-carol")).role)
        assertEquals("member", bob.client.me(team).role)
        assertEquals(1, alice.client.listInvites(team).size) // alice's one invite; the members made none
        // refused joins: the same name, a QR past its 10 minutes, an unknown invite
        assertEquals("name_taken", code { device().client.join(qrLink(team, inv), "bob", TeamProof.Password("another long password")) })
        val old = qrLink(team, inv)
        advance(601_000)
        assertEquals("qr_expired", code { device().client.join(old, "Dave", TeamProof.Password("another long password")) })
    }

    @Test fun recoverByPasswordAndByProviderTokenAndAWrongProofIsRefused() = runBlocking {
        val (alice, team, inv) = paidTeam()
        val bob = device(); bob.client.join(qrLink(team, inv), "Bob", TeamProof.Password("another long password"))
        val carol = device(); carol.client.join(qrLink(team, inv), "Carol", google("sub-carol"))
        val bob2 = device()
        assertEquals(team, bob2.client.recover(qrLink(team, inv), "Bob", TeamProof.Password("another long password")).team)
        assertEquals("member", bob2.client.me(team).role)
        val carol2 = device()
        carol2.client.recover(qrLink(team, inv), "Carol", google("sub-carol"))
        assertEquals("member", carol2.client.me(team).role)
        assertEquals("recover_failed", code { device().client.recover(qrLink(team, inv), "Bob", TeamProof.Password("wrong password!!")) })
        assertEquals("recover_failed", code { device().client.recover(qrLink(team, inv), "Carol", google("another-sub")) })
        assertEquals("recover_failed", code { device().client.recover(qrLink(team, inv), "Nobody", TeamProof.Password("another long password")) })
        assertEquals("representative", alice.client.me(team).role)
    }

    @Test fun cancelRecoveryByTheOlderKeyRemovesTheRecoveredDevice() = runBlocking {
        val (alice, team, inv) = paidTeam()
        val bob = device(); bob.client.join(qrLink(team, inv), "Bob", TeamProof.Password("another long password"))
        // a thief who knows the password recovers on a new device; the older device cancels, the recovered one cannot
        val thief = device()
        thief.client.recover(qrLink(team, inv), "Bob", TeamProof.Password("another long password"))
        assertEquals("member", thief.client.me(team).role)
        assertEquals("not_allowed", code { thief.client.cancelRecovery(team, TeamProof.Password("a thief's password")) })
        bob.client.cancelRecovery(team, TeamProof.Password("a new long password"))
        assertEquals("not_signed_in", code { thief.client.me(team) })
        assertEquals("member", bob.client.me(team).role)
        // the new password is the one that recovers now; the old one does not
        assertEquals("recover_failed", code { device().client.recover(qrLink(team, inv), "Bob", TeamProof.Password("another long password")) })
        assertEquals("member", device().also { it.client.recover(qrLink(team, inv), "Bob", TeamProof.Password("a new long password")) }.client.me(team).role)
        // rekey from the older device keeps working too
        bob.client.rekey(team, TeamProof.Password("yet another long one"))
        assertEquals("recover_failed", code { device().client.recover(qrLink(team, inv), "Bob", TeamProof.Password("a new long password")) })
        assertEquals("representative", alice.client.me(team).role)
    }

    @Test fun recoverWithRemoveOthersHoldsTheLostDeviceForTheHoldAndThenRemovesItUnlessCancelled() = runBlocking {
        val (_, team, inv) = paidTeam()
        val lost = device(); lost.client.join(qrLink(team, inv), "Bob", TeamProof.Password("another long password"))
        val fresh = device()
        fresh.client.recover(qrLink(team, inv), "Bob", TeamProof.Password("another long password"), removeOthers = true)
        assertEquals("member", fresh.client.me(team).role)
        assertEquals("the lost device is still in during the hold", "member", lost.client.me(team).role)
        advance(71 * 3_600_000L)
        assertEquals("member", lost.client.me(team).role)
        advance(2 * 3_600_000L) // 73 hours after the recovery
        assertEquals("the hold has passed: the lost device is out", "not_signed_in", code { lost.client.me(team) })
        assertEquals("the device that asked stays", "member", fresh.client.me(team).role)
        // a recovery with removeOthers that the older device cancels first: nothing is removed, the recovered key goes
        val lost2 = device(); lost2.client.join(qrLink(team, inv), "Carol", TeamProof.Password("a third long password"))
        val thief = device()
        thief.client.recover(qrLink(team, inv), "Carol", TeamProof.Password("a third long password"), removeOthers = true)
        lost2.client.cancelRecovery(team, TeamProof.Password("a new long password"))
        advance(80 * 3_600_000L)
        assertEquals("the older device kept its place", "member", lost2.client.me(team).role)
        assertEquals("the recovered key was removed by the cancel", "not_signed_in", code { thief.client.me(team) })
    }

    private fun ownRoute(header: String?, body: String = "{}"): Pair<Int, JsonObject> {
        val b = HttpRequest.newBuilder(URI("$base/p/own")).POST(HttpRequest.BodyPublishers.ofString(body))
        header?.let { b.header(KEYHOLE_HEADER, it) }
        val r = http.send(b.build(), HttpResponse.BodyHandlers.ofString())
        return r.statusCode() to (Json.parseToJsonElement(r.body()) as JsonObject)
    }

    @Test fun aProductRouteSignedWithHeaderIsCheckedByTeamsVerifyAndATimeOffIsCorrectedByUseServerTime() = runBlocking {
        val (alice, team, inv) = paidTeam()
        val bob = device(); bob.client.join(qrLink(team, inv), "Bob", TeamProof.Password("another long password"))
        val (s, v) = ownRoute(alice.client.header(team, "POST", "$base/p/own", "{}".toByteArray()))
        assertEquals(v.toString(), 200, s)
        assertEquals(team, v["team"]!!.jsonPrimitive.content); assertEquals("representative", v["role"]!!.jsonPrimitive.content)
        assertEquals("member", ownRoute(bob.client.header(team, "POST", "$base/p/own", "{}".toByteArray())).second["role"]!!.jsonPrimitive.content)
        assertEquals("another origin", null, alice.client.header(team, "POST", "https://elsewhere.example/p/own"))
        assertEquals("no key of that team", null, alice.client.header("ZZZZZZZZZZZZZZZZZZZZZZ", "POST", "$base/p/own"))
        // the server's clock moves an hour: the header is time_off with the server's now; after useServerTime the next header is taken
        rawPost("/test/clock", """{"advanceMs":3600000}""")
        val (s2, e) = ownRoute(alice.client.header(team, "POST", "$base/p/own", "{}".toByteArray()))
        assertEquals(401, s2); assertEquals("time_off", e["error"]!!.jsonPrimitive.content)
        alice.client.useServerTime(e["now"]!!.jsonPrimitive.content.toLong())
        val (s3, again) = ownRoute(alice.client.header(team, "POST", "$base/p/own", "{}".toByteArray()))
        assertEquals(again.toString(), 200, s3)
        assertEquals(team, again["team"]!!.jsonPrimitive.content)
    }

    /** The converter's call on the switch day (12.9) through the test server: the team's members are pre-registered, unclaimed. */
    private fun migrate(team: String, vararg names: Pair<String, String>, days: Int = 30): Map<String, String> {
        val body = buildJsonObject { put("team", team); put("days", days); put("names", kotlinx.serialization.json.JsonArray(names.map { (n, r) -> kotlinx.serialization.json.JsonArray(listOf(kotlinx.serialization.json.JsonPrimitive(n), kotlinx.serialization.json.JsonPrimitive(r))) })) }.toString()
        val (s, b) = rawPost("/test/migrate", body)
        assertEquals(b.toString(), 200, s)
        return (b["members"] as kotlinx.serialization.json.JsonArray).associate { it.jsonObject["name"]!!.jsonPrimitive.content to it.jsonObject["member"]!!.jsonPrimitive.content }
    }
    private fun ticketOf(team: String, name: String): String = rawPost("/test/ticket", obj("team" to team, "name" to name)).second["ticket"]!!.jsonPrimitive.content

    @Test fun aMigratedMemberClaimsItsPlaceByPasswordAndByProviderTokenAndTheMigrationDateCounts() = runBlocking {
        val team = Keyholes.b64u(ByteArray(16) { 0x42 })
        val ids = migrate(team, "Alice" to "representative", "Bob" to "member", "Carol" to "member")
        val alice = device()
        val a = alice.client.claim(team, ticketOf(team, "Alice"), "Alice", TeamProof.Password(password))
        assertEquals(ids["Alice"], a.entry); assertEquals("representative", a.role)
        val me = alice.client.me(team)
        assertEquals("migration", me.until?.source); assertTrue(me.writable)
        assertTrue("the migration date is the operator's statement", alice.client.verifyUntil(team, me))
        assertEquals(setOf("Alice", "Bob", "Carol").size, me.members!!.size)
        assertEquals(listOf(false, false), me.members!!.filter { it.role != "representative" }.map { it.claimed })
        // by provider token
        val bob = device()
        assertEquals(ids["Bob"], bob.client.claim(team, ticketOf(team, "Bob"), "Bob", google("sub-bob")).entry)
        // the ticket is spent; a claimed member gets no new ticket; another member's ticket does not fit
        val spent = ticketOf(team, "Carol")
        device().client.claim(team, spent, "Carol", TeamProof.Password("a third long password"))
        assertEquals("ticket_invalid", code { device().client.claim(team, spent, "Carol", TeamProof.Password("a third long password")) })
        assertEquals("ticket_invalid", code { device().client.claim(team, Keyholes.b64u(ByteArray(16) { 0x07 }), "Alice", TeamProof.Password(password)) })
        assertEquals("a claimed member gets no new ticket", 409, rawPost("/test/ticket", obj("team" to team, "name" to "Alice")).first.let { if (it == 500) 409 else it })
        // the claimed member recovers by its password like any member
        val again = device()
        assertEquals(team, again.client.recover(qrLink(team, alice.client.invite(team).let { TeamInvite(it.id, team, it.secret) }), "Alice", TeamProof.Password(password)).team)
    }

    @Test fun theFixedInviteUrlJoinsAndRecoversWithoutAQrBecauseTheClientFetchesQ() = runBlocking {
        val (alice, team, inv) = paidTeam()
        val url = "https://app.example.com/join#lbi1:$team.${inv.secret}"
        val bob = device()
        assertEquals("member", bob.client.join(url, "Bob", TeamProof.Password("another long password")).role)
        val bob2 = device()
        assertEquals(team, bob2.client.recover(url, "Bob", TeamProof.Password("another long password")).team)
        assertEquals("member", bob2.client.me(team).role)
        assertEquals("an invite that was revoked", "invite_invalid", run {
            val gone = alice.client.invite(team); alice.client.revokeInvite(team, gone.id)
            code { device().client.join("https://app.example.com/join#lbi1:$team.${gone.secret}", "Carol", TeamProof.Password("a third long password")) }
        })
        assertEquals("a malformed invite", "invite_invalid", code { device().client.join("https://app.example.com/join#lbi1:nonsense", "Dave", TeamProof.Password("another long password")) })
        // the team's date passes: no QR is shown, so no join
        advance(40L * 86_400_000)
        assertEquals("team_not_paid", code { device().client.join(url, "Erin", TeamProof.Password("another long password")) })
    }

    @Test fun twoTeamsPaidByTwoSubscriptionsOfOneAccountWriteSeparateDatesAndAPurchaseWithoutTheTokenPaysNone() = runBlocking {
        val rep = device()
        val t1 = rep.client.create("Alice", TeamProof.Password(password)).team
        val t2 = rep.client.create("Alice", TeamProof.Password(password)).team
        assertNotEquals(rep.client.teamToken(t1), rep.client.teamToken(t2))
        // the one account holds one subscription per team, each carrying its team's token, and one bought without any token
        val bought = listOf(TeamPurchase(rep.client.teamToken(t1), true), TeamPurchase(null, true))
        assertTrue(rep.client.writeUntilIfDue(t1, bought)); assertFalse(rep.client.me(t1).until == null)
        assertFalse("a purchase without the token pays no team", rep.client.writeUntilIfDue(t2, bought))
        assertEquals(null, rep.client.me(t2).until)
        assertTrue(rep.client.writeUntilIfDue(t2, bought + TeamPurchase(rep.client.teamToken(t2), true)))
        assertTrue("the second team has its own date", rep.client.me(t2).until != null)
        // a cancelled (not auto-renewing) one writes nothing
        assertFalse(rep.client.writeUntilIfDue(t1, listOf(TeamPurchase(rep.client.teamToken(t1), false))))
    }

    @Test fun untilIsWrittenByTheRepresentativeAndRefusedFromAMember() = runBlocking {
        val (alice, team, inv) = paidTeam()
        val bob = device(); bob.client.join(qrLink(team, inv), "Bob", TeamProof.Password("another long password"))
        assertFalse("a member's device does not even try", bob.client.writeUntilIfDue(team, clock.millis() + 40 * 86_400_000L))
        // the server refuses a member's signed statement all the same
        val key = bob.keys.keyOf(team)!!
        val issued = clock.millis(); val until = issued + 40 * 86_400_000L
        val signer = key.pub()
        val s = key.sign(TeamCodec.untilText(appId, team, until, issued, signer))
        val caller = SignedCaller(base, appId, WireClient("$base/p/"), clock)
        val refused = try { caller.post("team/until", { buildJsonObject { put("until", until); put("issued", issued); put("signer", signer); put("s", s) } }, key); "none" } catch (e: LoginBillingException) { e.code }
        assertEquals("until_signer", refused)
        // a lower date from the representative changes nothing
        val before = alice.client.me(team).writableUntil!!
        assertFalse(alice.client.writeUntilIfDue(team, before - 86_400_000L))
        assertEquals(before, alice.client.me(team).writableUntil)
        assertTrue(alice.client.writeUntilIfDue(team, before + 5 * 86_400_000L))
        assertTrue(alice.client.me(team).writableUntil!! > before)
    }

    @Test fun aRecordSealedByOneOpensAtTheServerAndAtTheOtherClients() = runBlocking {
        val (alice, team, inv) = paidTeam()
        val bob = device(); bob.client.join(qrLink(team, inv), "Bob", TeamProof.Password("another long password"))
        assertEquals(listOf(1), alice.client.dataKeys(team)); assertEquals(listOf(1), bob.client.dataKeys(team))
        val rec = alice.client.seal(team, "row-1", "from alice".toByteArray())
        assertEquals("from alice", String(bob.client.open(team, "row-1", rec)))
        val atServer = rawPost("/test/open", obj("team" to team, "context" to "row-1", "record" to rec)).second["plain"]!!.jsonPrimitive.content
        assertEquals("from alice", String(java.util.Base64.getUrlDecoder().decode(atServer)))
        val fromServer = rawPost("/test/seal", obj("team" to team, "context" to "row-2", "plain" to java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("from the server".toByteArray()))).second["record"]!!.jsonPrimitive.content
        assertEquals("from the server", String(alice.client.open(team, "row-2", fromServer)))
        assertEquals("from the server", String(bob.client.open(team, "row-2", fromServer)))
        assertEquals("record_invalid", code { bob.client.open(team, "another context", rec) })
    }

    @Test fun removeRotatesTheKeyReSealMovesARecordAndLeaveAndDeleteEndTheTeam() = runBlocking {
        val (alice, team, inv) = paidTeam()
        val bob = device(); val bobIn = bob.client.join(qrLink(team, inv), "Bob", TeamProof.Password("another long password"))
        val carol = device(); val carolIn = carol.client.join(qrLink(team, inv), "Carol", TeamProof.Password("a third long password"))
        alice.client.dataKeys(team)
        val old = alice.client.seal(team, "row", "kept".toByteArray())
        // roles, then removal of a member: the data key rotates and the removed device is out
        alice.client.setRole(team, carolIn.entry, "administrator")
        alice.client.setRole(team, carolIn.entry, "member")
        alice.client.remove(team, bobIn.entry)
        assertEquals("not_signed_in", code { bob.client.me(team) })
        assertEquals(listOf(1, 2), alice.client.dataKeys(team))
        assertEquals(listOf(1, 2), carol.client.dataKeys(team))
        val moved = alice.client.reseal(team, "row", old)
        assertNotEquals(old, moved)
        assertEquals("kept", String(carol.client.open(team, "row", moved)))
        // a member leaves; the representative cannot leave while a member remains
        assertEquals("last_representative", code { alice.client.leave(team) })
        assertTrue(carol.client.leave(team).not())
        assertEquals("the device forgot its key", "not_member", code { carol.client.me(team) })
        // the last member's leave ends the team; so does the representative's delete
        assertTrue(alice.client.leave(team))
        assertEquals(0, count("team:")); assertEquals(0, count("member:")); assertEquals(0, count("invite:"))
        val solo = device()
        val t2 = solo.client.create("Solo", TeamProof.Password(password)).team
        assertTrue(solo.client.deleteTeam(t2))
        assertEquals(0, count("team:")); assertEquals(0, count("name:"))
        assertEquals("the device forgot its key", "not_member", code { solo.client.me(t2) })
    }
}
