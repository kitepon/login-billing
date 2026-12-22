package dev.kitepon.loginbilling.core

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/** docs/team.md "Client calls": every call against a fake server that answers the documented JSON and checks the signed requests the way the real one rebuilds them. */
class TeamTest : ServerTest() {
    private val appId = "dev.example.app"
    private val now = 1_795_000_000_000L
    private val clock = Clock.fixed(Instant.ofEpochMilli(now), ZoneOffset.UTC)
    private val origin = Keyholes.origin(server.url("/").toString())!!
    private val team = Keyholes.b64u(ByteArray(16) { 0x11 })
    private val q = Keyholes.b64u(ByteArray(16) { 0x22 })
    private val link = "https://login-billing.kitepon.dev/join/$appId#lbt1:$team.$q"
    private val password = "correct horse battery"
    private val keys = MemoryTeamKeys()
    private val seen = ArrayList<ByteArray>()
    private val client = TeamClient(origin, appId, keys, wire, clock).also { it.trace = { b -> seen.add(b) } }

    private val log = ArrayList<RecordedRequest>()
    private val routes = HashMap<String, (RecordedRequest) -> MockResponse>()

    init {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                log.add(request)
                val route = request.url.encodedPath.removePrefix("/auth/v1/")
                return routes[route]?.invoke(request) ?: reply(404, """{"error":"bad_request"}""")
            }
        }
    }

    private fun answer(route: String, body: String) { routes[route] = { reply(200, body) } }
    private fun refuse(route: String, status: Int, code: String) { routes[route] = { reply(status, """{"error":"$code"}""") } }
    private fun routesSeen() = log.map { it.url.encodedPath.removePrefix("/auth/v1/") }
    private fun b64s(n: Int, v: Int) = Keyholes.b64u(ByteArray(n) { v.toByte() })

    /** What the server does with the header: rebuild the text from what it received and its own origin, verify. Returns k, t and n. */
    private fun signed(req: RecordedRequest): Triple<String, Long, String> {
        val (k, t, n, s) = Regex("^v1 k=(\\S+) t=(\\d+) n=(\\S+) s=(\\S+)$").matchEntire(req.headers[KEYHOLE_HEADER]!!)!!.destructured
        val path = req.url.encodedPath + (req.url.encodedQuery?.let { "?$it" } ?: "")
        assertTrue(Keyholes.verify(k, Keyholes.reqText(appId, k, req.method!!, path, req.body!!.toByteArray(), origin, t.toLong(), n), s))
        assertEquals(22, n.length)
        return Triple(k, t.toLong(), n)
    }

    private fun token(sub: String) = "e30." + Keyholes.b64u("""{"sub":"$sub"}""".toByteArray()) + ".sig"
    private fun addOf(o: JsonObject) = o["add"]!!.jsonObject.let { Add(it.s("key"), it.s("role"), it.l("issued"), it.s("signer"), it.s("s")) }
    private fun assertWiped() {
        assertTrue(seen.isNotEmpty())
        seen.forEach { assertTrue("a key buffer was not zeroed", it.all { b -> b == 0.toByte() }) }
    }

    /** The membership key of [team] as a joined device would hold it. */
    private fun joined(entry: String = "E1"): DeviceKey = keys.makePending().also { keys.adopt(team, entry, TeamCodec.label(appId, team, entry), TeamCodec.nameHash(appId, team, "alice")) }

    /** The blob of a body holds R's scalar under [kenc]: a key built from it signs for [rpub]. */
    private fun checkRBlob(b: JsonObject, team: String, kenc: ByteArray, rpub: String) {
        val scalar = TeamCodec.open(kenc, b64(b.s("rblob")), TeamCodec.rAad(appId, team, rpub))!!
        assertEquals(32, scalar.size)
        assertTrue(Keyholes.verify(rpub, "x", TeamCodec.rKey(scalar, rpub).sign("x")))
        assertEquals(80, b.s("rblob").length)
    }

    private fun passwordSecret(b: JsonObject, team: String, name: String): ByteArray {
        val (kenc, kauth) = TeamCodec.passwordKeys(password, appId, team, TeamCodec.nameHash(appId, team, name), b.s("v"))
        assertEquals("password", b.s("kind"))
        assertEquals(Keyholes.b64u(kauth), b.s("kauth"))
        assertEquals(43, b.s("v").length)
        return kenc
    }

    // ---- create, join

    @Test fun createWithAPasswordSendsTheDocumentedBodyAndAdoptsTheKeyUnderItsLabel() = runBlocking {
        routes["team/create"] = { reply(200, """{"team":"${it.json().s("team")}","entry":"E1","role":"representative"}""") }
        val m = client.create("  Alice ", TeamProof.Password(password))
        val req = log.single()
        val b = req.json()
        assertEquals(listOf("team", "add", "nameHash", "kind", "v", "kauth", "rblob"), b.keys.toList())
        val (k, t, _) = signed(req)
        assertEquals(now, t)
        val add = addOf(b)
        assertEquals(k, add.key)
        assertEquals("child", add.role)
        assertEquals(now, add.issued)
        assertTrue(Keyholes.verifyAdd(appId, add))
        assertNotEquals(k, add.signer) // R is not D
        assertEquals(TeamCodec.nameHash(appId, b.s("team"), "alice"), b.s("nameHash"))
        checkRBlob(b, b.s("team"), passwordSecret(b, b.s("team"), "alice"), add.signer)
        assertEquals(TeamMembership(b.s("team"), "E1", "representative"), m)
        assertEquals(mapOf(b.s("team") to TeamCodec.label(appId, b.s("team"), "E1")), keys.labels)
        assertEquals(b.s("nameHash"), keys.nameHashOf(b.s("team")))
        assertEquals(k, keys.keyOf(b.s("team"))!!.pub())
        assertFalse(keys.hasPending)
        assertWiped()
    }

    @Test fun createWithAProviderAsksForTheNonceOfTheRequestsOwnNAndSignsWithThatN() = runBlocking {
        routes["team/create"] = { reply(200, """{"team":"${it.json().s("team")}","entry":"E1","role":"representative"}""") }
        var asked: String? = null
        client.create("Alice", TeamProof.Provider("google") { nonce -> asked = nonce; token("sub-1") })
        val req = log.single()
        val b = req.json()
        val (k, _, n) = signed(req)
        assertEquals(TeamCodec.tokenNonce("create", n, k), asked)
        assertEquals(listOf("team", "add", "nameHash", "kind", "v", "token", "rblob"), b.keys.toList())
        assertEquals("google", b.s("kind"))
        assertEquals(token("sub-1"), b.s("token"))
        checkRBlob(b, b.s("team"), TeamCodec.providerKenc(appId, b.s("v"), "google", "sub-1"), addOf(b).signer)
        assertWiped()
    }

    @Test fun joinWithAPasswordSendsTheQAndTheTeamOfTheLink() = runBlocking {
        routes["team/join"] = { reply(200, """{"team":"$team","entry":"E2","role":"member"}""") }
        assertEquals(TeamMembership(team, "E2", "member"), client.join(link, "Bob", TeamProof.Password(password)))
        val req = log.single()
        val b = req.json()
        assertEquals(listOf("team", "q", "add", "nameHash", "kind", "v", "kauth", "rblob"), b.keys.toList())
        assertEquals(team, b.s("team")); assertEquals(q, b.s("q"))
        assertEquals(TeamCodec.nameHash(appId, team, "bob"), b.s("nameHash"))
        val add = addOf(b)
        assertEquals(signed(req).first, add.key)
        assertTrue(Keyholes.verifyAdd(appId, add))
        checkRBlob(b, team, passwordSecret(b, team, "bob"), add.signer)
        assertEquals(TeamCodec.label(appId, team, "E2"), keys.labels[team])
        assertEquals(TeamCodec.nameHash(appId, team, "bob"), keys.nameHashOf(team))
        assertWiped()
    }

    @Test fun joinWithAProviderAsksForTheNonceOfTheQrsQ() = runBlocking {
        routes["team/join"] = { reply(200, """{"team":"$team","entry":"E2","role":"member"}""") }
        var asked: String? = null
        client.join(link, "Bob", TeamProof.Provider("apple") { nonce -> asked = nonce; token("sub-2") })
        val (k, _, _) = signed(log.single())
        assertEquals(TeamCodec.tokenNonce("join", q, k), asked)
        assertEquals("apple", log.single().json().s("kind"))
    }

    @Test fun aRefusedJoinLeavesNoStrayKey() = runBlocking {
        refuse("team/join", 409, "name_taken")
        val e = failure { client.join(link, "Bob", TeamProof.Password(password)) }
        assertEquals("name_taken", e.code); assertEquals(409, e.status)
        assertFalse(keys.hasPending)
        assertTrue(keys.labels.isEmpty())
        assertWiped()
    }

    @Test fun anUnreadableAnswerAndAForeignTeamLeaveNoStrayKeyEither() = runBlocking {
        answer("team/join", """{"team":"${b64s(16, 9)}","entry":"E2","role":"member"}""")
        assertEquals("bad_response", failure { client.join(link, "Bob", TeamProof.Password(password)) }.code)
        answer("team/join", """{"team":"$team","role":"member"}""")
        assertEquals("bad_response", failure { client.join(link, "Bob", TeamProof.Password(password)) }.code)
        assertFalse(keys.hasPending); assertTrue(keys.labels.isEmpty())
    }

    @Test fun aShortPasswordABadNameAndABadProviderAreRefusedBeforeAnythingIsSent() = runBlocking {
        assertEquals("password_too_short", failure { client.create("Alice", TeamProof.Password("1234567")) }.code)
        assertEquals("name_invalid", failure { client.join(link, "   ", TeamProof.Password(password)) }.code)
        assertEquals("name_invalid", failure { client.recover(link, "a\u0001", TeamProof.Password(password)) }.code)
        assertEquals("provider_invalid", failure { client.create("Alice", TeamProof.Provider("facebook") { "x" }) }.code)
        assertEquals("qr_invalid", failure { client.join("https://x/#lbt1:nope", "Bob", TeamProof.Password(password)) }.code)
        assertTrue(log.isEmpty()); assertFalse(keys.hasPending)
    }

    @Test fun thePasswordLengthIsCountedAfterNfkc() = runBlocking {
        refuse("team/create", 409, "name_taken")
        // four fi ligatures are 8 code points after NFKC; seven characters are not enough
        assertEquals("name_taken", failure { client.create("Alice", TeamProof.Password("ﬁﬁﬁﬁ")) }.code)
        assertEquals("password_too_short", failure { client.create("Alice", TeamProof.Password("ﬁﬁﬁa")) }.code)
    }

    @Test fun aProviderTokenThatDoesNotReadIsTokenInvalidAndSendsNothing() = runBlocking {
        assertEquals("token_invalid", failure { client.create("Alice", TeamProof.Provider("google") { "not-a-token" }) }.code)
        assertEquals("token_invalid", failure { client.create("Alice", TeamProof.Provider("google") { "e30." + Keyholes.b64u("""{"sub":""}""".toByteArray()) + ".x" }) }.code)
        assertTrue(log.isEmpty()); assertFalse(keys.hasPending)
    }

    @Test fun timeOffRetriesWithTheSameNAndAFreshAddForTheServersClock() = runBlocking {
        val serverNow = now + 900_000
        var calls = 0
        routes["team/create"] = {
            if (calls++ == 0) reply(401, """{"error":"time_off","now":$serverNow}""")
            else reply(200, """{"team":"${it.json().s("team")}","entry":"E1","role":"representative"}""")
        }
        val asked = ArrayList<String>()
        client.create("Alice", TeamProof.Provider("google") { nonce -> asked.add(nonce); token("sub-1") })
        assertEquals(2, log.size)
        val (k1, t1, n1) = signed(log[0]); val (_, t2, n2) = signed(log[1])
        assertEquals(now, t1); assertEquals(serverNow, t2)
        assertEquals(n1, n2) // the token is bound to n
        assertEquals(listOf(TeamCodec.tokenNonce("create", n1, k1)), asked)
        assertEquals(now, addOf(log[0].json()).issued)
        assertEquals(serverNow, addOf(log[1].json()).issued)
        assertTrue(Keyholes.verifyAdd(appId, addOf(log[1].json())))
    }

    // ---- recover

    /** A server that knows Alice: begin, recover (the blob of a fresh R under the key the proof gives) and keys/accept. */
    private fun recoverServer(kind: String = "password", sub: String? = null) {
        val v = b64s(32, 0x44)
        val (rKey, scalar) = TeamCodec.newR()
        val kenc = if (sub == null) TeamCodec.passwordKeys(password, appId, team, TeamCodec.nameHash(appId, team, "alice"), v).first else TeamCodec.providerKenc(appId, v, kind, sub)
        val rblob = Keyholes.b64u(TeamCodec.seal(kenc, ByteArray(12) { 0x61 }, TeamCodec.rAad(appId, team, rKey.pub()), scalar))
        answer("team/recover/begin", """{"kind":"$kind","v":"$v"}""")
        answer("team/recover", """{"entry":"E3","rpub":"${rKey.pub()}","rblob":"$rblob"}""")
        answer("keys/accept", """{"entry":"E3","role":"child"}""")
    }

    @Test fun recoverRunsBeginRecoverAndAcceptAllSignedByTheOneNewKeyAndWipesR() = runBlocking {
        recoverServer()
        val m = client.recover(link, "Alice", TeamProof.Password(password))
        assertEquals(TeamMembership(team, "E3", null), m)
        assertEquals(listOf("team/recover/begin", "team/recover", "keys/accept"), routesSeen())
        val ks = log.map { signed(it).first }.toSet()
        assertEquals(1, ks.size)
        val hash = TeamCodec.nameHash(appId, team, "alice")
        assertEquals(listOf("team", "q", "nameHash"), log[0].json().keys.toList())
        assertEquals(hash, log[0].json().s("nameHash"))
        val rec = log[1].json()
        assertEquals(listOf("team", "q", "nameHash", "kauth"), rec.keys.toList())
        assertEquals(Keyholes.b64u(TeamCodec.passwordKeys(password, appId, team, hash, b64s(32, 0x44)).second), rec.s("kauth"))
        val add = addOf(log[2].json())
        assertEquals(ks.single(), add.key)
        assertEquals("child", add.role)
        assertTrue(Keyholes.verifyAdd(appId, add))
        assertEquals(ks.single(), keys.keyOf(team)!!.pub())
        assertEquals(TeamCodec.label(appId, team, "E3"), keys.labels[team])
        assertEquals(hash, keys.nameHashOf(team))
        assertFalse(keys.hasPending)
        assertWiped()
    }

    @Test fun recoverWithAProviderAsksForTheRecoverNonceOfTheQ() = runBlocking {
        recoverServer("google", "sub-1")
        var asked: String? = null
        client.recover(link, "Alice", TeamProof.Provider("google") { nonce -> asked = nonce; token("sub-1") })
        val k = signed(log[1]).first
        assertEquals(TeamCodec.tokenNonce("recover", q, k), asked)
        assertEquals(token("sub-1"), log[1].json().s("token"))
        assertEquals(listOf("team", "q", "nameHash", "token"), log[1].json().keys.toList())
        assertWiped()
    }

    @Test fun aWrongPasswordIsRecoverFailedAndLeavesNothingBehind() = runBlocking {
        recoverServer()
        refuse("team/recover", 403, "recover_failed")
        val e = failure { client.recover(link, "Alice", TeamProof.Password("another password")) }
        assertEquals("recover_failed", e.code); assertEquals(403, e.status)
        assertEquals(listOf("team/recover/begin", "team/recover"), routesSeen())
        assertFalse(keys.hasPending); assertTrue(keys.labels.isEmpty())
        assertWiped()
    }

    @Test fun aBlobThatDoesNotOpenIsRecoverFailedAndTheKindOfAnotherProofIsToo() = runBlocking {
        recoverServer()
        // the server answers a blob made under another key: it opens nothing
        answer("team/recover", """{"entry":"E3","rpub":"${Keyholes.newSoftwareKey().second}","rblob":"${b64s(60, 3)}"}""")
        assertEquals("recover_failed", failure { client.recover(link, "Alice", TeamProof.Password(password)) }.code)
        assertEquals(listOf("team/recover/begin", "team/recover"), routesSeen())
        log.clear()
        // the name answers a password kind: a provider proof is not asked at all
        var asked = false
        assertEquals("recover_failed", failure { client.recover(link, "Alice", TeamProof.Provider("google") { asked = true; token("s") }) }.code)
        assertFalse(asked)
        assertEquals(listOf("team/recover/begin"), routesSeen())
        assertFalse(keys.hasPending); assertTrue(keys.labels.isEmpty())
    }

    @Test fun aRefusedAcceptLeavesNoStrayKeyAndStillWipesR() = runBlocking {
        recoverServer()
        refuse("keys/accept", 403, "team_entry")
        assertEquals("team_entry", failure { client.recover(link, "Alice", TeamProof.Password(password)) }.code)
        assertFalse(keys.hasPending); assertTrue(keys.labels.isEmpty())
        assertWiped()
    }

    // ---- cancel, rekey

    private fun both(call: suspend (TeamProof) -> Unit, op: String, route: String) = runBlocking {
        joined()
        answer("team/$route", """{"entry":"E1"}""")
        call(TeamProof.Password(password))
        var req = log.single()
        var b = req.json()
        val (k, _, n) = signed(req)
        assertEquals(keys.keyOf(team)!!.pub(), k)
        assertEquals(listOf("add", "kind", "v", "kauth", "rblob"), b.keys.toList())
        val add = addOf(b)
        assertEquals(k, add.key) // the older device key is the one the add names
        assertTrue(Keyholes.verifyAdd(appId, add))
        assertNotEquals(k, add.signer)
        checkRBlob(b, team, passwordSecret(b, team, "alice"), add.signer)
        assertWiped()
        // the provider path: the token is bound to the request's own n
        log.clear()
        var asked: String? = null
        call(TeamProof.Provider("apple") { nonce -> asked = nonce; token("sub-9") })
        req = log.single(); b = req.json()
        val (k2, _, n2) = signed(req)
        assertEquals(TeamCodec.tokenNonce(op, n2, k2), asked)
        assertEquals(listOf("add", "kind", "v", "token", "rblob"), b.keys.toList())
        assertNotEquals(n, n2)
    }

    @Test fun cancelRecoveryReplacesTheSecretWithANewRSignedByAnOlderKey() = both({ p -> client.cancelRecovery(team, p) }, "cancel", "cancel-recovery")

    @Test fun rekeyReplacesTheSecretTheSameWay() = both({ p -> client.rekey(team, p) }, "rekey", "rekey")

    // The web part's shape: no name at rekey, the hash kept at join derives the secret.
    @Test fun rekeyDerivesFromTheNameHashKeptAtJoin() = runBlocking {
        routes["team/join"] = { reply(200, """{"team":"$team","entry":"E2","role":"member"}""") }
        answer("team/rekey", """{"entry":"E2"}""")
        client.join(link, "Bob", TeamProof.Password(password))
        assertEquals("E2", client.rekey(team, TeamProof.Password(password)))
        val b = log.last().json()
        checkRBlob(b, team, passwordSecret(b, team, "bob"), addOf(b).signer)
    }

    @Test fun withoutAMembershipKeyTheCallsAreNotSignedIn() = runBlocking {
        assertEquals("not_member", failure { client.rekey(team, TeamProof.Password(password)) }.code)
        assertEquals("not_member", failure { client.invite(team) }.code)
        assertEquals("not_member", failure { client.me(team) }.code)
        assertTrue(log.isEmpty())
    }

    // ---- the plain routes

    @Test fun inviteRevokeAndListUseTheirRoutesAndBodies() = runBlocking {
        joined()
        answer("team/invite", """{"id":"I1","team":"$team","secret":"SECRET"}""")
        answer("team/invite/revoke", "{}")
        answer("team/invite/list", """{"invites":[{"id":"I1","member":"E1","created":$now},{"id":"I2","member":"E2","created":1}]}""")
        assertEquals(TeamInvite("I1", team, "SECRET"), client.invite(team))
        client.revokeInvite(team, "I1")
        assertEquals(listOf(InviteInfo("I1", "E1", now), InviteInfo("I2", "E2", 1)), client.listInvites(team))
        assertEquals(listOf("team/invite", "team/invite/revoke", "team/invite/list"), routesSeen())
        assertEquals("{}", log[0].body!!.utf8())
        assertEquals("""{"id":"I1"}""", log[1].body!!.utf8())
        assertEquals("{}", log[2].body!!.utf8())
        log.forEach { assertEquals(keys.keyOf(team)!!.pub(), signed(it).first) }
        assertFalse(TeamInvite("I1", team, "SECRET").toString().contains("SECRET"))
    }

    @Test fun setRoleRemoveAndLeave() = runBlocking {
        joined()
        answer("team/role", "{}"); answer("team/remove", "{}"); answer("team/leave", "{}")
        client.setRole(team, "E2", "administrator")
        client.remove(team, "E2")
        assertEquals("""{"member":"E2","role":"administrator"}""", log[0].body!!.utf8())
        assertEquals("""{"member":"E2"}""", log[1].body!!.utf8())
        assertEquals("bad_request", failure { client.setRole(team, "E2", "owner") }.code)
        assertEquals(2, log.size)
        assertNotNull(keys.keyOf(team)) // other calls keep the key
        assertFalse(client.leave(team))
        assertEquals("team/leave", routesSeen().last())
        assertEquals("{}", log.last().body!!.utf8())
        assertNull(keys.keyOf(team))
    }

    @Test fun aRefusedLeaveKeepsTheKey() = runBlocking {
        joined()
        refuse("team/leave", 403, "last_representative")
        assertEquals("last_representative", failure { client.leave(team) }.code)
        assertNotNull(keys.keyOf(team))
    }

    // Mint's addition: the last member's leave deletes the team; deleteTeam is the representative's own call.
    @Test fun leaveAnsweringDeletedIsReportedAndWipesTheKeyAndTheDataKeys() = runBlocking {
        joined()
        answer("team/key", """{"keys":[{"n":1,"key":"${b64s(32, 0x71)}"}]}""")
        answer("team/leave", """{"deleted":true}""")
        client.dataKeys(team)
        assertTrue(client.leave(team))
        assertNull(keys.keyOf(team))
        assertWiped()
        assertEquals("no_data_key", failure { client.seal(team, "c", byteArrayOf(1)) }.code)
    }

    @Test fun deleteTeamPostsItsRouteAndWipesTheKeyAndTheDataKeys() = runBlocking {
        joined()
        val pub = keys.keyOf(team)!!.pub()
        answer("team/key", """{"keys":[{"n":1,"key":"${b64s(32, 0x71)}"}]}""")
        answer("team/delete", """{"deleted":true}""")
        client.dataKeys(team)
        assertTrue(client.deleteTeam(team))
        val req = log.last()
        assertEquals("team/delete", routesSeen().last())
        assertEquals("{}", req.body!!.utf8())
        assertEquals(pub, signed(req).first)
        assertNull(keys.keyOf(team))
        assertWiped()
        refuse("team/delete", 403, "not_allowed")
        joined()
        assertEquals("not_allowed", failure { client.deleteTeam(team) }.code)
        assertNotNull(keys.keyOf(team)) // a refusal keeps it
    }

    @Test fun meReadsTheAnswer() = runBlocking {
        joined()
        answer("team/me", """{"team":"$team","entry":"E1","role":"member","until":{"until":5,"issued":4,"signer":"S","s":"G"},"writableUntil":5,"writable":true,"representativeKeys":["K1","K2"]}""")
        val me = client.me(team)
        assertEquals(TeamMe(team, "E1", "member", UntilStatement(5, 4, "S", "G"), 5, true, listOf("K1", "K2")), me)
        assertEquals("UntilStatement", me.until.toString())
        answer("team/me", """{"team":"$team","entry":"E1","role":"member","until":null,"writableUntil":null,"writable":false,"representativeKeys":[]}""")
        assertNull(client.me(team).until)
        answer("team/me", "[]")
        assertEquals("bad_response", failure { client.me(team) }.code)
    }

    // ---- the data key

    private val dk1 = ByteArray(32) { 0x71 }
    private val dk2 = ByteArray(32) { 0x72 }
    private fun keyServer() = answer("team/key", """{"keys":[{"n":1,"key":"${Keyholes.b64u(dk1)}"},{"n":2,"key":"${Keyholes.b64u(dk2)}"}]}""")

    @Test fun dataKeysOvertakenByAWipeAreNotKept() = runBlocking {
        joined()
        for (end in listOf<() -> Unit>({ client.wipe() }, { client.wipe(team) })) {
            routes["team/key"] = { end(); reply(200, """{"keys":[{"n":1,"key":"${b64s(32, 0x71)}"}]}""") }
            assertEquals(emptyList<Int>(), client.dataKeys(team))
            assertWiped()
            assertEquals("no_data_key", failure { client.seal(team, "c", byteArrayOf(1)) }.code)
        }
    }

    @Test fun teamRoutesRefusePlainHttpOnAPrivateLan() {
        for (bad in listOf("http://192.168.1.10:8080", "http://10.0.0.5", "http://mybox.local")) {
            assertEquals(bad, "bad_request", try { TeamClient(bad, appId, keys, WireClient(bad)); "none" } catch (e: LoginBillingException) { e.code })
        }
        for (ok in listOf("http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080", "https://192.168.1.10")) TeamClient(ok, appId, keys, WireClient(ok))
    }

    @Test fun dataKeysSealOpenAndResealUnderTheRightVersions() = runBlocking {
        joined(); keyServer()
        assertEquals("no_data_key", failure { client.seal(team, "rec-1", byteArrayOf(1)) }.code)
        assertEquals(listOf(1, 2), client.dataKeys(team))
        assertEquals("{}", log.single().body!!.utf8())
        // a record under version 1 (made by anyone) opens; a new one is under the current version 2
        val old = Keyholes.b64u(TeamCodec.sealRecord(appId, team, 1, dk1, ByteArray(12) { 5 }, "rec-1", "hello team".toByteArray()))
        assertEquals("hello team", String(client.open(team, "rec-1", old)))
        val fresh = client.seal(team, "rec-1", "hello team".toByteArray())
        assertEquals(2, TeamCodec.versionOf(b64(fresh)))
        assertEquals("hello team", String(client.open(team, "rec-1", fresh)))
        assertNotEquals(fresh, client.seal(team, "rec-1", "hello team".toByteArray())) // a new nonce each time
        val moved = client.reseal(team, "rec-1", old)
        assertEquals(2, TeamCodec.versionOf(b64(moved)))
        assertEquals("hello team", String(client.open(team, "rec-1", moved)))
        // the context is part of the record
        assertEquals("record_invalid", failure { client.open(team, "rec-2", fresh) }.code)
        assertEquals("record_invalid", failure { client.open(team, "rec-1", "not a record") }.code)
        val tampered = b64(fresh).also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertEquals("record_invalid", failure { client.open(team, "rec-1", Keyholes.b64u(tampered)) }.code)
        val v3 = Keyholes.b64u(TeamCodec.sealRecord(appId, team, 3, dk1, ByteArray(12), "rec-1", byteArrayOf(1)))
        assertEquals("no_data_key", failure { client.open(team, "rec-1", v3) }.code)
    }

    @Test fun wipeZeroesEveryDataKeyBufferAndTheKeysAreGone() = runBlocking {
        joined(); keyServer()
        client.dataKeys(team)
        assertEquals(2, seen.size)
        assertTrue(seen.any { it.contentEquals(dk1) } && seen.any { it.contentEquals(dk2) })
        client.wipe()
        assertWiped()
        assertEquals("no_data_key", failure { client.seal(team, "rec-1", byteArrayOf(1)) }.code)
        // a second load replaces the first and zeroes it
        client.dataKeys(team)
        client.dataKeys(team)
        assertEquals(6, seen.size)
        assertEquals(2, seen.count { !it.all { b -> b == 0.toByte() } })
    }

    @Test fun aKeyListThatDoesNotReadIsBadResponse() = runBlocking {
        joined()
        answer("team/key", """{"keys":[{"n":1,"key":"AAAA"}]}""")
        assertEquals("bad_response", failure { client.dataKeys(team) }.code)
        answer("team/key", """{}""")
        assertEquals("bad_response", failure { client.dataKeys(team) }.code)
    }

    // ---- the until statement

    private val u = teamCases["until"]!!.jsonObject
    private val untilTeam = u.s("team")
    private fun vectorMe(statement: UntilStatement?, reps: List<String> = listOf(u.s("signer"))) = TeamMe(untilTeam, "E1", "member", statement, statement?.until, true, reps)
    private val good = UntilStatement(u.l("until"), u.l("issued"), u.s("signer"), u.s("s"))

    @Test fun verifyUntilTakesTheRepresentativesStatementOnly() {
        assertTrue(client.verifyUntil(untilTeam, vectorMe(good)))
        assertFalse("wrong signer", client.verifyUntil(untilTeam, vectorMe(good, listOf(Keyholes.newSoftwareKey().second))))
        assertFalse("no signer at all", client.verifyUntil(untilTeam, vectorMe(good, emptyList())))
        assertFalse("no statement", client.verifyUntil(untilTeam, vectorMe(null)))
        val other = Keyholes.newSoftwareKey()
        val forged = UntilStatement(good.until, good.issued, other.second, JcaDeviceKey(other.first, other.second).sign("lbk1\nuntil\nother"))
        assertFalse("bad signature", client.verifyUntil(untilTeam, vectorMe(forged, listOf(other.second))))
        assertFalse("tampered until", client.verifyUntil(untilTeam, vectorMe(good.copy(until = good.until + 1))))
        assertFalse("tampered issued", client.verifyUntil(untilTeam, vectorMe(good.copy(issued = good.issued + 1))))
        assertFalse("another team", client.verifyUntil(Keyholes.b64u(ByteArray(16) { 0x12 }), vectorMe(good)))
        // the high-s twin of a good signature is no signature of ours
        val sig = b64(good.s)
        val high = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16).subtract(BigInteger(1, sig.copyOfRange(32, 64)))
        assertFalse("high s", client.verifyUntil(untilTeam, vectorMe(good.copy(s = Keyholes.b64u(sig.copyOfRange(0, 32) + Keyholes.fixed(high))))))
    }

    private fun meJson(role: String, writable: Long?) =
        """{"team":"$team","entry":"E1","role":"$role","until":null,"writableUntil":${writable ?: "null"},"writable":true,"representativeKeys":[]}"""

    @Test fun writeUntilPostsTheSignedStatementOnlyWhenTheStoreIsMoreThanAnHourBeyondTheKeptDate() = runBlocking {
        val d = joined()
        val kept = now + 10_000_000
        answer("team/me", meJson("representative", kept))
        answer("team/until", """{"until":0,"writable":true}""")
        assertFalse(client.writeUntilIfDue(team, null))
        assertEquals(0, log.size)
        assertFalse(client.writeUntilIfDue(team, kept + 3_600_000)) // exactly one hour: not due
        assertFalse(client.writeUntilIfDue(team, kept - 5))
        assertEquals(listOf("team/me", "team/me"), routesSeen())
        log.clear()
        val store = kept + 3_600_001
        assertTrue(client.writeUntilIfDue(team, store))
        assertEquals(listOf("team/me", "team/until"), routesSeen())
        val b = log[1].json()
        assertEquals(listOf("until", "issued", "signer", "s"), b.keys.toList())
        assertEquals(store, b.l("until")); assertEquals(now, b.l("issued")); assertEquals(d.pub(), b.s("signer"))
        assertTrue(Keyholes.verify(d.pub(), TeamCodec.untilText(appId, team, store, now, d.pub()), b.s("s")))
        assertEquals(d.pub(), signed(log[1]).first)
        // the statement the server keeps then verifies for the members
        assertTrue(client.verifyUntil(team, TeamMe(team, "E1", "member", UntilStatement(b.l("until"), b.l("issued"), b.s("signer"), b.s("s")), store, true, listOf(d.pub()))))
    }

    @Test fun writeUntilWritesWhenNothingIsKeptCapsAtFourHundredDaysAndLeavesOthersAlone() = runBlocking {
        joined()
        answer("team/until", """{"until":0,"writable":true}""")
        answer("team/me", meJson("representative", null))
        assertTrue(client.writeUntilIfDue(team, now + 1_000L * 86_400_000))
        assertEquals(now + 400L * 86_400_000, log.last().json().l("until"))
        log.clear()
        answer("team/me", meJson("administrator", null))
        assertFalse(client.writeUntilIfDue(team, now + 86_400_000))
        answer("team/me", meJson("member", 0))
        assertFalse(client.writeUntilIfDue(team, now + 86_400_000))
        assertEquals(listOf("team/me", "team/me"), routesSeen())
    }

    @Test fun writeUntilUsesTheServersClockOnceLearned() = runBlocking {
        joined()
        val serverNow = now + 900_000
        var calls = 0
        answer("team/me", meJson("representative", null))
        routes["team/until"] = { if (calls++ == 0) reply(401, """{"error":"time_off","now":$serverNow}""") else reply(200, """{"until":1,"writable":true}""") }
        assertTrue(client.writeUntilIfDue(team, serverNow + 1000))
        assertEquals(now, log[1].json().l("issued"))
        assertEquals(serverNow, log[2].json().l("issued"))
        val pub = keys.keyOf(team)!!.pub()
        assertTrue(Keyholes.verify(pub, TeamCodec.untilText(appId, team, log[2].json().l("until"), serverNow, pub), log[2].json().s("s")))
    }

    // ---- the links and the form

    // section 12.2: the Mac's invite QR is the product's page URL with the fixed fragment; every scanner hands it on, the local form never answers it.
    @Test fun theInviteUrlOfTheMacsQrIsTakenByTheScanners() = runBlocking {
        val invite = "https://bank.kitepon.dev/app#lbi1:$team.$q"
        assertTrue(isLibraryQR(invite)); assertTrue(isInviteQR(invite)); assertTrue(isLibraryQR("lbi1:$team.$q"))
        assertEquals(team, parseInvite(invite).team)
        assertFalse(isLibraryQR("https://bank.kitepon.dev/app#lbi1:$team")); assertFalse(isLibraryQR("https://bank.kitepon.dev/app"))
        val form = LocalForm(LocalConfig(listOf("aud")), null, null, MemoryPassStore())
        assertEquals("qr_invalid", failure { form.answer(invite, { true }) { _, _ -> error("not asked") } }.code)
    }

    @Test fun theLocalFormNeverTakesATeamLinkAsAnAnswer() = runBlocking {
        val form = LocalForm(LocalConfig(listOf("aud")), null, null, MemoryPassStore())
        assertTrue(isLibraryQR(link))
        assertEquals("qr_invalid", failure { form.answer(link, { true }) { _, _ -> error("not asked") } }.code)
        assertEquals("qr_invalid", failure { form.answerWithRole(link, { true }) { _, _ -> error("not asked") } }.code)
    }

    @Test fun anInviteAndATeamLinkAreEachOtherNot() {
        val invite = "https://app.example.com/join#lbi1:$team.$q"
        assertEquals(team to q, parseInvite(invite).let { it.team to it.secret })
        assertEquals("qr_invalid", codeOf { parseTeamLink(invite) })
        assertEquals("invite_invalid", codeOf { parseInvite(link) })
        assertTrue(isTeamQR(invite))
        assertFalse(parseTeamLink(link).toString().contains(q))
    }

    @Test fun theClientNeedsTheWiresOrigin() {
        assertEquals("bad_request", try { TeamClient("https://elsewhere.example", appId, keys, wire); "none" } catch (e: LoginBillingException) { e.code })
    }
}
