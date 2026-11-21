import Foundation
import Testing
@testable import LoginBilling

/// Contract 1.17: a handoff may carry one payload each way, checked end to end with a secret the server never sees.
@Suite struct HandoffPayloadTests {
    struct Case: Decodable {
        let name, secretHex, secretCrockford, slotId, serverShortCode, qrPayload, typed, starterPayload, approverPayload, starterTag, approverTag: String
    }
    struct Vectors: Decodable { let cases: [Case] }

    static func vectors() throws -> [Case] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while dir.path != "/", !FileManager.default.fileExists(atPath: dir.appending(path: "vectors/handoff-tags.json").path) { dir.deleteLastPathComponent() }
        return try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: dir.appending(path: "vectors/handoff-tags.json"))).cases
    }

    static func hex(_ text: String) -> Data {
        Data(stride(from: 0, to: text.count, by: 2).map { UInt8(text.dropFirst($0).prefix(2), radix: 16)! })
    }

    static func json(_ fields: [String: Any?]) -> String {
        String(decoding: try! JSONSerialization.data(withJSONObject: fields.compactMapValues { $0 }), as: UTF8.self)
    }

    static func secret(of start: LoginStart) throws -> Data {
        guard case .checkedSlot(_, let s) = try LoginBillingClient.parseHandoffInput(start.qrPayload) else { throw LoginBillingError(code: "test_not_checked") }
        return s
    }

    static func enc(_ s: String) -> Data { Data(s.utf8) }

    // MARK: 1. the shared vectors

    /// F1 (contract 1.17): a checked payload is read only as the whole scanned text, never inside a link or other text.
    @Test func aWrappedOrEmbeddedCheckedQrIsNotRead() throws {
        let c = try Self.vectors()[0]
        #expect(throws: Never.self) { _ = try LoginBillingClient.parseHandoffInput(" " + c.qrPayload + "\n") }
        for wrapped in ["https://app.example/login?c=" + c.qrPayload, "https://app.example/#" + c.qrPayload, "see " + c.qrPayload, c.qrPayload + " x"] {
            #expect(throws: LoginBillingError(code: "bad_request"), "\(wrapped)") { _ = try LoginBillingClient.parseHandoffInput(wrapped) }
        }
    }

    @Test func theSharedVectorsReproduceAndParseBack() throws {
        let cases = try Self.vectors()
        #expect(cases.count >= 3)
        for c in cases {
            let secret = Self.hex(c.secretHex)
            let ps = Binding.fromB64u(c.starterPayload)!, pa = Binding.fromB64u(c.approverPayload)!
            #expect(Binding.crockford(secret) == c.secretCrockford, "\(c.name)")
            #expect(Binding.secret(fromCrockford: c.secretCrockford) == secret, "\(c.name)")
            #expect(Binding.typedForm(serverCode: c.serverShortCode, secret: secret) == c.typed, "\(c.name)")
            #expect("lbq2:" + c.slotId + "." + Binding.crockford(secret) == c.qrPayload, "\(c.name)")
            #expect(Binding.b64u(ps) == c.starterPayload && Binding.b64u(pa) == c.approverPayload, "\(c.name)")
            #expect(Binding.tag(secret, Binding.starterInput(ps)) == c.starterTag, "\(c.name)")
            let input = try Binding.approverInput(slotId: c.slotId, payloadS: ps, payloadA: pa)
            #expect(Binding.tag(secret, input) == c.approverTag, "\(c.name)")
            #expect(Binding.verify(secret, input, tag: c.approverTag))
            #expect(!Binding.verify(secret, input, tag: c.starterTag), "one direction's tag never passes for the other")
            #expect(!Binding.verify(secret, input, tag: nil))
            let code = c.serverShortCode.replacingOccurrences(of: "-", with: "")
            #expect(try LoginBillingClient.parseHandoffInput(c.typed) == .checkedCode(code, secret), "\(c.name)")
            #expect(try LoginBillingClient.parseHandoffInput(c.typed.lowercased()) == .checkedCode(code, secret), "\(c.name)")
            #expect(try LoginBillingClient.parseHandoffInput(c.qrPayload) == .checkedSlot(c.slotId, secret), "\(c.name)")
        }
    }

    @Test(arguments: ["ABCD-2345 008J-4CT4-ANK7", "ABCD-2345 008J-4CT4-ANK7-F24U", "lbq2:" + slot, "lbq2:" + slot + ".008J4CT4ANK7F24", "lbq2:short.008J4CT4ANK7F24S", "lbq2:" + slot + ".008J4CT4ANK7F24S.x", "ABCD-2345 008J-4CT4-ANK7-F24S-0"])
    func malformedCheckedInputIsBadRequest(input: String) {
        #expect(throws: LoginBillingError(code: "bad_request")) { try LoginBillingClient.parseHandoffInput(input) }
    }

    // MARK: starter

    struct Ready { var pass = "taken-pass"; var payload: String?; var tag: String? }

    /// handoff/take answers pending until `ready` is set, then ready with that pass, payload and tag.
    static func starterStub(_ ready: Locked<Ready?>) -> Stub {
        serverStub { seen in
            switch seen.path {
            case "handoff/start": return .init(body: HandoffPassTests.started)
            case "handoff/take":
                guard let r = ready.value else { return .init(body: #"{"status":"pending"}"#) }
                return .init(body: json(["status": "ready", "pass": r.pass, "payload": r.payload, "tag": r.tag]))
            default: return nil
            }
        }
    }

    static func starter(_ stub: Stub) async throws -> LoginBillingClient {
        let client = try LoginBillingClient(baseURL: stub.baseURL, store: InMemoryPassStore(), configuration: stub.configuration)
        await client.setPoll(1_000_000)
        return client
    }

    static func approverAnswer(_ secret: Data, slotId: String = slot, starter ps: Data, payload pa: Data) throws -> Ready {
        Ready(payload: Binding.b64u(pa), tag: Binding.tag(secret, try Binding.approverInput(slotId: slotId, payloadS: ps, payloadA: pa)))
    }

    static func expectSecretNowhere(_ stub: Stub, _ secret: Data) {
        let texts = [Binding.crockford(secret), Binding.b64u(secret), secret.base64EncodedString()]
        for seen in stub.seen { for t in texts { #expect(!seen.rawBody.contains(t) && seen.authorization?.contains(t) != true && !seen.path.contains(t)) } }
    }

    @Test func aCheckedStartCarriesPayloadAndTagAndTheApproversTagKeepsThePass() async throws {
        let ready = Locked<Ready?>(nil)
        let stub = Self.starterStub(ready)
        let client = try await Self.starter(stub)
        let start = try await client.startLogin(deviceLabel: "iPhone", payload: Self.enc("starter key"))!
        let secret = try Self.secret(of: start)
        #expect(start.qrPayload == "lbq2:" + slot + "." + Binding.crockford(secret))
        #expect(start.shortCode == "ABCD-2345 " + Binding.crockford(secret).enumerated().map { ($0.offset > 0 && $0.offset % 4 == 0 ? "-" : "") + String($0.element) }.joined())
        #expect(start.checkNumber == "42")
        let body = try #require(stub.seen.first { $0.path == "handoff/start" }).json
        #expect(Set(body.keys) == ["deviceLabel", "payload", "tag"])
        #expect(body["payload"] as? String == Binding.b64u(Self.enc("starter key")))
        #expect(body["tag"] as? String == Binding.tag(secret, Binding.starterInput(Self.enc("starter key"))))
        ready.value = try Self.approverAnswer(secret, starter: Self.enc("starter key"), payload: Self.enc("approver key"))
        let theirs = try await client.waitForPass()
        #expect(theirs == Self.enc("approver key"))
        #expect(await client.pass == "taken-pass")
        #expect(await client.passKind == .handoff)
        Self.expectSecretNowhere(stub, secret)
        #expect(!stub.seen.contains { $0.path == "signout" })
        await #expect(throws: LoginBillingError(code: "slot_gone")) { try await client.waitForPass() }
    }

    @Test func anEmptyApproverPayloadIsStillChecked() async throws {
        let ready = Locked<Ready?>(nil)
        let client = try await Self.starter(Self.starterStub(ready))
        let start = try await client.startLogin(deviceLabel: "iPhone", payload: Data())!
        ready.value = try Self.approverAnswer(Self.secret(of: start), starter: Data(), payload: Data())
        #expect(try await client.waitForPass() == Data())
    }

    @Test func aWrongOrMissingTagIsBindingFailedKeepsNoPassAndSignsTheTakenPassOut() async throws {
        let cases: [(String, (Data) throws -> Ready)] = [
            ("wrong tag", { s in Ready(payload: Binding.b64u(Self.enc("x")), tag: Binding.tag(s, Binding.starterInput(Self.enc("x")))) }),
            ("swapped payload", { s in var r = try Self.approverAnswer(s, starter: Self.enc("starter key"), payload: Self.enc("approver key")); r.payload = Binding.b64u(Self.enc("server's key")); return r }),
            ("another secret", { _ in try Self.approverAnswer(Binding.newSecret(), starter: Self.enc("starter key"), payload: Self.enc("approver key")) }),
            ("no tag", { s in var r = try Self.approverAnswer(s, starter: Self.enc("starter key"), payload: Self.enc("approver key")); r.tag = nil; return r }),
            ("no payload", { s in var r = try Self.approverAnswer(s, starter: Self.enc("starter key"), payload: Self.enc("approver key")); r.payload = nil; return r }),
            ("neither", { _ in Ready() }),
            ("malformed payload", { s in var r = try Self.approverAnswer(s, starter: Self.enc("starter key"), payload: Self.enc("approver key")); r.payload = "!!"; return r }),
        ]
        for (name, make) in cases {
            let ready = Locked<Ready?>(nil)
            let stub = Self.starterStub(ready)
            let client = try await Self.starter(stub)
            let start = try await client.startLogin(deviceLabel: "iPhone", payload: Self.enc("starter key"))!
            ready.value = try make(Self.secret(of: start))
            await #expect(throws: LoginBillingError(code: "binding_failed"), "\(name)") { try await client.waitForPass() }
            #expect(await client.pass == nil, "\(name)")
            #expect(await client.passKind == PassKind.none, "\(name)")
            let signout = try #require(stub.seen.last, "\(name)")
            #expect(signout.path == "signout" && signout.authorization == "Bearer taken-pass", "\(name)")
            await #expect(throws: LoginBillingError(code: "slot_gone"), "\(name)") { try await client.waitForPass() }
        }
    }

    @Test func aFailedSignoutOfTheTakenPassChangesNothing() async throws {
        let ready = Locked<Ready?>(nil)
        let stub = serverStub { seen in
            switch seen.path {
            case "handoff/start": return .init(body: HandoffPassTests.started)
            case "handoff/take": return .init(body: ready.value == nil ? #"{"status":"pending"}"# : #"{"status":"ready","pass":"taken-pass"}"#)
            case "signout": return .init(status: 500, body: #"{"error":"internal"}"#)
            default: return nil
            }
        }
        let client = try await Self.starter(stub)
        _ = try await client.startLogin(deviceLabel: "iPhone", payload: Data())!
        ready.value = Ready()
        await #expect(throws: LoginBillingError(code: "binding_failed")) { try await client.waitForPass() }
        #expect(await client.pass == nil)
    }

    @Test func payloadOverTheLimitIsBadRequestBeforeAnyRequest() async throws {
        let stub = Self.starterStub(Locked(nil))
        let client = try await Self.starter(stub)
        await #expect(throws: LoginBillingError(code: "bad_request")) { _ = try await client.startLogin(deviceLabel: "iPhone", payload: Data(count: 1025))! }
        #expect(stub.seen.isEmpty)
        _ = try await client.startLogin(deviceLabel: "iPhone", payload: Data(count: 1024))!
    }

    @Test func aStartWithoutPayloadIsAsBefore() async throws {
        let stub = Self.starterStub(Locked(nil))
        let client = try await Self.starter(stub)
        let start = try await client.startLogin(deviceLabel: "iPhone")!
        #expect(start.qrPayload == "lbq1:" + slot && start.shortCode == "ABCD-2345")
        #expect(stub.seen[0].rawBody == #"{"deviceLabel":"iPhone"}"#)
    }

    // MARK: 3. the monotonic deadline

    @Test func aCheckedWaitEndsOnTheMonotonicClockWhateverExpiresAtSays() async throws {
        let ready = Locked<Ready?>(nil)
        let stub = Self.starterStub(ready) // expiresAt is 2099
        let client = try await Self.starter(stub)
        let now = Locked<TimeInterval>(1000)
        await client.setClock { now.value }
        let start = try await client.startLogin(deviceLabel: "iPhone", payload: Self.enc("starter key"))!
        now.value = 1000 + 300 + 1
        ready.value = try Self.approverAnswer(Self.secret(of: start), starter: Self.enc("starter key"), payload: Data())
        await #expect(throws: LoginBillingError(code: "slot_gone")) { try await client.waitForPass() }
        #expect(await client.pass == nil)
        #expect(!stub.seen.contains { $0.path == "handoff/take" })
    }

    @Test func aCheckedWaitStillRunsBeforeTheDeadline() async throws {
        let ready = Locked<Ready?>(nil)
        let client = try await Self.starter(Self.starterStub(ready))
        let now = Locked<TimeInterval>(1000)
        await client.setClock { now.value }
        let start = try await client.startLogin(deviceLabel: "iPhone", payload: Data())!
        now.value = 1000 + 299
        ready.value = try Self.approverAnswer(Self.secret(of: start), starter: Data(), payload: Data())
        #expect(try await client.waitForPass() == Data())
    }

    // MARK: approver

    static let secretA = hex("00112233445566778899")
    static let otherSlot = "zzzzzzzzzzzzzzzzzzzzz0"
    static let qr = "lbq2:" + slot + "." + Binding.crockford(secretA)
    static let typed = "ABCD-2345 " + "008J-4CT4-ANK7-F24S"

    /// The approver side: handoff/approve answers with `slotId`, `payload` and `tag`; handoff/confirm answers a new pass id.
    static func approverStub(slotId: String = slot, payload: String?, tag: String?) -> Stub {
        serverStub { seen in
            guard seen.path == "handoff/approve" else { return nil }
            return .init(body: json(["slotId": slotId, "deviceLabel": "Windows PC", "checkNumber": "42", "payload": payload, "tag": tag]))
        }
    }

    static func genuine(secret: Data = secretA, payload: String = "starter public key 1") -> (payload: String, tag: String) {
        (Binding.b64u(enc(payload)), Binding.tag(secret, Binding.starterInput(enc(payload))))
    }

    static func sawConfirm(_ stub: Stub) -> Stub.Seen? { stub.seen.last { $0.path == "handoff/confirm" } }

    @Test func aCheckedQrIsVerifiedBeforeConfirmAndConfirmedWithTheApproversTag() async throws {
        let g = Self.genuine()
        let stub = Self.approverStub(payload: g.payload, tag: g.tag)
        let client = try await signedInClient(stub)
        let sawPayload = Locked<Data?>(nil)
        let device = try await client.approveQr(Self.qr, payload: Self.enc("approver key")) { label, number, sp in
            sawPayload.value = sp
            return label == "Windows PC" && number == "42"
        }
        #expect(sawPayload.value == Self.enc("starter public key 1"))
        #expect(device?.passId == "pid-new")
        let confirm = try #require(Self.sawConfirm(stub))
        #expect(Set(confirm.json.keys) == ["slotId", "payload", "tag"])
        #expect(confirm.json["slotId"] as? String == slot)
        #expect(confirm.json["payload"] as? String == Binding.b64u(Self.enc("approver key")))
        let input = try Binding.approverInput(slotId: slot, payloadS: Self.enc("starter public key 1"), payloadA: Self.enc("approver key"))
        #expect(confirm.json["tag"] as? String == Binding.tag(Self.secretA, input))
        #expect(stub.seen.first { $0.path == "handoff/approve" }?.json as? [String: String] == ["slotId": slot])
        Self.expectSecretNowhere(stub, Self.secretA)
        #expect(try await client.linkedDevices().map(\.passId) == ["pid-new"])
    }

    @Test func noApproverPayloadConfirmsWithAnEmptyOneAndATag() async throws {
        let g = Self.genuine()
        let stub = Self.approverStub(payload: g.payload, tag: g.tag)
        let client = try await signedInClient(stub)
        _ = try await client.approveQr(Self.qr, payload: nil) { _, _, _ in true }
        let confirm = try #require(Self.sawConfirm(stub))
        #expect(confirm.json["payload"] as? String == "")
        let input = try Binding.approverInput(slotId: slot, payloadS: Self.enc("starter public key 1"), payloadA: Data())
        #expect(confirm.json["tag"] as? String == Binding.tag(Self.secretA, input))
    }

    @Test func aDeclinedCheckedHandoffNeverConfirms() async throws {
        let g = Self.genuine()
        let stub = Self.approverStub(payload: g.payload, tag: g.tag)
        let client = try await signedInClient(stub)
        #expect(try await client.approveQr(Self.qr, payload: nil) { _, _, _ in false } == nil)
        #expect(Self.sawConfirm(stub) == nil)
    }

    @Test func aQrWhoseApproveAnswerNamesAnotherSlotIsBindingFailedAndNeverConfirms() async throws {
        let g = Self.genuine()
        let stub = Self.approverStub(slotId: Self.otherSlot, payload: g.payload, tag: g.tag)
        let client = try await signedInClient(stub)
        let called = Locked(false)
        await #expect(throws: LoginBillingError(code: "binding_failed")) {
            _ = try await client.approveQr(Self.qr, payload: nil) { _, _, _ in called.value = true; return true }
        }
        #expect(!called.value && Self.sawConfirm(stub) == nil)
        #expect(try await client.linkedDevices().isEmpty)
    }

    @Test func aWrongOrMissingStarterTagIsBindingFailedBeforeConfirm() async throws {
        let g = Self.genuine()
        let other = Self.genuine(secret: Binding.newSecret())
        let cases: [(String, String?, String?)] = [
            ("tag of another secret", g.payload, other.tag),
            ("payload swapped", Binding.b64u(Self.enc("server's key")), g.tag),
            ("no tag", g.payload, nil),
            ("no payload", nil, g.tag),
            ("neither", nil, nil),
            ("malformed tag", g.payload, "!!"),
            ("approver-style tag", g.payload, Binding.tag(Self.secretA, Data("lbh1".utf8) + [2] + Self.enc("starter public key 1"))),
        ]
        for (name, payload, tag) in cases {
            let stub = Self.approverStub(payload: payload, tag: tag)
            let client = try await signedInClient(stub)
            let called = Locked(false)
            await #expect(throws: LoginBillingError(code: "binding_failed"), "\(name)") {
                _ = try await client.approveQr(Self.qr, payload: nil) { _, _, _ in called.value = true; return true }
            }
            #expect(!called.value && Self.sawConfirm(stub) == nil, "\(name)")
        }
    }

    @Test func theTypedFormSendsOnlyTheCodeAndKeepsTheSecret() async throws {
        let g = Self.genuine()
        let stub = Self.approverStub(payload: g.payload, tag: g.tag)
        let client = try await signedInClient(stub)
        let sawPayload = Locked<Data?>(nil)
        let device = try await client.approveQr(Self.typed.lowercased(), payload: Self.enc("approver key")) { _, _, sp in sawPayload.value = sp; return true }
        #expect(device != nil && sawPayload.value == Self.enc("starter public key 1"))
        #expect(stub.seen.first { $0.path == "handoff/approve" }?.json as? [String: String] == ["shortCode": "ABCD2345"])
        let input = try Binding.approverInput(slotId: slot, payloadS: Self.enc("starter public key 1"), payloadA: Self.enc("approver key"))
        #expect(Self.sawConfirm(stub)?.json["tag"] as? String == Binding.tag(Self.secretA, input))
        Self.expectSecretNowhere(stub, Self.secretA)
    }

    @Test func anUncheckedInputWithAnAnswerThatCarriesPayloadOrTagIsBindingFailed() async throws {
        let g = Self.genuine()
        for (payload, tag) in [(g.payload, g.tag), (g.payload, nil), (nil, g.tag)] as [(String?, String?)] {
            for input in ["lbq1:" + slot, "abcd-2345"] {
                let stub = Self.approverStub(payload: payload, tag: tag)
                let client = try await signedInClient(stub)
                let called = Locked(false)
                await #expect(throws: LoginBillingError(code: "binding_failed")) {
                    _ = try await client.approveQr(input, payload: nil) { _, _, _ in called.value = true; return true }
                }
                #expect(!called.value && Self.sawConfirm(stub) == nil)
            }
        }
    }

    @Test func aProductPayloadOnAnUncheckedInputIsBindingFailedBeforeAnyRequest() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        let before = stub.seen.count
        for input in ["lbq1:" + slot, "abcd-2345"] {
            await #expect(throws: LoginBillingError(code: "binding_failed")) {
                _ = try await client.approveQr(input, payload: Self.enc("x")) { _, _, _ in true }
            }
        }
        #expect(stub.seen.count == before)
        await #expect(throws: LoginBillingError(code: "bad_request")) {
            _ = try await client.approveQr(Self.qr, payload: Data(count: 1025)) { _, _, _ in true }
        }
        #expect(stub.seen.count == before)
    }

    @Test func theTwoArgumentApproveQrStaysAndConfirmsUncheckedHandoffsAsBefore() async throws {
        let stub = serverStub()
        let client = try await signedInClient(stub)
        let device = try await client.approveQr("lbq1:" + slot) { label, number in label == "Windows PC" && number == "42" }
        #expect(device?.passId == "pid-new")
        #expect(Self.sawConfirm(stub)?.json as? [String: String] == ["slotId": slot])
        #expect(Self.sawConfirm(stub)?.rawBody == #"{"slotId":"\#(slot)"}"#)
        // A checked input cannot be confirmed through it: there is no way to give a payload, and the checked answer is still verified.
        let g = Self.genuine()
        let checked = Self.approverStub(payload: g.payload, tag: g.tag)
        let c2 = try await signedInClient(checked)
        #expect(try await c2.approveQr(Self.qr) { _, _ in true } != nil)
        #expect(Self.sawConfirm(checked)?.json["tag"] != nil)
    }

    // MARK: 5. a routed code

    @Test func aRoutedCodeGivesTheApproverTheGenuinePayloadAndTheStarterRefusesTheOtherSlotsAnswer() async throws {
        let ready = Locked<Ready?>(nil)
        let starterStub = Self.starterStub(ready)
        let starter = try await Self.starter(starterStub)
        let start = try await starter.startLogin(deviceLabel: "iPhone", payload: Self.enc("starter key"))!
        let sent = try #require(starterStub.seen.first { $0.path == "handoff/start" }).json
        // The server copies the genuine payload and tag into a slot of its own and routes the typed code there.
        let approverStub = Self.approverStub(slotId: Self.otherSlot, payload: sent["payload"] as? String, tag: sent["tag"] as? String)
        let approver = try await signedInClient(approverStub)
        let routed = "WXYZ-6789 " + start.shortCode.dropFirst(10)
        let sawPayload = Locked<Data?>(nil)
        let device = try await approver.approveQr(routed, payload: Self.enc("approver key")) { _, _, sp in sawPayload.value = sp; return true }
        #expect(device != nil)
        #expect(sawPayload.value == Self.enc("starter key"))
        #expect(approverStub.seen.first { $0.path == "handoff/approve" }?.json as? [String: String] == ["shortCode": "WXYZ6789"])
        let confirm = try #require(Self.sawConfirm(approverStub)).json
        #expect(confirm["slotId"] as? String == Self.otherSlot)
        // The tag the approver made names the other slot: the starter, given that answer for its own slot, refuses it.
        ready.value = Ready(payload: confirm["payload"] as? String, tag: confirm["tag"] as? String)
        await #expect(throws: LoginBillingError(code: "binding_failed")) { try await starter.waitForPass() }
        #expect(await starter.pass == nil)
        // The tag is good for the other slot and for no other: the starter's check is what refuses it.
        let secret = try Self.secret(of: start)
        func input(_ id: String) throws -> Data { try Binding.approverInput(slotId: id, payloadS: Self.enc("starter key"), payloadA: Self.enc("approver key")) }
        #expect(Binding.verify(secret, try input(Self.otherSlot), tag: confirm["tag"] as? String))
        #expect(!Binding.verify(secret, try input(slot), tag: confirm["tag"] as? String))
    }

    // MARK: 6. no secret in descriptions

    @Test func theSecretIsInNoDescriptionOfTheStartOrOfAnError() async throws {
        let ready = Locked<Ready?>(nil)
        let client = try await Self.starter(Self.starterStub(ready))
        let start = try await client.startLogin(deviceLabel: "iPhone", payload: Self.enc("starter key"))!
        let secret = try Self.secret(of: start)
        let texts = [Binding.crockford(secret), Binding.b64u(secret), start.shortCode, start.qrPayload]
        var shown = [String(describing: start), String(reflecting: start), "\(start)"]
        var dumped = ""
        dump(start, to: &dumped)
        shown.append(dumped)
        ready.value = Ready(payload: Binding.b64u(Data()), tag: "AAAA")
        do { try await client.waitForPass(); Issue.record("expected binding_failed") } catch {
            shown += [String(describing: error), String(reflecting: error), error.localizedDescription, "\(error)"]
        }
        for line in shown { for t in texts { #expect(!line.contains(t), "\(line)") } }
        #expect(shown.contains { $0.contains("binding_failed") } && shown[0].contains("42"))
    }
}

extension LoginBillingClient {
    func setClock(_ now: @escaping @Sendable () -> TimeInterval) { monotonicNow = now }
}
