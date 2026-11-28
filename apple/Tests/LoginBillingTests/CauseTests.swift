import Foundation
import Network
import Testing
@testable import LoginBilling

/// Contract 1.61: what the phone tells when it cannot reach the wanting device: three causes, told apart, and their texts (vectors/words.json).
@Suite struct CauseTests {
    private static let wanting = "dev.example.wanting"
    private static let elsewhere: [LocalAddress.Network] = [("10.9.9.9", 24)]
    private static let denies: @Sendable (String, UInt16, TimeInterval) async throws -> LocalChannel = { _, _, _ in throw LoginBillingError(code: "local_network_denied") }

    private func phone(networks: [LocalAddress.Network]? = LF.loopback, codeWait: TimeInterval = 5, log: (@Sendable (String) -> Void)? = nil, connect: (@Sendable (String, UInt16, TimeInterval) async throws -> LocalChannel)? = nil) async throws -> LocalForm {
        let d = LF.device(purchases: LF.purchase(), log: log, codeWait: codeWait, networks: networks, connect: connect)
        try await d.signInLocal("google")
        return d
    }

    /// A QR and a code of one request, both naming `port` on 127.0.0.1.
    private func request(appId: String? = wanting, port: UInt16) async throws -> (qr: String, code: String) {
        let r = try await LF.device(appId: appId).makeRequest(provider: "google", parentAppId: "dev.example.parent")
        let c = try LocalCode.parse(r.code!, allow: LF.allow)
        let qr = LocalQR(id: c.qr.id, key: c.qr.key, addresses: ["127.0.0.1"], port: port, hash: nil).encoded()
        let code = LocalCode.make(parentAppId: "dev.example.parent", id: c.qr.id, key: c.qr.key, addresses: ["127.0.0.1"], port: port, token: c.token, deviceKey: c.deviceKey, role: c.role, wantingAppId: c.wantingAppId)!
        return (qr, code)
    }

    private func cause(_ answered: LocalAnswer) -> String? { if case .returnLink(_, let cause) = answered { return cause } else { return "not a link: \(answered)" } }

    @Test func insideNetworkComparesTheFamilyAndThePrefixBits() {
        #expect(LocalAddress.inside("192.168.1.20", ("192.168.1.7", 24)))
        #expect(!LocalAddress.inside("192.168.2.20", ("192.168.1.7", 24)))
        #expect(LocalAddress.inside("192.168.2.20", ("192.168.1.7", 16)))
        #expect(LocalAddress.inside("10.0.0.130", ("10.0.0.129", 25)) && !LocalAddress.inside("10.0.0.5", ("10.0.0.129", 25)))
        #expect(LocalAddress.inside("fd12:3456:789a::5", ("fd12:3456:789a::1", 64)) && !LocalAddress.inside("fd12:3456:789b::5", ("fd12:3456:789a::1", 64)))
        #expect(!LocalAddress.inside("192.168.1.20", ("fd12:3456:789a::1", 64))) // another family
        #expect(LocalAddress.inside("8.8.8.8", ("1.2.3.4", 0))) // a /0 holds everything of its family
        #expect(!LocalAddress.inside("not an address", ("1.2.3.4", 0)))
    }

    @Test func theLiveNetworksAreInterfaceAddressesWithAPrefix() {
        for n in LocalAddress.networks() { #expect(LocalAddress.inside(n.address, n) && (1...128).contains(n.prefix), "a live interface has a real prefix, not 0") }
    }

    /// 0.28.2, on the real machine (the Mac runner): the networks are not empty, and hold every private address this machine gives for the QR and the address the default route leaves from.
    /// The empty list of v0.28.1 passed the test above; this one cannot be passed by it.
    @Test func theLiveNetworksHoldTheAddressesTheQrIsMadeFromAndTheRouteAddress() {
        let nets = Set(LocalAddress.networks().map(\.address))
        let route = LocalAddress.routeAddresses(), qr = LocalAddress.current()
        for a in qr + route { #expect(nets.contains(a), "networks() lost an address of this machine") }
        if !(qr + route).isEmpty { #expect(!nets.isEmpty) }
    }

    /// A netmask sockaddr as BSD makes it: sa_len short, family 0, every byte past sa_len garbage (0xFF) that must not count.
    private func prefix(len: Int, _ bytes: [UInt8], v6: Bool = false) -> Int {
        let size = MemoryLayout<sockaddr_in6>.size
        let raw = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: 8)
        defer { raw.deallocate() }
        raw.initializeMemory(as: UInt8.self, repeating: 0xFF, count: size)
        raw.storeBytes(of: UInt8(len), as: UInt8.self)
        raw.storeBytes(of: 0, toByteOffset: 1, as: UInt8.self)
        for (i, b) in bytes.enumerated() { raw.storeBytes(of: b, toByteOffset: (v6 ? 8 : 4) + i, as: UInt8.self) }
        return LocalAddress.prefixLength(ofNetmask: raw.assumingMemoryBound(to: sockaddr.self), family: v6 ? AF_INET6 : AF_INET)
    }

    @Test func aShortNetmaskSockaddrIsCountedFromItsBytesAndNeverThroughText() {
        #expect(prefix(len: 0, []) == 0) // /0: sa_len 0, nothing to read
        #expect(prefix(len: 4, []) == 0) // up to the address and no further
        #expect(prefix(len: 5, [255]) == 8) // 255.0.0.0 cut after its first byte; the 0xFF past sa_len does not count
        #expect(prefix(len: 6, [255, 255]) == 16)
        #expect(prefix(len: 7, [255, 255, 0]) == 16) // an explicit zero byte inside sa_len ends the count
        #expect(prefix(len: 8, [255, 255, 255, 0]) == 24)
        #expect(prefix(len: 8, [255, 255, 255, 128]) == 25)
        #expect(prefix(len: 16, [255, 255, 255, 255]) == 32) // full length
        #expect(prefix(len: 5, [0]) == 0)
        #expect(prefix(len: 16, [255, 255, 255, 255, 255, 255, 255, 255], v6: true) == 64) // sa_len covers 8 of the 16 address bytes; the rest is zero
        #expect(prefix(len: 18, [255, 255, 255, 255, 255, 255, 255, 255, 255, 0xF0], v6: true) == 76)
        #expect(prefix(len: 28, Array(repeating: 255, count: 16), v6: true) == 128)
    }

    @Test func theDiagnosticIsCountsOnlyAndTellsNoNetworksFromAnotherNetwork() {
        let qr = ["192.168.1.20", "fd12:3456:789a::5"]
        #expect(LocalAddress.diagnostic(qr, networks: [], denied: false) == "phone networks v4=0 v6=0, qr addresses 2, inside 0, denied false")
        #expect(LocalAddress.diagnostic(qr, networks: [("10.9.9.9", 24)], denied: false) == "phone networks v4=1 v6=0, qr addresses 2, inside 0, denied false")
        let line = LocalAddress.diagnostic(qr, networks: [("192.168.1.7", 24), ("fd12:3456:789a::1", 64)], denied: true)
        #expect(line == "phone networks v4=1 v6=1, qr addresses 2, inside 2, denied true")
        #expect(!line.contains("192.168") && !line.contains("fd12") && !line.contains("24"))
    }

    @Test func theCodeOfNoConnectionIsDeniedThenNotAnsweringThenUnreachable() {
        let lan: [LocalAddress.Network] = [("192.168.1.7", 24)]
        #expect(LocalAddress.noConnectionCode(["192.168.1.20"], networks: lan, denied: true) == "local_network_denied") // denied wins over a network that holds the address
        #expect(LocalAddress.noConnectionCode(["10.0.0.5", "192.168.1.20"], networks: lan, denied: false) == "not_answering") // one address inside is enough
        #expect(LocalAddress.noConnectionCode(["192.168.2.20"], networks: lan, denied: false) == "unreachable_same_wifi")
        #expect(LocalAddress.noConnectionCode(["192.168.1.20"], networks: [], denied: false) == "unreachable_same_wifi")
    }

    @Test func theWordsAreTheVectors() throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while dir.path != "/", !FileManager.default.fileExists(atPath: dir.appending(path: "vectors/words.json").path) { dir.deleteLastPathComponent() }
        let codes = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: dir.appending(path: "vectors/words.json"))) as? [String: Any])["codes"] as! [String: [String: String]]
        #expect(Set(codes.keys) == ["local_network_denied", "not_answering", "unreachable_same_wifi"])
        for (code, v) in codes { #expect(LocalWords.ja(code) == v["ja"], Comment(rawValue: code)) }
        // 0.25.2: the Owner's ruling of 2026-11-24, 「Wi-Fiという表現は間違っていますね」: a wired PC on the same LAN qualifies, so no text says Wi-Fi
        for code in codes.keys { #expect(!(LocalWords.ja(code) ?? "").localizedCaseInsensitiveContains("Wi-Fi") && !(LocalWords.ja(code) ?? "").localizedCaseInsensitiveContains("WiFi"), Comment(rawValue: code)) }
        #expect(LocalWords.ja("unreachable_same_wifi") == "QRを出している端末と、同じネットワーク（同じLAN）につながっていません。両方を同じネットワークにつないでから、新しいQRを出して、もう一度読んでください。")
        #expect(LocalWords.ja("request_gone") == nil)
    }

    /// The platform's two ways of refusing: the DNS-SD policy error and (TN3179) a connect that waits with the path's reason localNetworkDenied. The live permission cannot be tried over ssh.
    @Test func everyWayThePlatformReportsTheRefusalIsLocalNetworkDenied() {
        #expect(localNetworkError(.dns(-65570)).code == "local_network_denied")
        #expect(localNetworkError(.posix(.ECONNREFUSED), reason: .localNetworkDenied).code == "local_network_denied")
        #expect(localNetworkError(.posix(.ECONNREFUSED), reason: .notAvailable).code == "unreachable_same_wifi")
        #expect(localNetworkError(.posix(.ETIMEDOUT)).code == "unreachable_same_wifi")
    }

    // MARK: the QR path: the failure is the code itself

    @Test func theThreeCausesOnTheQrPath() async throws {
        let (qr, _) = try await request(port: try await Peer.deadPort())
        #expect(await LF.code { _ = try await phone().answer(qr: qr, confirm: { true }) } == "not_answering")
        #expect(await LF.code { _ = try await phone(networks: Self.elsewhere).answer(qr: qr, confirm: { true }) } == "unreachable_same_wifi")
        #expect(await LF.code { _ = try await phone(networks: []).answer(qr: qr, confirm: { true }) } == "unreachable_same_wifi")
        #expect(await LF.code { _ = try await phone(connect: Self.denies).answer(qr: qr, confirm: { true }) } == "local_network_denied") // wins over a network that holds the address
    }

    // 0.28.2: the error says what the library saw, in counts only
    private func detail(_ body: () async throws -> Void) async -> String? {
        do { try await body(); return "no error" } catch let e as LoginBillingError { return e.detail } catch { return "other:\(error)" }
    }

    @Test func theQrPathCarriesTheCountsAsTheErrorsDetailAndLogsThemToo() async throws {
        let (qr, _) = try await request(port: try await Peer.deadPort())
        let log = Locked<[String]>([])
        let sink: @Sendable (String) -> Void = { line in log.value.append(line) }
        #expect(await detail { _ = try await phone(networks: Self.elsewhere, log: sink).answer(qr: qr, confirm: { true }) } == "phone networks v4=1 v6=0, qr addresses 1, inside 0, denied false")
        #expect(await detail { _ = try await phone(networks: [], log: sink).answer(qr: qr, confirm: { true }) } == "phone networks v4=0 v6=0, qr addresses 1, inside 0, denied false")
        #expect(await detail { _ = try await phone(log: sink).answer(qr: qr, confirm: { true }) } == "phone networks v4=1 v6=0, qr addresses 1, inside 1, denied false") // not_answering
        #expect(await detail { _ = try await phone(log: sink, connect: Self.denies).answer(qr: qr, confirm: { true }) } == nil) // the platform's refusal needs no counts
        #expect(log.value.count == 3 && log.value[0].hasPrefix("login-billing local: unreachable_same_wifi: phone networks v4=1"), "\(log.value)")
        for l in log.value { #expect(!l.contains("127.0.0.1") && !l.contains("10.9.9.9")) }
    }

    // MARK: the code path: the cause rides beside the return link

    @Test func theCodePathLogsTheCountsBesideTheReturnLink() async throws {
        let (_, code) = try await request(port: try await Peer.deadPort())
        let log = Locked<[String]>([])
        let sink: @Sendable (String) -> Void = { line in log.value.append(line) }
        #expect(cause(try await phone(networks: Self.elsewhere, log: sink).answer(qr: code, confirm: { true })) == "unreachable_same_wifi")
        #expect(cause(try await phone(log: sink).answer(qr: code, confirm: { true })) == "not_answering")
        #expect(log.value == ["login-billing local: unreachable_same_wifi: phone networks v4=1 v6=0, qr addresses 1, inside 0, denied false",
                              "login-billing local: not_answering: phone networks v4=1 v6=0, qr addresses 1, inside 1, denied false"])
    }

    @Test func theThreeCausesOnTheCodePath() async throws {
        let (_, code) = try await request(port: try await Peer.deadPort())
        #expect(cause(try await phone().answer(qr: code, confirm: { true })) == "not_answering")
        #expect(cause(try await phone(networks: Self.elsewhere).answer(qr: code, confirm: { true })) == "unreachable_same_wifi")
        #expect(cause(try await phone(connect: Self.denies).answer(qr: code, confirm: { true })) == "local_network_denied")
    }

    // 1.61 (0.25.1): an address of the code is the phone's own: the wanting app is on this phone: no LAN try, no wait, no cause
    @Test func aCodeOfThisVeryPhoneIsAReturnLinkAtOnceWithNoLanTryAndNoCause() async throws {
        let calls = Locked(0)
        let counting: @Sendable (String, UInt16, TimeInterval) async throws -> LocalChannel = { _, _, _ in calls.value += 1; throw LoginBillingError(code: "unreachable_same_wifi") }
        let (_, code) = try await request(port: try await Peer.deadPort())
        let own: [LocalAddress.Network] = [("127.0.0.1", 8)]
        let started = Date()
        #expect(cause(try await phone(networks: own, connect: counting).answer(qr: code, confirm: { true })) == nil)
        #expect(calls.value == 0, "no connect was made")
        #expect(Date().timeIntervalSince(started) < 3)
        // a PC on the same network: its address is in the phone's network and is not the phone's own: the LAN is tried
        #expect(cause(try await phone(networks: LF.loopback, connect: counting).answer(qr: code, confirm: { true })) == "not_answering")
        #expect(calls.value == 1)
        // no way back: nothing to give
        let (_, noW) = try await request(appId: nil, port: try await Peer.deadPort())
        #expect(await LF.code { _ = try await phone(networks: own, connect: counting).answer(qr: noW, confirm: { true }) } == "qr_invalid")
        #expect(LocalAddress.isOwn("127.0.0.1", own) && !LocalAddress.isOwn("127.0.0.2", own) && !LocalAddress.isOwn("not an address", own))
    }

    @Test func withNoWantingAppTheCauseIsThrownAsTheCode() async throws {
        let (_, code) = try await request(appId: nil, port: try await Peer.deadPort())
        #expect(await LF.code { _ = try await phone().answer(qr: code, confirm: { true }) } == "not_answering")
        #expect(await LF.code { _ = try await phone(networks: Self.elsewhere).answer(qr: code, confirm: { true }) } == "unreachable_same_wifi")
        #expect(await LF.code { _ = try await phone(connect: Self.denies).answer(qr: code, confirm: { true }) } == "local_network_denied")
    }

    @Test func aWantingDeviceThatReadsTheReplyAndNeverSaysTakenIsNotAnswering() async throws {
        let (_, code) = try await request(port: 1)
        let c = try LocalCode.parse(code, allow: LF.allow)
        let slow = try await Peer.start { channel in
            _ = try? await channel.readFrame()
            if let hello = try? LocalSeal.seal(Data("{\"v\":1}".utf8), key: c.qr.key, id: c.qr.id, direction: "hello") { try? await channel.send(hello) }
            _ = try? await channel.readFrame()
            try? await Task.sleep(nanoseconds: 20_000_000_000)
        }
        defer { slow.listener.cancel() }
        let moved = LocalCode.make(parentAppId: "dev.example.parent", id: c.qr.id, key: c.qr.key, addresses: ["127.0.0.1"], port: slow.port, token: c.token, deviceKey: c.deviceKey, role: c.role, wantingAppId: c.wantingAppId)!
        #expect(cause(try await phone(codeWait: 0.4).answer(qr: moved, confirm: { true })) == "not_answering")
    }
}
