import CryptoKit
import Foundation

// The local form's wire (contract 1.36 section 10; docs/local-form.md): sealed frames, the QR, and the one private-address rule.
// Pure: no socket here. Nothing of a key, a token or a proof goes into an error.

enum LocalSeal {
    /// A length over this is refused before the body is read.
    static let maxFrame = 16 * 1024

    private static func aad(_ id: String, _ direction: String) -> Data { Data("lbl2|\(id)|\(direction)".utf8) }

    /// nonce(12) || ciphertext || tag(16), AES-128-GCM under the QR's key: a frame's body (1.60: the return link carries it in base64url).
    static func sealBody(_ plain: Data, key: Data, id: String, direction: String) throws -> Data {
        guard key.count == 16, let box = try? AES.GCM.seal(plain, using: SymmetricKey(data: key), authenticating: aad(id, direction)), let body = box.combined else {
            throw LoginBillingError(code: "sealed_invalid")
        }
        guard body.count <= maxFrame else { throw LoginBillingError(code: "frame_too_long") }
        return body
    }

    /// 4-byte big-endian length, then the body.
    static func seal(_ plain: Data, key: Data, id: String, direction: String) throws -> Data {
        let body = try sealBody(plain, key: key, id: id, direction: direction)
        return Data([UInt8(body.count >> 24 & 255), UInt8(body.count >> 16 & 255), UInt8(body.count >> 8 & 255), UInt8(body.count & 255)]) + body
    }

    /// The body's length from a frame's 4 header bytes; frame_too_long before any body is read.
    static func bodyLength(_ header: Data) throws -> Int {
        let h = Array(header)
        guard h.count == 4 else { throw LoginBillingError(code: "sealed_invalid") }
        let n = Int(h[0]) << 24 | Int(h[1]) << 16 | Int(h[2]) << 8 | Int(h[3])
        guard n <= maxFrame else { throw LoginBillingError(code: "frame_too_long") }
        return n
    }

    static func open(body: Data, key: Data, id: String, direction: String) throws -> Data {
        guard key.count == 16, let box = try? AES.GCM.SealedBox(combined: body),
              let plain = try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad(id, direction)) else { throw LoginBillingError(code: "sealed_invalid") }
        return plain
    }

    /// A whole frame in hand (the vectors).
    static func open(frame: Data, key: Data, id: String, direction: String) throws -> Data {
        let n = try bodyLength(Data(frame.prefix(4)))
        guard frame.count == 4 + n else { throw LoginBillingError(code: "sealed_invalid") }
        return try open(body: Data(frame.dropFirst(4)), key: key, id: id, direction: direction)
    }
}

/// The only addresses this form uses: IPv4 10/8, 172.16/12, 192.168/16 and IPv6 fc00::/7. Never a global, shared (100.64/10), link-local or loopback one.
enum LocalAddress {
    static func isPrivate(_ text: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, text, &v4) == 1 {
            let b = withUnsafeBytes(of: &v4) { Array($0) }
            return b[0] == 10 || (b[0] == 172 && (16...31).contains(b[1])) || (b[0] == 192 && b[1] == 168)
        }
        if inet_pton(AF_INET6, text, &v6) == 1 { return withUnsafeBytes(of: &v6) { $0[0] & 0xFE == 0xFC } }
        return false
    }

    /// 1.61: an interface address of this device and its prefix length: a network this device is on.
    typealias Network = (address: String, prefix: Int)

    private static func bytes(_ text: String) -> [UInt8]? {
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, text, &v4) == 1 { return withUnsafeBytes(of: &v4) { Array($0) } }
        if inet_pton(AF_INET6, text, &v6) == 1 { return withUnsafeBytes(of: &v6) { Array($0) } }
        return nil
    }

    /// 1.61: whether `address` is inside `network`: the same family and the same leading `prefix` bits.
    /// 1.61 (0.25.1): whether `address` is one of the phone's own interface addresses (the same bytes): a join code with such an address names a wanting app on this same phone.
    static func isOwn(_ address: String, _ networks: [Network]) -> Bool {
        guard let x = bytes(address) else { return false }
        return networks.contains { bytes($0.address) == x }
    }

    static func inside(_ address: String, _ network: Network) -> Bool {
        guard let x = bytes(address), let y = bytes(network.address), x.count == y.count else { return false }
        var bits = min(max(network.prefix, 0), x.count * 8)
        for (a, b) in zip(x, y) where bits > 0 {
            let mask = UInt8(truncatingIfNeeded: 0xFF << (8 - min(bits, 8)))
            if a & mask != b & mask { return false }
            bits -= 8
        }
        return true
    }

    /// 1.61: the code a phone gives when no address of the QR answered: the platform's refusal first, then not_answering when an address is inside a network the phone is on, else unreachable_same_wifi.
    static func noConnectionCode(_ addresses: [String], networks: [Network], denied: Bool) -> String {
        if denied { return "local_network_denied" }
        return addresses.contains { a in networks.contains { inside(a, $0) } } ? "not_answering" : "unreachable_same_wifi"
    }

    /// 0.28.2 (1.61): the prefix length of a netmask sockaddr, counted from its address bytes (sin_addr at offset 4, sin6_addr at offset 8) and only up to the sockaddr's own sa_len:
    /// BSD's netmask sockaddrs are cut short (sa_len covers the last non-zero byte, even 0), so a byte past it is zero. No text conversion: getnameinfo fails on a short mask.
    /// `family` is the interface address's (a netmask's own family can be 0). A contiguous mask is the count of its leading one bits.
    static func prefixLength(ofNetmask m: UnsafePointer<sockaddr>, family: Int32) -> Int {
        let (offset, size) = family == AF_INET6 ? (MemoryLayout<sockaddr_in6>.offset(of: \.sin6_addr)!, 16) : (MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)!, 4)
        let have = max(0, min(Int(m.pointee.sa_len) - offset, size))
        let raw = UnsafeRawPointer(m)
        var bits = 0
        for i in 0..<have {
            let b = raw.load(fromByteOffset: offset + i, as: UInt8.self)
            bits += (~b).leadingZeroBitCount
            if b != 0xFF { break }
        }
        return bits
    }

    /// 1.61: this device's own up, non-loopback interface addresses with their prefix lengths, IPv4 and IPv6. An interface is kept whenever its address is (0.28.2); with no netmask at all the prefix is the whole address.
    static func networks() -> [Network] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        func text(_ a: UnsafePointer<sockaddr>) -> String? {
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(a, socklen_t(a.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
            return String(String(cString: host).split(separator: "%").first ?? "")
        }
        var found: [Network] = []
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let i = p.pointee
            guard let a = i.ifa_addr, Int32(i.ifa_flags) & IFF_UP != 0, Int32(i.ifa_flags) & IFF_LOOPBACK == 0, a.pointee.sa_family == UInt8(AF_INET) || a.pointee.sa_family == UInt8(AF_INET6),
                  let address = text(a) else { continue }
            let family = Int32(a.pointee.sa_family)
            found.append((address, i.ifa_netmask.map { prefixLength(ofNetmask: $0, family: family) } ?? (family == AF_INET6 ? 128 : 32)))
        }
        return found
    }

    /// 0.28.2: what the phone tells when it ends with not_answering or unreachable_same_wifi after a failed LAN try: counts only (the phone's networks by family, the QR's addresses, how many are inside a network, the platform's refusal),
    /// never an address, a prefix or an interface name. It tells an empty list of phone networks (the library found none) from a phone that is on another network.
    static func diagnostic(_ addresses: [String], networks: [Network], denied: Bool) -> String {
        let v4 = networks.filter { bytes($0.address)?.count == 4 }.count, v6 = networks.filter { bytes($0.address)?.count == 16 }.count
        let inside = addresses.filter { a in networks.contains { Self.inside(a, $0) } }.count
        return "phone networks v4=\(v4) v6=\(v6), qr addresses \(addresses.count), inside \(inside), denied \(denied)"
    }

    /// 1.51: interfaces whose names mark them virtual or bridged (containers, VMs, VPNs): their addresses go last.
    static let virtualInterfaces = ["docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "bridge", "tun", "tap", "utun"]

    /// 1.51 (0.22.2): the order the QR takes its (at most four) addresses in, by reachability, not by list order: the address the default route leaves from first,
    /// then the other interfaces, virtual and bridge interfaces last; IPv4 before IPv6 within each.
    static func byReach(_ found: [(address: String, interface: String)], route: Set<String>) -> [String] {
        func rank(_ f: (address: String, interface: String)) -> (Int, Int, Int) {
            (route.contains(f.address) ? 0 : 1, virtualInterfaces.contains { f.interface.hasPrefix($0) } ? 1 : 0, f.address.contains(":") ? 1 : 0)
        }
        var seen = Set<String>()
        return found.enumerated().sorted { a, b in
            let (x, y) = (rank(a.element), rank(b.element))
            return (x.0, x.1, x.2, a.offset) < (y.0, y.1, y.2, b.offset)
        }.map(\.element.address).filter { seen.insert($0).inserted }
    }

    /// The address the default route leaves from: a UDP socket "connected" to a public address (nothing is sent) and its local address read; empty when it cannot be told.
    static func routeAddresses() -> Set<String> {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return [] }
        defer { close(fd) }
        var to = sockaddr_in()
        to.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); to.sin_family = sa_family_t(AF_INET); to.sin_port = in_port_t(9).bigEndian
        inet_pton(AF_INET, "8.8.8.8", &to.sin_addr)
        let connected = withUnsafePointer(to: &to) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        guard connected == 0 else { return [] }
        var local = sockaddr_in(); var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        guard withUnsafeMutablePointer(to: &local, { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }) == 0 else { return [] }
        var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &local.sin_addr, &text, socklen_t(text.count)) != nil else { return [] }
        let address = String(cString: text)
        return address == "0.0.0.0" ? [] : [address]
    }

    /// This device's own up, non-loopback private addresses, by reachability (1.51); the request takes four and logs the count it leaves out.
    static func current() -> [String] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var found: [(address: String, interface: String)] = []
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let i = p.pointee
            guard let a = i.ifa_addr, Int32(i.ifa_flags) & IFF_UP != 0, Int32(i.ifa_flags) & IFF_LOOPBACK == 0, a.pointee.sa_family == UInt8(AF_INET) || a.pointee.sa_family == UInt8(AF_INET6) else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(a, socklen_t(a.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let text = String(String(cString: host).split(separator: "%").first ?? "")
            if isPrivate(text) { found.append((text, String(cString: i.ifa_name))) }
        }
        return byReach(found, route: routeAddresses())
    }
}

/// What a QR carries (lbq4:). key is the one-time AES-128 key.
struct LocalQR: Equatable, Sendable {
    let id: String
    let key: Data
    let addresses: [String]
    let port: UInt16
    /// base64url SHA-256 of the wanting device's token sent in the hello.
    let hash: String?

    static let prefix = "lbq4:"
    /// 1.49 (11.12): the QR is the library's link, so the phone's own camera opens the product's app; the lbq4 text is in the fragment and never reaches a server.
    static let joinPrefix = "https://login-billing.kitepon.dev/join/"

    static func appIdFits(_ s: Substring) -> Bool {
        (1...128).contains(s.count) && s.unicodeScalars.allSatisfy { ($0.isASCII && (CharacterSet.alphanumerics.contains($0))) || $0 == "." || $0 == "_" || $0 == "-" }
    }

    /// The text after "#" of the library's join link; nil when text is not that link (the app id fits a path segment, the fragment is there).
    static func fragment(of text: String) -> Substring? {
        guard text.hasPrefix(joinPrefix) else { return nil }
        let rest = text.dropFirst(joinPrefix.count)
        guard let hash = rest.firstIndex(of: "#"), appIdFits(rest[..<hash]) else { return nil }
        return rest[rest.index(after: hash)...]
    }

    /// The join link when the app id fits a path segment, else the bare lbq4 text.
    static func link(appId: String?, _ lbq4: String) -> String {
        guard let appId, appIdFits(Substring(appId)) else { return lbq4 }
        return joinPrefix + appId + "#" + lbq4
    }

    func encoded() -> String {
        var o: [String: Any] = ["v": 1, "id": id, "k": Binding.b64u(key), "a": addresses, "p": Int(port)]
        if let hash { o["h"] = hash }
        return Self.prefix + Binding.b64u((try? JSONSerialization.data(withJSONObject: o)) ?? Data())
    }

    /// `allow` is the address rule (tests widen it to 127.0.0.1 only).
    static func parse(_ text: String, allow: (String) -> Bool = LocalAddress.isPrivate) throws -> LocalQR {
        let bad = LoginBillingError(code: "qr_invalid")
        var body = Substring(text)
        if text.hasPrefix(joinPrefix) { // 1.49: the join link's fragment is the lbq4 text; the bare text is still taken
            guard let fragment = fragment(of: text) else { throw bad }
            body = fragment
        }
        guard body.hasPrefix(prefix), let json = Binding.fromB64u(String(body.dropFirst(prefix.count))),
              let o = try? JSONSerialization.jsonObject(with: json) as? [String: Any], let qr = fields(o, allow: allow, withHash: true) else { throw bad }
        return qr
    }

    /// The fields the lbq4 text and the 1.60 code share (v, id, k, a, p), and the QR's hash when `withHash`; nil is qr_invalid.
    static func fields(_ o: [String: Any], allow: (String) -> Bool, withHash: Bool) -> LocalQR? {
        guard o["v"] as? Int == 1,
              let id = o["id"] as? String, Binding.fromCanonicalB64u(id)?.count == 16, // 1.48: canonical base64url
              let k = (o["k"] as? String).flatMap(Binding.fromCanonicalB64u), k.count == 16,
              let a = o["a"] as? [String], (1...4).contains(a.count), a.allSatisfy(allow),
              let p = o["p"] as? Int, (1...65535).contains(p) else { return nil }
        let hash = withHash ? o["h"] as? String : nil
        guard !withHash || o["h"] == nil || (hash.flatMap(Binding.fromCanonicalB64u)?.count == 32) else { return nil }
        return LocalQR(id: id, key: k, addresses: a, port: UInt16(p), hash: hash)
    }
}

/// 1.60: what a join code carries: the QR's fields (no hash), the hello's token, device key and role, and the wanting app's own app id (nil: no return link). The text holds the identity token.
struct LocalCode: Equatable, Sendable {
    let qr: LocalQR
    let token: String
    let deviceKey: String?
    let role: String?
    let wantingAppId: String?

    var identityNonce: String {
        guard let deviceKey, let role else { return localNonce(prefix: "lbl2", id: qr.id) }
        return Self.identityNonce(id: qr.id, deviceKey: deviceKey, role: role)
    }

    static func identityNonce(id: String, deviceKey: String, role: String) -> String {
        localNonce(prefix: "lbl2-code", id: id + "|" + deviceKey + "|" + role)
    }

    static let prefix = "lbc1:"

    /// The code text for the join link of `parentAppId`; nil when it does not fit an app id (a code needs the link). `token`, `deviceKey` and `role` are the hello's.
    static func make(parentAppId: String?, id: String, key: Data, addresses: [String], port: UInt16, token: String, deviceKey: String?, role: String?, wantingAppId: String?) -> String? {
        guard let parentAppId, LocalQR.appIdFits(Substring(parentAppId)) else { return nil }
        var o: [String: Any] = ["v": 1, "id": id, "k": Binding.b64u(key), "a": addresses, "p": Int(port), "t": token]
        if let deviceKey, let role { o["dk"] = deviceKey; o["r"] = role }
        if let wantingAppId, LocalQR.appIdFits(Substring(wantingAppId)) { o["w"] = wantingAppId }
        return LocalQR.joinPrefix + parentAppId + "#" + prefix + Binding.b64u((try? JSONSerialization.data(withJSONObject: o)) ?? Data())
    }

    /// The phone's reading of a join code (the join link whose fragment is lbc1:, no bare form); anything else is qr_invalid.
    static func parse(_ text: String, allow: (String) -> Bool = LocalAddress.isPrivate) throws -> LocalCode {
        let bad = LoginBillingError(code: "qr_invalid")
        guard let fragment = LocalQR.fragment(of: text), fragment.hasPrefix(prefix), let json = Binding.fromB64u(String(fragment.dropFirst(prefix.count))),
              let o = try? JSONSerialization.jsonObject(with: json) as? [String: Any], let qr = LocalQR.fields(o, allow: allow, withHash: false),
              let t = o["t"] as? String, case let parts = t.split(separator: ".", omittingEmptySubsequences: false), parts.count == 3, parts.allSatisfy({ !$0.isEmpty }) else { throw bad }
        // dk and r come together or not at all; dk is a point and r a role
        guard (o["dk"] == nil) == (o["r"] == nil) else { throw bad }
        let dk = o["dk"] as? String, role = o["r"] as? String
        guard o["dk"] == nil || (dk.map(isPoint) == true && (role == "parent" || role == "child")) else { throw bad }
        let w = o["w"] as? String
        guard o["w"] == nil || w.map({ LocalQR.appIdFits(Substring($0)) }) == true else { throw bad }
        return LocalCode(qr: qr, token: t, deviceKey: dk, role: role, wantingAppId: w)
    }

    private static func isPoint(_ text: String) -> Bool {
        Binding.fromCanonicalB64u(text).map { $0.count == 65 && (try? P256.Signing.PublicKey(x963Representation: $0)) != nil } ?? false
    }

    static func accepts(_ text: String) -> Bool { (try? parse(text)) != nil }
}

/// 1.60: what a return link carries: the request id and the sealed reply (nonce || ciphertext || tag).
struct LocalReturn: Equatable, Sendable {
    let id: String
    let sealed: Data

    static let prefix = "lbr1:"

    /// The return link of the wanting app `wantingAppId`: the reply sealed under the request's one-time key, in base64url.
    static func link(wantingAppId: String, id: String, key: Data, reply: Data) throws -> String {
        LocalQR.joinPrefix + wantingAppId + "#" + prefix + id + "." + Binding.b64u(try LocalSeal.sealBody(reply, key: key, id: id, direction: "reply"))
    }

    /// The wanting device's reading of a return link (the join link whose fragment is lbr1:<id>.<sealed>); anything else is qr_invalid.
    static func parse(_ text: String) throws -> LocalReturn {
        let bad = LoginBillingError(code: "qr_invalid")
        guard let fragment = LocalQR.fragment(of: text), fragment.hasPrefix(prefix) else { throw bad }
        let parts = fragment.dropFirst(prefix.count).split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 2, Binding.fromCanonicalB64u(parts[0])?.count == 16,
              let sealed = Binding.fromCanonicalB64u(parts[1]), (28...LocalSeal.maxFrame).contains(sealed.count) else { throw bad }
        return LocalReturn(id: parts[0], sealed: sealed)
    }

    static func accepts(_ text: String) -> Bool { (try? parse(text)) != nil }
}

/// 1.59: the browser's own consent to be admitted: its signature `s` (base64url of 64 bytes) with its key over lbk1/admit-consent/<appId>/<key>/<id>/<exp>. The phone carries it unchanged; the server checks it.
public struct AdmitConsent: Codable, Equatable, Sendable {
    public let id: String
    public let exp: Int64
    public let s: String
    public init(id: String, exp: Int64, s: String) { self.id = id; self.exp = exp; self.s = s }
}

/// 1.57: what a browser's QR carries: lbw1:<id>.<key>.<provider>.<exp>.<s>.<token> in the join link's fragment (1.59: with the browser's consent exp and s), never bare. The browser's role is always child.
struct BrowserQR: Equatable, Sendable {
    /// The app id of the join link.
    let appId: String
    /// base64url of 16 bytes.
    let id: String
    /// The browser's public key: base64url of its 65-byte P-256 point.
    let key: String
    let provider: String
    /// 1.59: the browser's own consent, carried unchanged to keys/admit.
    let consent: AdmitConsent
    /// The identity token; it holds two dots.
    let token: String

    static let prefix = "lbw1:"

    /// What the token's nonce claim must be: base64url SHA-256 of "lbw1|" + id + "|" + key.
    var nonce: String { localNonce(prefix: "lbw1", id: id + "|" + key) }

    static func parse(_ text: String) throws -> BrowserQR {
        let bad = LoginBillingError(code: "qr_invalid")
        guard let fragment = LocalQR.fragment(of: text), fragment.hasPrefix(prefix) else { throw bad }
        let f = fragment.dropFirst(prefix.count).split(separator: ".", maxSplits: 5, omittingEmptySubsequences: false).map(String.init)
        guard f.count == 6, Binding.fromCanonicalB64u(f[0])?.count == 16,
              let point = Binding.fromCanonicalB64u(f[1]), point.count == 65, (try? P256.Signing.PublicKey(x963Representation: point)) != nil,
              f[2] == "google" || f[2] == "apple",
              f[3].range(of: "^[1-9][0-9]{0,14}$", options: .regularExpression) != nil, let exp = Int64(f[3]),
              Binding.fromCanonicalB64u(f[4])?.count == 64 else { throw bad }
        let parts = f[5].split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty && Binding.fromB64u(String($0)) != nil }) else { throw bad }
        let rest = text.dropFirst(LocalQR.joinPrefix.count)
        let appId = String(rest[..<rest.firstIndex(of: "#")!])
        return BrowserQR(appId: appId, id: f[0], key: f[1], provider: f[2], consent: AdmitConsent(id: f[0], exp: exp, s: f[4]), token: f[5])
    }

    static func accepts(_ text: String) -> Bool { (try? parse(text)) != nil }
}
