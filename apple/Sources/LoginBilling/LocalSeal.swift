import CryptoKit
import Foundation

// The local form's wire (contract 1.36 section 10; docs/local-form.md): sealed frames, the QR, and the one private-address rule.
// Pure: no socket here. Nothing of a key, a token or a proof goes into an error.

enum LocalSeal {
    /// A length over this is refused before the body is read.
    static let maxFrame = 16 * 1024

    private static func aad(_ id: String, _ direction: String) -> Data { Data("lbl2|\(id)|\(direction)".utf8) }

    /// 4-byte big-endian length, then nonce(12) || ciphertext || tag(16), AES-128-GCM under the QR's key.
    static func seal(_ plain: Data, key: Data, id: String, direction: String) throws -> Data {
        guard key.count == 16, let box = try? AES.GCM.seal(plain, using: SymmetricKey(data: key), authenticating: aad(id, direction)), let body = box.combined else {
            throw LoginBillingError(code: "sealed_invalid")
        }
        guard body.count <= maxFrame else { throw LoginBillingError(code: "frame_too_long") }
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
              let o = try? JSONSerialization.jsonObject(with: json) as? [String: Any], o["v"] as? Int == 1,
              let id = o["id"] as? String, Binding.fromCanonicalB64u(id)?.count == 16, // 1.48: canonical base64url
              let k = (o["k"] as? String).flatMap(Binding.fromCanonicalB64u), k.count == 16,
              let a = o["a"] as? [String], (1...4).contains(a.count), a.allSatisfy(allow),
              let p = o["p"] as? Int, (1...65535).contains(p) else { throw bad }
        let hash = o["h"] as? String
        guard o["h"] == nil || (hash.flatMap(Binding.fromCanonicalB64u)?.count == 32) else { throw bad }
        return LocalQR(id: id, key: k, addresses: a, port: UInt16(p), hash: hash)
    }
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
