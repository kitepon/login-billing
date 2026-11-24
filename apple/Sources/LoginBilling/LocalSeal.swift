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

    /// This device's own up, non-loopback private addresses, at most `limit`.
    static func current(limit: Int = 4) -> [String] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var out: [String] = []
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let i = p.pointee
            guard let a = i.ifa_addr, Int32(i.ifa_flags) & IFF_UP != 0, Int32(i.ifa_flags) & IFF_LOOPBACK == 0, a.pointee.sa_family == UInt8(AF_INET) || a.pointee.sa_family == UInt8(AF_INET6) else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(a, socklen_t(a.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let text = String(cString: host)
            if isPrivate(text), !out.contains(text) { out.append(text) }
        }
        return Array(out.prefix(limit))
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
        var text = Substring(text)
        if text.hasPrefix(joinPrefix) { // 1.49: the join link's fragment is the lbq4 text; the bare text is still taken
            let rest = text.dropFirst(joinPrefix.count)
            guard let hash = rest.firstIndex(of: "#"), appIdFits(rest[..<hash]) else { throw bad }
            text = rest[rest.index(after: hash)...]
        }
        guard text.hasPrefix(prefix), let json = Binding.fromB64u(String(text.dropFirst(prefix.count))),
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
