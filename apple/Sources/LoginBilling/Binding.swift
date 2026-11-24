import CryptoKit
import Foundation

/// The handoff payload check (contract 1.17; docs/wire-v1.md "Handoff payloads"): HMAC-SHA-256 end to end between the two devices.
/// The secret lives in memory only; nothing here puts it into an error, a log or a description.
enum Binding {
    static let maxPayload = 1024
    static let secretBytes = 10
    /// A checked wait ends 5 minutes after the start answer, on the device's own clock.
    static let checkedWait: TimeInterval = 300
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    private static let prefix = Data("lbh1".utf8)

    /// What a checked handoff keeps while it is open: the secret, the starter's payload and the monotonic deadline.
    struct Check {
        let secret: Data
        let payload: Data
        let until: TimeInterval
    }

    static func newSecret() -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<secretBytes).map { _ in UInt8.random(in: 0...255, using: &generator) })
    }

    static func b64u(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// nil for anything that is not base64url without padding.
    static func fromB64u(_ text: String) -> Data? {
        guard text.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || $0 == 45 || $0 == 95 }) else { return nil }
        let padded = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: (4 - text.count % 4) % 4)
        return Data(base64Encoded: padded)
    }

    /// 1.48: the bytes of a canonical base64url text only: encoding them again must give the same text (the last character's spare bits are zero).
    static func fromCanonicalB64u(_ text: String) -> Data? {
        guard let data = fromB64u(text), b64u(data) == text else { return nil }
        return data
    }

    /// 10 bytes as 16 Crockford base32 characters (big-endian, 5 bits each).
    static func crockford(_ secret: Data) -> String {
        var out = "", acc: UInt32 = 0, bits: UInt32 = 0
        for byte in secret {
            acc = (acc << 8) | UInt32(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                out.append(alphabet[Int((acc >> bits) & 31)])
            }
            acc &= (1 << bits) - 1
        }
        return out
    }

    /// The secret from exactly 16 characters of the alphabet (already normalized); nil otherwise.
    static func secret(fromCrockford text: String) -> Data? {
        guard text.count == 16 else { return nil }
        var out = Data(), acc: UInt32 = 0, bits: UInt32 = 0
        for ch in text {
            guard let i = alphabet.firstIndex(of: ch) else { return nil }
            acc = (acc << 5) | UInt32(i)
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8((acc >> bits) & 255))
                acc &= (1 << bits) - 1
            }
        }
        return out
    }

    /// The server's code, a space, the secret in 4 groups of 4.
    static func typedForm(serverCode: String, secret: Data) -> String {
        let chars = Array(crockford(secret))
        return serverCode + " " + stride(from: 0, to: chars.count, by: 4).map { String(chars[$0..<$0 + 4]) }.joined(separator: "-")
    }

    /// "lbh1" || 0x01 || payloadS
    static func starterInput(_ payloadS: Data) -> Data { prefix + [1] + payloadS }

    /// "lbh1" || 0x02 || u8(len slotId) || slotId || u16be(len payloadS) || payloadS || payloadA
    static func approverInput(slotId: String, payloadS: Data, payloadA: Data) throws -> Data {
        let id = Data(slotId.utf8)
        guard id.count <= 255, payloadS.count <= 65535 else { throw LoginBillingError(code: "binding_failed") }
        return prefix + [2, UInt8(id.count)] + id + [UInt8(payloadS.count >> 8), UInt8(payloadS.count & 255)] + payloadS + payloadA
    }

    static func tag(_ secret: Data, _ input: Data) -> String {
        b64u(Data(HMAC<SHA256>.authenticationCode(for: input, using: SymmetricKey(data: secret))))
    }

    /// Constant time. A missing or malformed tag is false.
    static func verify(_ secret: Data, _ input: Data, tag text: String?) -> Bool {
        guard let text, let mac = fromB64u(text), mac.count == 32 else { return false }
        return HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: input, using: SymmetricKey(data: secret))
    }
}
