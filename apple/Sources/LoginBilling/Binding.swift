import Foundation

/// base64url without padding, the text form of every key, id and signature of the local form and the keyholes.
enum Binding {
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
}
