import CryptoKit
import Foundation
import Security

// The local form's checks (contract 1.36 section 10; docs/local-form.md): pure, no network. A store's own signed proof and a provider's identity
// token are checked here; nothing of a token, a proof or a subject goes into an error or a log.

/// What a store's signed proof says once it is genuine and alive. original: Apple's originalTransactionId, Play's purchaseToken.
/// until: nil for a purchase with no end (Play's proof states none).
public struct StoreProof: Sendable, Equatable {
    public let productId: String
    public let until: Date?
    public let original: String
}

public struct AppleRules: Sendable {
    public var bundleIds: [String]
    public var products: [String]
    /// Production only unless the product turns sandbox on.
    public var sandbox: Bool
    /// DER roots a chain must end in; tests pass their own.
    public var roots: [Data]
    public init(bundleIds: [String], products: [String], sandbox: Bool = false, roots: [Data] = [AppleRoot.der]) {
        self.bundleIds = bundleIds; self.products = products; self.sandbox = sandbox; self.roots = roots
    }
}

public struct PlayRules: Sendable {
    public var packageName: String
    public var products: [String]
    /// The Base64 public key of Play Console (X.509 SubjectPublicKeyInfo).
    public var publicKey: String
    public init(packageName: String, products: [String], publicKey: String) {
        self.packageName = packageName; self.products = products; self.publicKey = publicKey
    }
}

/// Apple Root CA - G3 (SHA-256 63343ABF...E9179), the root Apple's signed transactions end in.
public enum AppleRoot {
    public static let der = Data(base64Encoded: "MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBSb290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtfTjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySrMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM6BgD56KyKA==")!
}

private let leafOID: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x06, 0x0B, 0x01] // 1.2.840.113635.100.6.11.1
private let intermediateOID: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x06, 0x02, 0x01] // 1.2.840.113635.100.6.2.1

/// The store's signed transaction (StoreKit jwsRepresentation): ES256, a chain of x5c ending in a configured root, checked at the transaction's signedDate.
/// shortcut: no revocation check (a certificate Apple revokes later is not noticed, stated in docs/local-form.md); the library has no network here.
public func verifyAppleTransaction(_ jws: String, rules: AppleRules, now: Date) throws -> StoreProof {
    let bad = LoginBillingError(code: "proof_invalid")
    let parts = jws.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    guard parts.count == 3, let head = jsonObject(parts[0]), head["alg"] as? String == "ES256",
          let x5c = head["x5c"] as? [String], x5c.count == 3,
          let body = jsonObject(parts[1]), let signed = body["signedDate"] as? Double,
          let raw = Binding.fromB64u(parts[2]), raw.count == 64 else { throw bad }
    let ders = x5c.compactMap { Data(base64Encoded: $0) }
    let key = try verifyAppleChain(ders, roots: rules.roots, at: Date(timeIntervalSince1970: signed / 1000))

    guard SecKeyVerifySignature(key, .ecdsaSignatureMessageX962SHA256, Data("\(parts[0]).\(parts[1])".utf8) as CFData,
                                Data(derWrap(0x30, derInteger(raw.prefix(32)) + derInteger(raw.suffix(32)))) as CFData, nil),
          let productId = body["productId"] as? String, let original = body["originalTransactionId"] as? String else { throw bad }

    guard let bundleId = body["bundleId"] as? String, rules.bundleIds.contains(bundleId) else { throw LoginBillingError(code: "not_this_app") }
    guard rules.products.contains(productId) else { throw LoginBillingError(code: "product_unknown") }
    if let revoked = body["revocationDate"], !(revoked is NSNull) { throw LoginBillingError(code: "revoked") }
    let until = (body["expiresDate"] as? Double).map { Date(timeIntervalSince1970: $0 / 1000) }
    if let until, until <= now { throw LoginBillingError(code: "ended") }
    let environment = body["environment"] as? String
    // 1.36: only Production and Sandbox exist; any other environment is no proof (the other parts answer the same).
    guard environment == "Production" || environment == "Sandbox" else { throw bad }
    guard environment == "Production" || rules.sandbox else { throw LoginBillingError(code: "sandbox_refused") }
    return StoreProof(productId: productId, until: until, original: original)
}

/// The chain alone (1.38): three certificates, the leaf and the intermediate carrying Apple's OIDs, ending in the root x5c names, which must be a configured root,
/// valid at `at`. Returns the leaf's key.
@discardableResult
func verifyAppleChain(_ ders: [Data], roots: [Data], at: Date) throws -> SecKey {
    let bad = LoginBillingError(code: "proof_invalid")
    let certs = ders.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
    guard ders.count == 3, certs.count == 3, hasExtension(ders[0], leafOID), hasExtension(ders[1], intermediateOID) else { throw bad }

    // Only the configured roots anchor it, and the root it ends in is the one x5c names.
    var made: SecTrust?
    guard SecTrustCreateWithCertificates([certs[0], certs[1]] as CFArray, SecPolicyCreateBasicX509(), &made) == errSecSuccess, let trust = made,
          SecTrustSetAnchorCertificates(trust, roots.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) } as CFArray) == errSecSuccess,
          SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
          SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
          SecTrustSetVerifyDate(trust, at as CFDate) == errSecSuccess,
          SecTrustEvaluateWithError(trust, nil),
          let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let end = chain.last,
          SecCertificateCopyData(end) as Data == ders[2], let key = SecCertificateCopyKey(certs[0]) else { throw bad }
    return key
}

/// Play's purchase (Purchase.getOriginalJson and getSignature): SHA1withRSA over the JSON's UTF-8 bytes under the app's public key.
public func verifyPlayPurchase(data: String, signature: String, rules: PlayRules) throws -> StoreProof {
    let bad = LoginBillingError(code: "proof_invalid")
    // Security.framework takes an RSA key as PKCS#1; Play's is a SubjectPublicKeyInfo, whose BIT STRING holds that.
    let spki = [UInt8](Data(base64Encoded: rules.publicKey, options: .ignoreUnknownCharacters) ?? Data())
    guard let outer = derChildren(spki, 0..<spki.count)?.first, outer.tag == 0x30, let kids = derChildren(spki, outer.body), kids.count == 2, kids[1].tag == 0x03,
          kids[1].body.count > 1, let key = rsaKey(Data(spki[(kids[1].body.lowerBound + 1)..<kids[1].body.upperBound])),
          let sig = Data(base64Encoded: signature),
          SecKeyVerifySignature(key, .rsaSignatureMessagePKCS1v15SHA1, Data(data.utf8) as CFData, sig as CFData, nil),
          let purchase = try? JSONSerialization.jsonObject(with: Data(data.utf8)) as? [String: Any],
          let token = purchase["purchaseToken"] as? String else { throw bad }
    guard purchase["packageName"] as? String == rules.packageName else { throw LoginBillingError(code: "not_this_app") }
    guard let productId = purchase["productId"] as? String ?? (purchase["productIds"] as? [String])?.first, rules.products.contains(productId) else { throw LoginBillingError(code: "product_unknown") }
    guard purchase["purchaseState"] as? Int == 0 else { throw LoginBillingError(code: "not_paid") }
    return StoreProof(productId: productId, until: nil, original: token)
}

/// A provider's identity token (makeRequest's on the phone, a reply's pt on the wanting device): RS256 by kid from the published keys, issuer per
/// provider, audience among the product's client ids, not expired, the nonce the caller expects. The subject is the caller's to compare.
public func verifyIdentityToken(_ token: String, provider: String, jwks: Data, audiences: [String], expectedNonce: String, now: Date) throws -> (sub: String, iat: Date) {
    let bad = LoginBillingError(code: "request_invalid")
    let issuers = ["google": ["https://accounts.google.com", "accounts.google.com"], "apple": ["https://appleid.apple.com"]][provider] ?? []
    let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    guard parts.count == 3, let head = jsonObject(parts[0]), head["alg"] as? String == "RS256", let kid = head["kid"] as? String,
          let keys = (try? JSONSerialization.jsonObject(with: jwks) as? [String: Any])?["keys"] as? [[String: Any]],
          let jwk = keys.first(where: { $0["kid"] as? String == kid }), jwk["kty"] as? String == "RSA",
          let n = (jwk["n"] as? String).flatMap(Binding.fromB64u), let e = (jwk["e"] as? String).flatMap(Binding.fromB64u),
          let key = rsaKey(Data(derWrap(0x30, derInteger(n) + derInteger(e)))), let sig = Binding.fromB64u(parts[2]),
          SecKeyVerifySignature(key, .rsaSignatureMessagePKCS1v15SHA256, Data("\(parts[0]).\(parts[1])".utf8) as CFData, sig as CFData, nil),
          let claims = jsonObject(parts[1]), let iss = claims["iss"] as? String, issuers.contains(iss),
          let sub = claims["sub"] as? String, !sub.isEmpty, let iat = claims["iat"] as? Double, let exp = claims["exp"] as? Double else { throw bad }
    let aud = claims["aud"] as? String ?? ""
    guard (claims["aud"] as? [String] ?? [aud]).contains(where: audiences.contains) else { throw bad }
    if now >= Date(timeIntervalSince1970: exp) { throw LoginBillingError(code: "request_expired") }
    guard claims["nonce"] as? String == expectedNonce else { throw LoginBillingError(code: "other_request") }
    return (sub, Date(timeIntervalSince1970: iat))
}

/// base64url(SHA-256(prefix|id)); prefix lbl2 for the wanting device's own token, lbp2 for the phone's token in a reply (1.36: bound to the request id only).
public func localNonce(prefix: String, id: String) -> String {
    Binding.b64u(Data(SHA256.hash(data: Data("\(prefix)|\(id)".utf8))))
}

// MARK: DER

private func jsonObject(_ b64u: String) -> [String: Any]? {
    Binding.fromB64u(b64u).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
}

private func rsaKey(_ pkcs1: Data) -> SecKey? {
    SecKeyCreateWithData(pkcs1 as CFData, [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic] as CFDictionary, nil)
}

private func derWrap(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
    var size: [UInt8] = []
    var n = body.count
    while n > 0 { size.insert(UInt8(n & 0xFF), at: 0); n >>= 8 }
    return [tag] + (body.count < 128 ? [UInt8(body.count)] : [0x80 | UInt8(size.count)] + size) + body
}

/// An unsigned big-endian number as a DER INTEGER.
private func derInteger<S: Sequence>(_ bytes: S) -> [UInt8] where S.Element == UInt8 {
    var v = Array(bytes.drop { $0 == 0 })
    if v.first.map({ $0 & 0x80 != 0 }) ?? true { v.insert(0, at: 0) }
    return derWrap(0x02, v)
}

/// The elements directly inside a DER body; nil for anything that is not well formed (tags below 31, lengths up to 3 bytes).
private func derChildren(_ d: [UInt8], _ body: Range<Int>) -> [(tag: UInt8, body: Range<Int>)]? {
    var out: [(UInt8, Range<Int>)] = []
    var i = body.lowerBound
    while i < body.upperBound {
        guard i + 2 <= body.upperBound, d[i] & 0x1F != 0x1F else { return nil }
        var length = Int(d[i + 1]), p = i + 2
        if length & 0x80 != 0 {
            let count = length & 0x7F
            guard (1...3).contains(count), p + count <= body.upperBound else { return nil }
            length = 0
            for _ in 0..<count { length = length << 8 | Int(d[p]); p += 1 }
        }
        guard p + length <= body.upperBound else { return nil }
        out.append((d[i], p..<(p + length)))
        i = p + length
    }
    return out
}

/// Whether the certificate's extensions (tbsCertificate [3]) name this OID: Security.framework reads extensions on macOS only.
private func hasExtension(_ cert: Data, _ oid: [UInt8]) -> Bool {
    let d = [UInt8](cert)
    guard let top = derChildren(d, 0..<d.count)?.first, let tbs = derChildren(d, top.body)?.first, tbs.tag == 0x30,
          let fields = derChildren(d, tbs.body), let wrapped = fields.first(where: { $0.tag == 0xA3 }),
          let list = derChildren(d, wrapped.body)?.first, let extensions = derChildren(d, list.body) else { return false }
    return extensions.contains { ext in
        guard let id = derChildren(d, ext.body)?.first, id.tag == 0x06 else { return false }
        return Array(d[id.body]) == oid
    }
}
