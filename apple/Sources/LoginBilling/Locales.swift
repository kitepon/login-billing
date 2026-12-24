/// The one of the 43 locales for a BCP-47 tag or an Accept-Language value (vectors/locales.json): by q, then by place; "en" when none.
enum Locales {
    static func match(_ value: String?) -> String {
        let entries = (value ?? "").split(separator: ",").enumerated().compactMap { index, entry -> (tag: String, q: Double, index: Int)? in
            let parts = entry.split(separator: ";", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            var q = 1.0
            for p in parts.dropFirst() {
                let kv = p.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
                if kv.count == 2, kv[0].lowercased() == "q" { q = weight(kv[1]) }
            }
            return q > 0 ? (parts[0], q, index) : nil
        }
        for e in entries.sorted(by: { $0.q != $1.q ? $0.q > $1.q : $0.index < $1.index }) {
            if let id = locale(e.tag) { return id }
        }
        return "en"
    }

    /// 0...1 with at most three decimals, ASCII digits; anything else is 0 (dropped).
    private static func weight(_ s: String) -> Double {
        let u = Array(s.utf8)
        guard let first = u.first, first == 48 || first == 49, u.count <= 5, u.count == 1 || u[1] == 46,
              u.dropFirst(2).allSatisfy({ $0 >= 48 && $0 <= (first == 48 ? 57 : 48) }) else { return 0 }
        return Double(s) ?? 0
    }

    private static func locale(_ tag: String) -> String? {
        let plain = tag.prefix { $0 != "@" && $0 != "." }.lowercased()
        let sub = plain.split(omittingEmptySubsequences: false) { $0 == "-" || $0 == "_" }.map(String.init)
        var script: String?, region: String?
        for s in sub.dropFirst() {
            if s.count == 1 { break }
            let letters = s.allSatisfy { $0.isASCII && $0.isLetter }
            if script == nil, s.count == 4, letters { script = s }
            if region == nil, (s.count == 2 && letters) || (s.count == 3 && s.allSatisfy { $0.isASCII && $0.isNumber }) { region = s }
        }
        let lang = sub.first ?? ""
        switch lang {
        case "zh": return script != "hans" && (script == "hant" || ["tw", "hk", "mo"].contains(region ?? "")) ? "zh-Hant" : "zh-Hans"
        case "fr": return region == "ca" ? "fr-CA" : "fr"
        case "es": return region != nil && region != "es" ? "es-419" : "es"
        case "pt": return region != nil && region != "br" ? "pt-PT" : "pt-BR"
        case "no", "nn": return "nb"
        case "in": return "id"
        default: return GeneratedWords.localeIds.contains(lang) ? lang : nil
        }
    }
}
