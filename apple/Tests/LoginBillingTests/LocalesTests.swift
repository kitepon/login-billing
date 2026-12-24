import Foundation
import Testing
@testable import LoginBilling

/// 0.31.14: the 43 locales (vectors/locales.json) and the words in each.
@Suite struct LocalesTests {
    private static func vector(_ name: String) throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while dir.path != "/", !FileManager.default.fileExists(atPath: dir.appending(path: "vectors/locales.json").path) { dir.deleteLastPathComponent() }
        return try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: dir.appending(path: "vectors/\(name)"))) as? [String: Any])
    }

    @Test func everyCaseOfTheVectors() throws {
        let cases = try #require(try Self.vector("locales.json")["cases"] as? [[String: Any]])
        for c in cases {
            let value = c["in"] as? String
            #expect(Locales.match(value) == c["want"] as? String, Comment(rawValue: value ?? "nil"))
        }
    }

    @Test func theWordsOfAll43LocalesAreTheVectors() throws {
        let locales = try #require(try Self.vector("locales.json")["locales"] as? [String])
        let codes = try #require(try Self.vector("words.json")["codes"] as? [String: [String: String]])
        #expect(locales.count == 43)
        for (code, by) in codes {
            for l in locales {
                let text = LocalWords.text(code, locale: l)
                #expect(text == by[l], Comment(rawValue: "\(code) \(l)"))
                #expect(!(text ?? "").localizedCaseInsensitiveContains("Wi-Fi") && !(text ?? "").localizedCaseInsensitiveContains("WiFi"), Comment(rawValue: "\(code) \(l)"))
            }
        }
        #expect(LocalWords.text("request_gone", locale: "de") == nil)
    }
}
