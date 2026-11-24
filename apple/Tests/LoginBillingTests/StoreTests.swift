import Foundation
import Testing
@testable import LoginBilling

@Suite struct StoreTests {
    @Test func inMemoryRoundTrip() throws {
        let s = InMemoryPassStore()
        #expect(try s.read("a") == nil)
        try s.write("a", Data("1".utf8))
        try s.write("a", Data("2".utf8))
        #expect(try s.read("a") == Data("2".utf8))
        try s.delete("a")
        #expect(try s.read("a") == nil)
    }
}
