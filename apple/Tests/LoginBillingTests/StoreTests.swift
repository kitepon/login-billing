import Foundation
import Testing
@testable import LoginBilling

@Suite struct StoreTests {
    @Test func inMemoryRoundTrip() throws {
        let s = InMemoryPassStore()
        #expect(try s.read("a") == nil)
        try s.writeString("a", "1")
        try s.writeString("a", "2")
        #expect(s.readString("a") == "2")
        try s.delete("a")
        #expect(try s.read("a") == nil)
    }
}
