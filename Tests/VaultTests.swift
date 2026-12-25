import XCTest
import CryptoKit
@testable import TimeVault
final class VaultTests: XCTestCase {
    func testRoundTrip() throws { let key = SymmetricKey(size: .bits256); let data = Data([1,2,3]); XCTAssertEqual(try Cipher.open(Cipher.seal(data,key:key),key:key),data) }
    func testNonce() throws { let key = SymmetricKey(size: .bits256); XCTAssertNotEqual(try Cipher.seal(Data(),key:key),try Cipher.seal(Data(),key:key)) }
    func testIntegrity() throws { let key = SymmetricKey(size: .bits256); var data = try Cipher.seal(Data([1]),key:key); data[data.count-1] ^= 1; XCTAssertThrowsError(try Cipher.open(data,key:key)) }
    func testClock() { XCTAssertEqual(Clock.advance(100,from:10,to:20),90); XCTAssertEqual(Clock.advance(100,from:20,to:10),100); XCTAssertEqual(Clock.advance(5,from:10,to:20),0) }
    func testRestartState() throws { let s = State(items: [],remaining: 123,deadline: Date()); XCTAssertEqual(try JSONDecoder().decode(State.self,from:JSONEncoder().encode(s)).remaining,123) }
    func testImportWithoutSession() { XCTAssertThrowsError(try Vault().insert(Data([1]),movie:false,asset:nil)) }
    func testReadWithoutSession() { XCTAssertThrowsError(try Vault().read(Item(id:UUID(),movie:false,asset:nil))) }
    func testBackupWithoutSession() { XCTAssertThrowsError(try Vault().backup(password:"12345678901234567890")) }
    func testRestoreWithoutSession() { XCTAssertThrowsError(try Vault().restore(Data(),password:"")) }
}
