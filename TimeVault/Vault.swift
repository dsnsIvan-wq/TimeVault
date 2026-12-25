import Combine
import Foundation
import CryptoKit
import Security
import LocalAuthentication

struct Item: Codable, Identifiable, Equatable {
    let id: UUID
    let movie: Bool
    let asset: String?
}
struct State: Codable {
    var items: [Item] = []
    var remaining: Double = 0
    var deadline: Date? = nil
}
enum VaultError: Error { case locked, keychain, invalid, missing }
struct Cipher {
    static func seal(_ data: Data, key: SymmetricKey) throws -> Data {
        guard let result = try AES.GCM.seal(data, using: key).combined else { throw VaultError.invalid }; return result
    }
    static func open(_ data: Data, key: SymmetricKey) throws -> Data { try AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key) }
}
// Only observed monotonic elapsed time counts. Offline/restart gaps never count.
struct Clock {
    static func advance(_ remaining: Double, from: Double, to: Double) -> Double { max(0, remaining - max(0, to - from)) }
}
final class Vault: ObservableObject {
    @Published private(set) var state = State()
    @Published private(set) var ready = false
    private var key: SymmetricKey?
    private let root: URL
    private var last = ProcessInfo.processInfo.systemUptime
    private var active = false
    var locked: Bool { state.remaining > 0 }
    init(root: URL = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("TimeVault")) { self.root = root }
    private var manifest: URL { root.appendingPathComponent("manifest") }
    private func query() -> [String: Any] { [kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:"TimeVault.v1",kSecAttrAccount as String:"master"] }
    func unlockSession() async throws {
        let context = LAContext()
        guard try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Open TimeVault") else { throw VaultError.invalid }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.complete])
        var q = query(); q[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecSuccess, let bytes = result as? Data { key = SymmetricKey(data: bytes) }
        else if status == errSecItemNotFound && !FileManager.default.fileExists(atPath: manifest.path) {
            let k = SymmetricKey(size: .bits256); var add = query(); add[kSecValueData as String] = k.withUnsafeBytes { Data($0) }; add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            guard SecItemAdd(add as CFDictionary, nil) == errSecSuccess else { throw VaultError.keychain }; key = k
        } else { throw VaultError.keychain }
        if FileManager.default.fileExists(atPath: manifest.path) { state = try JSONDecoder().decode(State.self, from: Cipher.open(Data(contentsOf: manifest), key: requireKey())) }
        else { try save(state) }
        ready = true; last = ProcessInfo.processInfo.systemUptime
    }
    private func requireKey() throws -> SymmetricKey { guard let key else { throw VaultError.keychain }; return key }
    private func save(_ next: State) throws { try Cipher.seal(JSONEncoder().encode(next), key: requireKey()).write(to: manifest, options: [.atomic,.completeFileProtection]); state = next }
    func setActive(_ value: Bool) { active = value; last = ProcessInfo.processInfo.systemUptime }
    func tick() throws {
        let now = ProcessInfo.processInfo.systemUptime; defer { last = now }
        guard ready, active, locked else { return }
        var next = state; next.remaining = Clock.advance(next.remaining, from: last, to: now); try save(next)
    }
    func lock(until date: Date) throws { guard ready, !locked, !state.items.isEmpty, date > Date() else { throw VaultError.invalid }; var next = state; next.remaining = date.timeIntervalSinceNow; next.deadline = date; try save(next); last = ProcessInfo.processInfo.systemUptime }
    private func url(_ item: Item) -> URL { root.appendingPathComponent(item.id.uuidString) }
    func insert(_ data: Data, movie: Bool, asset: String?) throws -> Item {
        guard ready, !locked, !data.isEmpty else { throw VaultError.invalid }
        let item = Item(id: UUID(), movie: movie, asset: asset); let k = try requireKey()
        try Cipher.seal(data, key: k).write(to: url(item), options: [.atomic,.completeFileProtection])
        do { guard try Cipher.open(Data(contentsOf: url(item)), key: k) == data else { throw VaultError.invalid }; var next = state; next.items.append(item); try save(next); return item }
        catch { try? FileManager.default.removeItem(at: url(item)); throw error }
    }
    func read(_ item: Item) throws -> Data { guard ready, !locked else { throw VaultError.locked }; guard state.items.contains(item) else { throw VaultError.missing }; return try Cipher.open(Data(contentsOf: url(item)), key: requireKey()) }
    struct Backup: Codable { let state: State; let files: [String:Data] }
    func backup(password: String) throws -> Data {
        guard ready, !locked, password.utf8.count >= 20 else { throw VaultError.invalid }
        var files: [String:Data] = [:]; for item in state.items { files[item.id.uuidString] = try read(item) }
        let salt = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        return salt + (try Cipher.seal(JSONEncoder().encode(Backup(state: state, files: files)), key: Self.backupKey(password, salt)))
    }
    static func backupKey(_ password: String, _ salt: Data) -> SymmetricKey {
        // PBKDF2-HMAC-SHA256, one 32-byte block.
        let p = SymmetricKey(data: Data(password.utf8)); var u = Data(HMAC<SHA256>.authenticationCode(for: salt + Data([0,0,0,1]), using: p)); var t = Array(u)
        for _ in 1..<600_000 { u = Data(HMAC<SHA256>.authenticationCode(for: u, using: p)); for i in 0..<32 { t[i] ^= u[i] } }; return SymmetricKey(data: Data(t))
    }
    func restore(_ bytes: Data, password: String) throws {
        guard ready, !locked, state.items.isEmpty, bytes.count > 60 else { throw VaultError.invalid }
        let b = try JSONDecoder().decode(Backup.self, from: Cipher.open(Data(bytes.dropFirst(32)), key: Self.backupKey(password, Data(bytes.prefix(32)))))
        guard b.state.remaining == 0, Set(b.state.items.map(\.id)).count == b.state.items.count else { throw VaultError.invalid }
        var created: [URL] = []; do { for item in b.state.items { guard let data = b.files[item.id.uuidString], !data.isEmpty else { throw VaultError.invalid }; let target = url(item); try Cipher.seal(data, key: requireKey()).write(to: target, options: [.atomic,.completeFileProtection]); created.append(target) }; var next = b.state; next.items = next.items.map { Item(id: $0.id, movie: $0.movie, asset: nil) }; try save(next) } catch { for u in created { try? FileManager.default.removeItem(at: u) }; throw error }
    }
}
