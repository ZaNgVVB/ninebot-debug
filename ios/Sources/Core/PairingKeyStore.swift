import Foundation
import Security

/// iOS Keychain-backed store for 16-byte Ninebot Encryption2 pairing keys.
final class PairingKeyStore {
    private let service = "com.zangvvb.ninebotdebug.ios.pairingkeys"

    func save(key16: Data, forSerial serial: String?, peripheralId: UUID?) throws {
        guard key16.count == 16 else {
            throw NSError(
                domain: "PairingKeyStore",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "Pairing key must be 16 bytes"]
            )
        }
        if let serial = normalizedAccount(serial) {
            try upsert(data: key16, account: "sn:\(serial)")
        }
        if let peripheralId {
            try upsert(data: key16, account: "ble:\(peripheralId.uuidString.lowercased())")
        }
    }

    func load(forSerial serial: String?, peripheralId: UUID?) -> Data? {
        if let serial = normalizedAccount(serial), let key = read(account: "sn:\(serial)") {
            return key
        }
        if let peripheralId, let key = read(account: "ble:\(peripheralId.uuidString.lowercased())") {
            return key
        }
        return nil
    }

    func delete(forSerial serial: String?, peripheralId: UUID?) {
        if let serial = normalizedAccount(serial) {
            delete(account: "sn:\(serial)")
        }
        if let peripheralId {
            delete(account: "ble:\(peripheralId.uuidString.lowercased())")
        }
    }

    private func normalizedAccount(_ raw: String?) -> String? {
        let trimmed = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return trimmed.isEmpty ? nil : trimmed
    }

    private func upsert(data: Data, account: String) throws {
        delete(account: account)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(
                domain: NSOSStatusErrorDomain,
                code: Int(status),
                userInfo: [NSLocalizedDescriptionKey: "Keychain 保存失败 (OSStatus \(status))"]
            )
        }
    }

    private func read(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data, data.count == 16 else {
            return nil
        }
        return data
    }

    private func delete(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}
