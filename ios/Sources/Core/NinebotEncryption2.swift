import CommonCrypto
import CryptoKit
import Foundation

/// Bit-for-bit Swift port of NinebotDebug's `NinebotEncryption2.java`.
final class NinebotEncryption2 {
    enum CryptoError: LocalizedError {
        case invalidFrame
        case invalidLength(label: String, expected: Int, actual: Int)
        case notInitialized
        case sessionNotEstablished
        case counterOutOfRange(Int)
        case frameTooShort(Int)
        case aesFailed(CCCryptorStatus)

        var errorDescription: String? {
            switch self {
            case .invalidFrame:
                return "Invalid Ninebot plain frame (expected 5A A5 header)"
            case let .invalidLength(label, expected, actual):
                return "\(label) must be \(expected) bytes (got \(actual))"
            case .notInitialized:
                return "Encryption2 is not initialized"
            case .sessionNotEstablished:
                return "Encryption2 session has not been established"
            case let .counterOutOfRange(value):
                return "Encryption2 counter out of range: \(value)"
            case let .frameTooShort(length):
                return "Encryption2 frame is too short: \(length)"
            case let .aesFailed(status):
                return "AES-ECB operation failed with status \(status)"
            }
        }
    }

    struct DecryptedFrame: Equatable {
        let counter: Int
        let valid: Bool
        let plain: Data
    }

    private static let apkConstant = Data([
        0x97, 0xCF, 0xB8, 0x02, 0x84, 0x41, 0x43, 0xDE,
        0x56, 0x00, 0x2B, 0x3B, 0x34, 0x78, 0x0A, 0x5D
    ])

    private let first16: Data
    private let fallbackPassword: Data
    private let initialMask: Data
    private var sessionKey: Data?
    private var authParameter: Data?

    var hasSession: Bool {
        sessionKey != nil && authParameter != nil
    }

    init(bluetoothName: String) throws {
        let asciiBytes = Self.ascii(bluetoothName)
        var first = [UInt8](repeating: 0, count: 16)
        let copyCount = min(16, asciiBytes.count)
        for index in 0..<copyCount {
            first[index] = asciiBytes[index]
        }
        let firstData = Data(first)
        self.first16 = firstData

        if asciiBytes.count > 16 {
            self.fallbackPassword = Data(asciiBytes.suffix(16))
        } else {
            self.fallbackPassword = firstData
        }

        let digest = Self.sha1(firstData + Self.apkConstant)
        let key = Data(digest.prefix(16))
        self.initialMask = try Self.aesBlock(key: key, block: Self.apkConstant)
    }

    func establish(password16: Data, auth16: Data) throws {
        try Self.requireLength(password16, expected: 16, label: "password")
        try Self.requireLength(auth16, expected: 16, label: "auth")
        let digest = Self.sha1(password16 + auth16)
        sessionKey = Data(digest.prefix(16))
        authParameter = Data(auth16)
    }

    func establishPairing(auth16: Data) throws {
        try establish(password16: fallbackPassword, auth16: auth16)
    }

    func encryptInitial(_ plainFrame: Data) throws -> Data {
        try Self.requireFrame(plainFrame)
        let plainBytes = [UInt8](plainFrame)
        let maskBytes = [UInt8](initialMask)
        var encryptedBody = [UInt8](repeating: 0, count: plainBytes.count - 3)
        var sum: UInt32 = 0
        for index in 3..<plainBytes.count {
            let value = plainBytes[index]
            encryptedBody[index - 3] = value ^ maskBytes[(index - 3) & 15]
            sum = (sum + UInt32(value)) & 0xFFFF
        }
        let complemented = (~sum) & 0xFFFF

        var output = Data(capacity: plainBytes.count + 6)
        output.append(contentsOf: plainBytes[0..<3])
        output.append(contentsOf: encryptedBody)
        output.append(contentsOf: [
            0,
            0,
            UInt8(complemented & 0xFF),
            UInt8((complemented >> 8) & 0xFF),
            0,
            0
        ])
        return output
    }

    func decryptInitial(_ encryptedFrame: Data) throws -> Data {
        guard encryptedFrame.count >= 9 else {
            throw CryptoError.frameTooShort(encryptedFrame.count)
        }
        let maskBytes = [UInt8](initialMask)
        var plain = [UInt8](encryptedFrame.prefix(encryptedFrame.count - 6))
        for index in 3..<plain.count {
            plain[index] ^= maskBytes[(index - 3) & 15]
        }
        return Data(plain)
    }

    func encryptFrame(counter: Int, plainFrame: Data) throws -> Data {
        guard let key = sessionKey, let auth = authParameter else {
            throw CryptoError.sessionNotEstablished
        }
        try Self.requireFrame(plainFrame)
        guard counter >= 1 && counter <= 0xFFFF else {
            throw CryptoError.counterOutOfRange(counter)
        }
        let plainBytes = [UInt8](plainFrame)
        let encryptedBody = try Self.counterXor(
            key: key,
            authParameter: auth,
            counter: counter,
            body: Array(plainBytes[3...])
        )
        let tag = try Self.mac(
            key: key,
            authParameter: auth,
            counter: counter,
            plainBytes: plainBytes
        )
        var output = Data(capacity: plainBytes.count + 6)
        output.append(contentsOf: plainBytes[0..<3])
        output.append(contentsOf: encryptedBody)
        output.append(contentsOf: tag)
        output.append(UInt8((counter >> 8) & 0xFF))
        output.append(UInt8(counter & 0xFF))
        return output
    }

    func decryptFrame(_ encryptedFrame: Data) throws -> DecryptedFrame {
        guard let key = sessionKey, let auth = authParameter else {
            throw CryptoError.sessionNotEstablished
        }
        guard encryptedFrame.count >= 9 else {
            throw CryptoError.frameTooShort(encryptedFrame.count)
        }
        let bytes = [UInt8](encryptedFrame)
        let count = bytes.count
        let counter = (Int(bytes[count - 2]) << 8) | Int(bytes[count - 1])
        let body = try Self.counterXor(
            key: key,
            authParameter: auth,
            counter: counter,
            body: Array(bytes[3..<(count - 6)])
        )
        var plainBytes = [UInt8]()
        plainBytes.reserveCapacity(3 + body.count)
        plainBytes.append(contentsOf: bytes[0..<3])
        plainBytes.append(contentsOf: body)

        let expectedMac = try Self.mac(
            key: key,
            authParameter: auth,
            counter: counter,
            plainBytes: plainBytes
        )
        var valid = true
        for index in 0..<4 {
            if expectedMac[index] != bytes[count - 6 + index] {
                valid = false
            }
        }
        return DecryptedFrame(counter: counter, valid: valid, plain: Data(plainBytes))
    }

    static func randomBytes(_ length: Int) -> Data {
        var buffer = [UInt8](repeating: 0, count: length)
        let status = SecRandomCopyBytes(kSecRandomDefault, length, &buffer)
        if status != errSecSuccess {
            for index in 0..<length {
                buffer[index] = UInt8.random(in: 0...255)
            }
        }
        return Data(buffer)
    }

    // MARK: - Private

    private static func counterXor(
        key: Data,
        authParameter: Data,
        counter: Int,
        body: [UInt8]
    ) throws -> [UInt8] {
        let nonce = makeNonce(counter: counter, authParameter: authParameter)
        var result = [UInt8](repeating: 0, count: body.count)
        var blockIndex = 1
        var offset = 0
        while offset < body.count {
            var block = [UInt8](repeating: 0, count: 16)
            block[0] = 1
            for i in 0..<13 {
                block[1 + i] = nonce[i]
            }
            block[15] = UInt8(blockIndex & 0xFF)
            let mask = try aesBlock(key: key, block: Data(block))
            let maskBytes = [UInt8](mask)
            let count = min(16, body.count - offset)
            for i in 0..<count {
                result[offset + i] = body[offset + i] ^ maskBytes[i]
            }
            offset += 16
            blockIndex += 1
        }
        return result
    }

    private static func mac(
        key: Data,
        authParameter: Data,
        counter: Int,
        plainBytes: [UInt8]
    ) throws -> [UInt8] {
        let nonce = makeNonce(counter: counter, authParameter: authParameter)
        var block = [UInt8](repeating: 0, count: 16)
        block[0] = 0x59
        for i in 0..<13 {
            block[1 + i] = nonce[i]
        }
        block[15] = UInt8((plainBytes.count - 3) & 0xFF)
        var state = [UInt8](try aesBlock(key: key, block: Data(block)))

        var paddedHeader = [UInt8](repeating: 0, count: 16)
        paddedHeader[0] = plainBytes[0]
        paddedHeader[1] = plainBytes[1]
        paddedHeader[2] = plainBytes[2]
        state = [UInt8](try aesBlock(key: key, block: Data(xor16(state, paddedHeader))))

        var offset = 3
        while offset < plainBytes.count {
            var bodyBlock = [UInt8](repeating: 0, count: 16)
            let length = min(16, plainBytes.count - offset)
            for i in 0..<length {
                bodyBlock[i] = plainBytes[offset + i]
            }
            state = [UInt8](try aesBlock(key: key, block: Data(xor16(state, bodyBlock))))
            offset += 16
        }

        block[0] = 1
        block[15] = 0
        let mask = [UInt8](try aesBlock(key: key, block: Data(block)))
        return [
            state[0] ^ mask[0],
            state[1] ^ mask[1],
            state[2] ^ mask[2],
            state[3] ^ mask[3]
        ]
    }

    private static func makeNonce(counter: Int, authParameter: Data) -> [UInt8] {
        var nonce = [UInt8](repeating: 0, count: 13)
        nonce[2] = UInt8((counter >> 8) & 0xFF)
        nonce[3] = UInt8(counter & 0xFF)
        let authBytes = [UInt8](authParameter)
        for i in 0..<8 {
            nonce[4 + i] = authBytes[i]
        }
        return nonce
    }

    private static func xor16(_ left: [UInt8], _ right: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 {
            out[i] = left[i] ^ right[i]
        }
        return out
    }

    private static func ascii(_ value: String) -> [UInt8] {
        var output = [UInt8]()
        output.reserveCapacity(value.utf16.count)
        for scalar in value.unicodeScalars {
            output.append(scalar.value <= 0x7F ? UInt8(scalar.value) : UInt8(ascii: "?"))
        }
        return output
    }

    private static func sha1(_ data: Data) -> Data {
        Data(Insecure.SHA1.hash(data: data))
    }

    private static func aesBlock(key: Data, block: Data) throws -> Data {
        var outBytes = [UInt8](repeating: 0, count: 16)
        var outLength: size_t = 0
        let status = key.withUnsafeBytes { keyPtr in
            block.withUnsafeBytes { blockPtr in
                CCCrypt(
                    CCOperation(kCCEncrypt),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionECBMode),
                    keyPtr.baseAddress,
                    kCCKeySizeAES128,
                    nil,
                    blockPtr.baseAddress,
                    16,
                    &outBytes,
                    16,
                    &outLength
                )
            }
        }
        guard status == kCCSuccess, outLength == 16 else {
            throw CryptoError.aesFailed(status)
        }
        return Data(outBytes)
    }

    private static func requireFrame(_ frame: Data) throws {
        guard frame.count >= 3, frame[frame.startIndex] == 0x5A, frame[frame.startIndex + 1] == 0xA5 else {
            throw CryptoError.invalidFrame
        }
    }

    private static func requireLength(_ data: Data, expected: Int, label: String) throws {
        guard data.count == expected else {
            throw CryptoError.invalidLength(label: label, expected: expected, actual: data.count)
        }
    }
}
