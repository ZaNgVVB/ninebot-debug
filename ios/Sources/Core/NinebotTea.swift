import Foundation

/// Bit-for-bit Swift port of NinebotDebug's `NinebotTea.java`, plus RAW container & IEEE CRC32 inspection.
final class NinebotTea {
    enum TeaError: LocalizedError {
        case invalidLength(Int)
        case checksumMismatch(expected: UInt32, actual: UInt32)

        var errorDescription: String? {
            switch self {
            case let .invalidLength(length):
                return "Encrypted firmware size must be a non-zero multiple of 8 (got \(length))"
            case let .checksumMismatch(expected, actual):
                return String(
                    format: "Ninebot TEA checksum mismatch (expected 0x%08X, actual 0x%08X)",
                    expected,
                    actual
                )
            }
        }
    }

    struct RawContainerInfo: Equatable {
        let platformTag: String
        let headerSize: Int
        let payloadLength: Int
        let expectedCrc32: UInt32
        let actualCrc32: UInt32
        let decryptedLength: Int

        var crc32Valid: Bool {
            expectedCrc32 == actualCrc32
        }

        var isMz130F43Vcu: Bool {
            platformTag == "RAW F43VCU"
        }
    }

    private static let defaultKey: [UInt8] = [
        0xFE, 0x80, 0x1C, 0xB2,
        0xD1, 0xEF, 0x41, 0xA6,
        0xA4, 0x17, 0x31, 0xF5,
        0xA0, 0x68, 0x24, 0xF0
    ]
    private static let delta: UInt32 = 0x9E37_79B9
    private static let rounds = 32

    func encrypt(_ input: Data) -> Data {
        let padded = Self.putChecksumAndPad([UInt8](input))
        var output = [UInt8](repeating: 0, count: padded.count)
        var key = Self.initialKey()
        var prev0: UInt32 = 0
        var prev1: UInt32 = 0
        var processed = 0

        var offset = 0
        while offset < padded.count {
            if processed == 1024 {
                key = Self.updateKey(key)
                processed = 0
            }
            var y = Self.readUInt32LE(padded, offset: offset) ^ prev0
            var z = Self.readUInt32LE(padded, offset: offset + 4) ^ prev1
            var sum: UInt32 = 0
            for _ in 0..<Self.rounds {
                sum = sum &+ Self.delta
                let t1 = ((z << 4) &+ key[0]) ^ (z &+ sum) ^ ((z >> 5) &+ key[1])
                y = y &+ t1
                let t2 = ((y << 4) &+ key[2]) ^ (y &+ sum) ^ ((y >> 5) &+ key[3])
                z = z &+ t2
            }
            Self.writeUInt32LE(&output, offset: offset, value: y)
            Self.writeUInt32LE(&output, offset: offset + 4, value: z)
            prev0 = y
            prev1 = z
            processed += 8
            offset += 8
        }
        return Data(output)
    }

    func decrypt(_ input: Data) throws -> Data {
        guard !input.isEmpty && input.count % 8 == 0 else {
            throw TeaError.invalidLength(input.count)
        }
        let bytes = [UInt8](input)
        var plainPadded = [UInt8](repeating: 0, count: bytes.count)
        var key = Self.initialKey()
        var prev0: UInt32 = 0
        var prev1: UInt32 = 0
        var processed = 0

        var offset = 0
        while offset < bytes.count {
            if processed == 1024 {
                key = Self.updateKey(key)
                processed = 0
            }
            let origY = Self.readUInt32LE(bytes, offset: offset)
            let origZ = Self.readUInt32LE(bytes, offset: offset + 4)
            var y = origY
            var z = origZ
            var sum = Self.delta &* UInt32(Self.rounds)
            for _ in 0..<Self.rounds {
                let t2 = ((y << 4) &+ key[2]) ^ (y &+ sum) ^ ((y >> 5) &+ key[3])
                z = z &- t2
                let t1 = ((z << 4) &+ key[0]) ^ (z &+ sum) ^ ((z >> 5) &+ key[1])
                y = y &- t1
                sum = sum &- Self.delta
            }
            Self.writeUInt32LE(&plainPadded, offset: offset, value: y ^ prev0)
            Self.writeUInt32LE(&plainPadded, offset: offset + 4, value: z ^ prev1)
            prev0 = origY
            prev1 = origZ
            processed += 8
            offset += 8
        }

        let payloadLength = plainPadded.count - 4
        let expected = Self.readUInt32LE(plainPadded, offset: payloadLength)
        let actual = Self.checksum(plainPadded, length: payloadLength)
        guard expected == actual else {
            throw TeaError.checksumMismatch(expected: expected, actual: actual)
        }
        return Data(plainPadded.prefix(payloadLength))
    }

    /// Decrypts a Ninebot TEA firmware image and parses its `RAW ...` container header if present.
    func inspectRawContainer(encryptedFirmware: Data) throws -> RawContainerInfo? {
        let decrypted = try decrypt(encryptedFirmware)
        guard decrypted.count >= 0x400 else { return nil }
        let bytes = [UInt8](decrypted)
        guard bytes[0] == 0x52, bytes[1] == 0x41, bytes[2] == 0x57, bytes[3] == 0x20 else {
            return nil
        }

        let tagSlice = bytes[0..<12].prefix { $0 != 0 }
        let platformTag = String(bytes: tagSlice, encoding: .ascii) ?? ""
        let payloadLength = Int(Self.readUInt32LE(bytes, offset: 0x0C))
        let expectedCrc32 = Self.readUInt32LE(bytes, offset: 0x10)
        let rawHeaderSize = Int(Self.readUInt32LE(bytes, offset: 0x18))
        let headerSize = (rawHeaderSize >= 0x40 && rawHeaderSize <= decrypted.count) ? rawHeaderSize : 0x400

        let effectiveEnd = min(decrypted.count, headerSize + payloadLength)
        let actualCrc32: UInt32
        if effectiveEnd > headerSize {
            let payloadData = decrypted.subdata(in: headerSize..<effectiveEnd)
            actualCrc32 = Self.ieeeCrc32(payloadData)
        } else {
            actualCrc32 = 0
        }

        return RawContainerInfo(
            platformTag: platformTag,
            headerSize: headerSize,
            payloadLength: payloadLength,
            expectedCrc32: expectedCrc32,
            actualCrc32: actualCrc32,
            decryptedLength: decrypted.count
        )
    }

    private static let crc32Table: [UInt32] = {
        (0..<256).map { index -> UInt32 in
            var c = UInt32(index)
            for _ in 0..<8 {
                c = (c & 1) != 0 ? (0xEDB8_8320 ^ (c >> 1)) : (c >> 1)
            }
            return c
        }
    }()

    static func ieeeCrc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data {
            let idx = Int((crc ^ UInt32(byte)) & 0xFF)
            crc = crc32Table[idx] ^ (crc >> 8)
        }
        return ~crc
    }

    // MARK: - Private

    private static func putChecksumAndPad(_ input: [UInt8]) -> [UInt8] {
        var alignedLength = (input.count + 3) & ~3
        if (alignedLength & 7) == 0 {
            alignedLength += 4
        }
        var data = [UInt8](repeating: 0, count: alignedLength)
        for i in 0..<input.count {
            data[i] = input[i]
        }
        let sum = checksum(data, length: data.count)
        var output = data
        output.append(contentsOf: [0, 0, 0, 0])
        writeUInt32LE(&output, offset: output.count - 4, value: sum)
        return output
    }

    private static func checksum(_ data: [UInt8], length: Int) -> UInt32 {
        var sum: UInt32 = 0
        var offset = 0
        while offset < length {
            sum = sum &+ readUInt32LE(data, offset: offset)
            offset += 4
        }
        let folded = ((sum >> 16) & 0xFFFF) | ((sum & 0xFFFF) << 16)
        return ~folded
    }

    private static func initialKey() -> [UInt32] {
        [
            readUInt32LE(defaultKey, offset: 0),
            readUInt32LE(defaultKey, offset: 4),
            readUInt32LE(defaultKey, offset: 8),
            readUInt32LE(defaultKey, offset: 12)
        ]
    }

    private static func updateKey(_ key: [UInt32]) -> [UInt32] {
        var result = [UInt32](repeating: 0, count: 4)
        for index in 0..<4 {
            let value = key[index]
            var updated: UInt32 = 0
            for byteIndex in 0..<4 {
                let source = (value >> UInt32(byteIndex * 8)) & 0xFF
                let transformed = (source &+ UInt32(index * 4 + byteIndex)) & 0xFF
                updated |= transformed << UInt32(byteIndex * 8)
            }
            result[index] = updated
        }
        return result
    }

    private static func readUInt32LE(_ data: [UInt8], offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    private static func writeUInt32LE(_ data: inout [UInt8], offset: Int, value: UInt32) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
        data[offset + 2] = UInt8((value >> 16) & 0xFF)
        data[offset + 3] = UInt8((value >> 24) & 0xFF)
    }
}
