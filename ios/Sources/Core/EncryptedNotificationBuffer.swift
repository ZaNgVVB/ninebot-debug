import Foundation

/// Exact port of NinebotDebug's `EncryptedNotificationBuffer.java` stream framer.
/// Wire frame layout: `5A A5 <payloadLen> <src> <dst> <cmd> <idx> <payload...> <mac4/crc4> <ctr2>`
/// Total wire length = `payloadLen + 13`.
final class EncryptedNotificationBuffer {
    private var buffer = Data()

    func reset() {
        buffer.removeAll(keepingCapacity: false)
    }

    func append(_ value: Data) -> [Data] {
        guard !value.isEmpty else { return [] }
        buffer.append(value)
        let bytes = [UInt8](buffer)
        var frames: [Data] = []
        var offset = 0

        while bytes.count - offset >= 3 {
            if bytes[offset] != 0x5A || bytes[offset + 1] != 0xA5 {
                offset += 1
                continue
            }
            let wireLength = Int(bytes[offset + 2]) + 13
            if bytes.count - offset < wireLength {
                break
            }
            frames.append(Data(bytes[offset..<(offset + wireLength)]))
            offset += wireLength
        }

        if offset >= bytes.count {
            buffer.removeAll(keepingCapacity: true)
        } else if offset > 0 {
            buffer = Data(bytes[offset...])
        }
        return frames
    }
}
