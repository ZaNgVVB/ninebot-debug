import Foundation

/// Structured diagnostic log entry & Ninebot plain frame decoder.
struct BleLogEntry: Identifiable, Equatable {
    enum Direction: String, CaseIterable {
        case tx = "TX"
        case rx = "RX"
        case sys = "SYS"
        case err = "ERR"
    }

    enum Category: String, CaseIterable {
        case general = "GEN"
        case auth = "AUTH"
        case iap = "IAP"
        case unsolicited = "UNSOL"
    }

    let id = UUID()
    let timestamp: Date
    let direction: Direction
    let category: Category
    let summary: String
    let hexDump: String?

    var formattedTimestamp: String {
        Self.formatter.string(from: timestamp)
    }

    var exportLine: String {
        if let hex = hexDump, !hex.isEmpty {
            return "[\(formattedTimestamp)] [\(direction.rawValue)/\(category.rawValue)] \(summary) | hex=\(hex)"
        }
        return "[\(formattedTimestamp)] [\(direction.rawValue)/\(category.rawValue)] \(summary)"
    }

    private static let formatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss.SSS"
        df.locale = Locale(identifier: "en_US_POSIX")
        return df
    }()
}

enum NinebotFrameFormatter {
    static func describePlainFrame(_ frame: Data, counter: Int? = nil, macValid: Bool? = nil) -> String {
        let bytes = [UInt8](frame)
        guard bytes.count >= 7, bytes[0] == 0x5A, bytes[1] == 0xA5 else {
            return "RAW len=\(bytes.count)"
        }
        let len = Int(bytes[2])
        let src = bytes[3]
        let dst = bytes[4]
        let cmd = bytes[5]
        let idx = bytes[6]
        let payload = bytes.count > 7 ? Array(bytes[7...]) : []

        var parts: [String] = []
        if let counter {
            parts.append("ctr=\(counter)")
        }
        if let macValid {
            parts.append(macValid ? "MAC=OK" : "MAC=BAD")
        }
        parts.append("\(boardLabel(src))->\(boardLabel(dst))")
        parts.append(commandLabel(cmd))
        parts.append(String(format: "idx=0x%02X", idx))
        parts.append("len=\(len)")

        if cmd == NinebotProtocol.cmdIapBegin && payload.count >= 4 {
            let size = UInt32(payload[0])
                | (UInt32(payload[1]) << 8)
                | (UInt32(payload[2]) << 16)
                | (UInt32(payload[3]) << 24)
            parts.append("size=\(size)")
        } else if cmd == NinebotProtocol.cmdIapCrc && payload.count >= 4 {
            let crc = UInt32(payload[0])
                | (UInt32(payload[1]) << 8)
                | (UInt32(payload[2]) << 16)
                | (UInt32(payload[3]) << 24)
            parts.append(String(format: "crc=0x%08X", crc))
        } else if cmd == NinebotProtocol.cmdIapAck {
            parts.append("status=\(idx)(\(iapStatusLabel(idx)))")
        } else if cmd == NinebotProtocol.cmdWriteNoReply && idx == 0x52 && payload.count >= 2 {
            let val = UInt16(payload[0]) | (UInt16(payload[1]) << 8)
            parts.append(String(format: "reg0x52=0x%04X%@", val, val == 0x0010 ? "[正在升级]" : ""))
        }

        return parts.joined(separator: " ")
    }

    static func hexString(_ data: Data, maxBytes: Int? = nil) -> String {
        let count = maxBytes.map { min($0, data.count) } ?? data.count
        let prefix = data.prefix(count)
        let hex = prefix.map { String(format: "%02X", $0) }.joined(separator: " ")
        if let maxBytes, data.count > maxBytes {
            return "\(hex) …(\(data.count)B)"
        }
        return hex
    }

    private static func boardLabel(_ id: UInt8) -> String {
        switch id {
        case 0x01: return "0x01(DIS)"
        case 0x04: return "0x04(BLE)"
        case 0x20: return "0x20(ESC)"
        case 0x22: return "0x22(BMS)"
        case 0x23: return "0x23(TFT)"
        case 0x3E: return "0x3E(App)"
        default: return String(format: "0x%02X", id)
        }
    }

    private static func commandLabel(_ cmd: UInt8) -> String {
        switch cmd {
        case 0x01: return "READ(0x01)"
        case 0x02: return "WRITE(0x02)"
        case 0x03: return "WRITE_NR(0x03)"
        case 0x04: return "READ_ACK(0x04)"
        case 0x05: return "WRITE_ACK(0x05)"
        case 0x07: return "IAP_BEGIN(0x07)"
        case 0x08: return "IAP_WRITE(0x08)"
        case 0x09: return "IAP_CRC(0x09)"
        case 0x0A: return "IAP_RESET(0x0A)"
        case 0x0B: return "IAP_ACK(0x0B)"
        case 0x5B: return "PRECOMM(0x5B)"
        case 0x5C: return "PAIR(0x5C)"
        case 0x5D: return "AUTH(0x5D)"
        default: return String(format: "CMD(0x%02X)", cmd)
        }
    }

    private static func iapStatusLabel(_ status: UInt8) -> String {
        switch status {
        case 0: return "OK"
        case 1: return "SIZE_ERR"
        case 2: return "CRC_ERR"
        case 3: return "FLASH_ERR"
        case 4: return "CHECK_ERR"
        case 5: return "RETRY/STATE_RESET"
        case 7: return "LEN_ERR"
        default: return "ERR_\(status)"
        }
    }
}
