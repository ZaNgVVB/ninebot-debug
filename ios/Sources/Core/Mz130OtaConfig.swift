import Foundation

/// Routing & retry configuration for MZ1 30 (`RAW F43VCU` + `nanoboot`) DIS IAP.
enum Mz130RouteMode: String, CaseIterable, Identifiable {
    case auto = "auto"
    case force3E = "force3E"
    case force23 = "force23"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .auto: return "自动适配 (推荐)"
        case .force3E: return "强制 src=0x3E (蓝牙 App)"
        case .force23: return "强制 src=0x23 (模拟 TFT)"
        }
    }

    var detail: String {
        switch self {
        case .auto:
            return "先发 0x3E 触发进入 nanoboot 并重试 4 次；若无应答则自动切 0x23 探测，同时接收 dst=0x3E 或 0x23 回包并锁定可用路由。"
        case .force3E:
            return "全部使用 src=0x3E 发送，兼容接收 dst=0x3E 与 0x23 应答（适用于 4.3 寸 TFT 自动代理的情况 A）。"
        case .force23:
            return "全部使用 src=0x23 发送，兼容接收 dst=0x23 与 0x3E 应答（适用于 TFT 透传不改写源地址的情况 B）。"
        }
    }
}

struct Mz130HandshakeAttempt: Equatable {
    let attemptNumber: Int
    let txSourceId: UInt8
    let waitMs: Int
    let isInitialKick: Bool
}

struct Mz130HandshakeResult: Equatable {
    enum RouteVerdict: String {
        case caseATftProxied = "情况 A：TFT 网关自动代理 (0x3E ↔ 0x23)"
        case caseBDirect23 = "情况 B：需使用 src=0x23 / 监听 dst=0x23"
        case mixedAsymmetric = "混合路由：发送 0x3E 但回包保持 dst=0x23"
    }

    let txSourceId: UInt8
    let rxDestinationId: UInt8
    let ackCommand: UInt8
    let attemptNumber: Int
    let elapsedMs: Int
    let recoveredFromStatus5: Bool
    let observedUpgradeNotify: Bool
    let unsolicitedFrameCount: Int
    let rawAckFrame: Data

    var verdict: RouteVerdict {
        if txSourceId == NinebotProtocol.btBoardId && rxDestinationId == NinebotProtocol.btBoardId {
            return .caseATftProxied
        }
        if txSourceId == NinebotProtocol.btBoardId && rxDestinationId == NinebotProtocol.tftBoardId {
            return .mixedAsymmetric
        }
        return .caseBDirect23
    }

    var routeSummary: String {
        String(format: "TX src=0x%02X -> dst=0x01 | RX src=0x01 -> dst=0x%02X (cmd=0x%02X)", txSourceId, rxDestinationId, ackCommand)
    }
}

enum NinebotProtocol {
    static let disBoardId: UInt8 = 0x01
    static let bleBoardId: UInt8 = 0x04
    static let tftBoardId: UInt8 = 0x23
    static let btBoardId: UInt8 = 0x3E

    static let cmdRead: UInt8 = 0x01
    static let cmdWrite: UInt8 = 0x02
    static let cmdWriteNoReply: UInt8 = 0x03
    static let cmdReadAck: UInt8 = 0x04
    static let cmdWriteAck: UInt8 = 0x05

    static let cmdIapBegin: UInt8 = 0x07
    static let cmdIapWrite: UInt8 = 0x08
    static let cmdIapCrc: UInt8 = 0x09
    static let cmdIapReset: UInt8 = 0x0A
    static let cmdIapAck: UInt8 = 0x0B

    static func buildBoardPlainFrame(
        sourceId: UInt8 = btBoardId,
        boardId: UInt8,
        command: UInt8,
        index: UInt8,
        data: Data
    ) throws -> Data {
        guard data.count <= 255 else {
            throw NSError(
                domain: "NinebotProtocol",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "IAP 单包数据超过 255 字节 (\(data.count))"]
            )
        }
        var frame = Data(capacity: 7 + data.count)
        frame.append(0x5A)
        frame.append(0xA5)
        frame.append(UInt8(data.count))
        frame.append(sourceId)
        frame.append(boardId)
        frame.append(command)
        frame.append(index)
        frame.append(data)
        return frame
    }

    static func uint32LE(_ value: UInt32) -> Data {
        Data([
            UInt8(value & 0xFF),
            UInt8((value >> 8) & 0xFF),
            UInt8((value >> 16) & 0xFF),
            UInt8((value >> 24) & 0xFF)
        ])
    }

    static func isIapAckCommand(_ command: UInt8) -> Bool {
        command >= cmdIapBegin && command <= cmdIapAck
    }

    /// Matches a DIS IAP ACK frame. When `acceptTftDst` is true (MZ1 30 mode), accepts both `dst=0x3E` and `dst=0x23`.
    static func matchesDisIapAck(_ frame: Data, acceptTftDst: Bool) -> Bool {
        guard frame.count >= 7 else { return false }
        let bytes = [UInt8](frame)
        guard bytes[3] == disBoardId else { return false }
        let dstOk = bytes[4] == btBoardId || (acceptTftDst && bytes[4] == tftBoardId)
        guard dstOk else { return false }
        return isIapAckCommand(bytes[5])
    }

    /// Detects `nanoboot` periodic upgrade-screen notification: `01 -> 23 cmd=03 reg=0x52 val=0x0010`.
    static func isNanobootUpgradeScreenFrame(_ frame: Data) -> Bool {
        guard frame.count >= 9 else { return false }
        let bytes = [UInt8](frame)
        return bytes[3] == disBoardId
            && (bytes[4] == tftBoardId || bytes[4] == btBoardId)
            && bytes[5] == cmdWriteNoReply
            && bytes[6] == 0x52
    }
}

enum Mz130HandshakePlanner {
    /// Generates the deterministic `IAP_BEGIN` kick + retry schedule covering `nanoboot`'s 10-second boot window.
    static func schedule(for mode: Mz130RouteMode) -> [Mz130HandshakeAttempt] {
        switch mode {
        case .auto:
            var list: [Mz130HandshakeAttempt] = [
                Mz130HandshakeAttempt(attemptNumber: 1, txSourceId: NinebotProtocol.btBoardId, waitMs: 700, isInitialKick: true)
            ]
            for n in 2...5 {
                list.append(Mz130HandshakeAttempt(attemptNumber: n, txSourceId: NinebotProtocol.btBoardId, waitMs: 600, isInitialKick: false))
            }
            for n in 6...9 {
                list.append(Mz130HandshakeAttempt(attemptNumber: n, txSourceId: NinebotProtocol.tftBoardId, waitMs: 600, isInitialKick: false))
            }
            for n in 10...11 {
                list.append(Mz130HandshakeAttempt(attemptNumber: n, txSourceId: NinebotProtocol.btBoardId, waitMs: 800, isInitialKick: false))
            }
            return list

        case .force3E:
            var list: [Mz130HandshakeAttempt] = [
                Mz130HandshakeAttempt(attemptNumber: 1, txSourceId: NinebotProtocol.btBoardId, waitMs: 700, isInitialKick: true)
            ]
            for n in 2...9 {
                list.append(Mz130HandshakeAttempt(attemptNumber: n, txSourceId: NinebotProtocol.btBoardId, waitMs: 600, isInitialKick: false))
            }
            return list

        case .force23:
            var list: [Mz130HandshakeAttempt] = [
                Mz130HandshakeAttempt(attemptNumber: 1, txSourceId: NinebotProtocol.tftBoardId, waitMs: 700, isInitialKick: true)
            ]
            for n in 2...9 {
                list.append(Mz130HandshakeAttempt(attemptNumber: n, txSourceId: NinebotProtocol.tftBoardId, waitMs: 600, isInitialKick: false))
            }
            return list
        }
    }
}
