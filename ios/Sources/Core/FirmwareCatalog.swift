import CryptoKit
import Foundation

enum VehicleProfile: String, CaseIterable, Identifiable {
    case mz1_30 = "MZ1 30"
    case f90m = "F90M / 老款 FZMix"
    case mz3_30 = "MZ3 30"
    case mzmix2024 = "MZMIX2024"
    case mzmix25 = "MZ MIX 25"
    case fz330 = "FZ330"
    case fz3_110 = "Fz3 110"
    case cz90 = "Cz90"
    case customGeneric = "通用 Ninebot DIS"

    var id: String { rawValue }

    var usesMz130Nanoboot: Bool {
        self == .mz1_30
    }

    var subtitle: String {
        switch self {
        case .mz1_30:
            return "47DB · RAW F43VCU · nanoboot 重试握手 + 强制 128B 分包"
        case .f90m:
            return "N9DF · 强制 128B 分包（兼容 PR #200）"
        default:
            return "标准 Ninebot DIS IAP 协议（支持导入自定义 .bin 固件）"
        }
    }

    static func autoSelect(forSerial serial: String?) -> VehicleProfile? {
        let code = String(VehicleModelCatalog.normalize(serial).prefix(4))
        switch code {
        case "47DB": return .mz1_30
        case "N9DF": return .f90m
        case "4LDA", "4LDB": return .mz3_30
        case "0WDA": return .mzmix2024
        case "2PDE", "2PDD": return .mzmix25
        case "36DC": return .fz330
        case "36DB": return .fz3_110
        case "0MDA": return .cz90
        default: return nil
        }
    }
}

struct BuiltInFirmware: Identifiable, Equatable {
    let id: String
    let profile: VehicleProfile
    let title: String
    let subtitle: String
    let resourceName: String
    let expectedSize: Int
    let expectedSha256: String
    let isStockRecovery: Bool
    let warningBadge: String

    static let mz130Stock = BuiltInFirmware(
        id: "mz1_30_stock",
        profile: .mz1_30,
        title: "DIS · MZ1 30 v2.0.4 恢复原厂固件",
        subtitle: "首轮实车验证推荐先刷此原厂包确认完整链路（RAW F43VCU）",
        resourceName: "MZ1_30_DIS_v2_0_4_stock.bin",
        expectedSize: 367_104,
        expectedSha256: "01f9ae9a0d97ad2ec249cd91a7e3d6f72966a82d85221165a961a26fa35de80b",
        isStockRecovery: true,
        warningBadge: "原厂恢复 · 推荐首测"
    )

    static let mz130SpeedKw = BuiltInFirmware(
        id: "mz1_30_speed_kw",
        profile: .mz1_30,
        title: "DIS · MZ1 30 v2.0.4 解速 + KW 固件",
        subtitle: "第三方用户上传，仅较原厂改动 7 字节（含 CRC32），建议原厂包测通后再刷",
        resourceName: "MZ1_30_DIS_v2_0_4_speed_kw.bin",
        expectedSize: 367_104,
        expectedSha256: "af40988b50df9ca53ca9f7d3587661e673ca4394d25ab6a44b678f5dbd1028d5",
        isStockRecovery: false,
        warningBadge: "第三方上传 · 尚未实车验证"
    )

    static let all: [BuiltInFirmware] = [mz130Stock, mz130SpeedKw]

    static func items(for profile: VehicleProfile) -> [BuiltInFirmware] {
        all.filter { $0.profile == profile }
    }
}

struct VerifiedFirmware: Equatable {
    let displayName: String
    let data: Data
    let sha256: String
    let iapCrc: UInt32
    let teaVerified: Bool
    let rawContainer: NinebotTea.RawContainerInfo?
    let builtInMatch: BuiltInFirmware?
    let warningMessage: String?

    static func loadBuiltIn(_ spec: BuiltInFirmware, bundle: Bundle = .main) throws -> VerifiedFirmware {
        let baseName = (spec.resourceName as NSString).deletingPathExtension
        let ext = (spec.resourceName as NSString).pathExtension
        guard let url = bundle.url(forResource: baseName, withExtension: ext) else {
            throw NSError(
                domain: "FirmwareCatalog",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "安装包内未找到固件资源：\(spec.resourceName)"]
            )
        }
        let data = try Data(contentsOf: url)
        guard data.count == spec.expectedSize else {
            throw NSError(
                domain: "FirmwareCatalog",
                code: -2,
                userInfo: [NSLocalizedDescriptionKey: "固件大小不匹配：期望 \(spec.expectedSize) B，实际 \(data.count) B"]
            )
        }
        let sha = sha256Hex(data)
        guard sha.lowercased() == spec.expectedSha256.lowercased() else {
            throw NSError(
                domain: "FirmwareCatalog",
                code: -3,
                userInfo: [NSLocalizedDescriptionKey: "固件 SHA-256 校验失败：\n期望 \(spec.expectedSha256)\n实际 \(sha)"]
            )
        }
        return inspect(data: data, displayName: spec.resourceName, builtInMatch: spec)
    }

    static func inspect(
        data: Data,
        displayName: String,
        builtInMatch: BuiltInFirmware? = nil
    ) -> VerifiedFirmware {
        let sha = sha256Hex(data)
        let iapCrc = DisOtaPlan.calculateIapCrc(data)
        let matched = builtInMatch ?? BuiltInFirmware.all.first { $0.expectedSha256.lowercased() == sha.lowercased() }

        let tea = NinebotTea()
        var teaOk = false
        var rawInfo: NinebotTea.RawContainerInfo?
        var warning: String?

        do {
            rawInfo = try tea.inspectRawContainer(encryptedFirmware: data)
            teaOk = true
            if let info = rawInfo, !info.crc32Valid {
                warning = String(
                    format: "RAW 内部 CRC32 校验失败 (头 0x%08X != 实算 0x%08X)",
                    info.expectedCrc32,
                    info.actualCrc32
                )
            }
        } catch {
            teaOk = false
            warning = "TEA 容器解密/校验未通过：\(error.localizedDescription)"
        }

        return VerifiedFirmware(
            displayName: displayName,
            data: data,
            sha256: sha,
            iapCrc: iapCrc,
            teaVerified: teaOk,
            rawContainer: rawInfo,
            builtInMatch: matched,
            warningMessage: warning
        )
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
