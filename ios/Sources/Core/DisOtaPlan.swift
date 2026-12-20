import Foundation

/// DIS OTA chunk planner & IAP checksum calculator.
/// Ported from `VehicleBleClient.java` and PR #200 (`DisOtaPlan.java`), extended with MZ1 30 `nanoboot` rules.
struct DisOtaPlan {
    static let standardChunkLength = 128
    static let fastChunkLength = 224
    static let flashSectorSize = 4096
    static let fastMinMtu = 240 // 224 + 13 (Enc2) + 3 (ATT)
    static let mz130MaxFirmwareSize = 0x70000 // nanoboot 0x080004a0 hard limit (458,752 B)

    let lockedTo128: Bool
    let useFast224: Bool
    let padFinalStandardPacket: Bool
    let firmware: Data
    let offsets: [Int]

    init(
        firmware: Data,
        effectiveMtu: Int,
        lockTo128: Bool,
        padFinalStandardPacket: Bool
    ) {
        self.firmware = firmware
        self.lockedTo128 = lockTo128
        self.useFast224 = !lockTo128 && effectiveMtu >= Self.fastMinMtu
        self.padFinalStandardPacket = padFinalStandardPacket

        let limit = useFast224 ? Self.fastChunkLength : Self.standardChunkLength
        var builtOffsets: [Int] = []
        var offset = 0
        while offset < firmware.count {
            builtOffsets.append(offset)
            let sectorRemaining = Self.flashSectorSize - (offset % Self.flashSectorSize)
            let remaining = min(sectorRemaining, firmware.count - offset)
            offset += min(limit, remaining)
        }
        self.offsets = builtOffsets
    }

    static func forVehicle(
        firmware: Data,
        effectiveMtu: Int,
        profile: VehicleProfile,
        serial: String?
    ) -> DisOtaPlan {
        let isMz130 = profile == .mz1_30 || VehicleModelCatalog.isMz130Serial(serial)
        let isF90m = profile == .f90m || VehicleModelCatalog.isF90mSerial(serial)
        let locked = isMz130 || isF90m
        // nanoboot (MZ1 30) verifies written + len == total and sums exact received bytes;
        // do not zero-pad past firmware.count when MZ1 30 mode is active.
        return DisOtaPlan(
            firmware: firmware,
            effectiveMtu: effectiveMtu,
            lockTo128: locked,
            padFinalStandardPacket: !isMz130
        )
    }

    var packetCount: Int {
        offsets.count
    }

    var modeDescription: String {
        if useFast224 {
            return "224B 扇区对齐高速模式"
        }
        return lockedTo128 ? "128B 强制锁定模式" : "128B 标准模式"
    }

    func packet(at index: Int) -> Data {
        let start = offsets[index]
        let end = (index + 1 < offsets.count) ? offsets[index + 1] : firmware.count
        var slice = firmware.subdata(in: start..<end)
        if !useFast224 && padFinalStandardPacket && slice.count < Self.standardChunkLength {
            slice.append(Data(repeating: 0, count: Self.standardChunkLength - slice.count))
        }
        return slice
    }

    /// Exact match to `VehicleBleClient.calculateIapCrc()` and `nanoboot` `0x08000608..0x080006de`:
    /// bitwise NOT of 32-bit unsigned sum of all ciphertext bytes.
    static func calculateIapCrc(_ data: Data) -> UInt32 {
        var sum: UInt32 = 0
        for byte in data {
            sum = sum &+ UInt32(byte)
        }
        return ~sum
    }

    static func validateMz130Size(_ size: Int) -> String? {
        if size <= 0 {
            return "固件文件为空"
        }
        if size > mz130MaxFirmwareSize {
            return "固件体积 \(size) B 超过 nanoboot 上限 \(mz130MaxFirmwareSize) B (0x70000)"
        }
        if size % 8 != 0 {
            return "固件体积 \(size) B 未按 8 字节对齐（nanoboot 会拒绝）"
        }
        return nil
    }
}
