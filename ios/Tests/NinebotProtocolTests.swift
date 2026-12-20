import XCTest
@testable import NinebotDebugIOS

final class NinebotProtocolTests: XCTestCase {
    // MARK: - Golden Vectors generated directly from NinebotEncryption2.java & NinebotTea.java

    func testEncryption2InitialMatchesJavaReference() throws {
        let enc = try NinebotEncryption2(bluetoothName: "47DBA2512A0001")
        let precommPlain = hex("5aa5003e045b00")
        let encrypted = try enc.encryptInitial(precommPlain)
        XCTAssertEqual(hexString(encrypted), "5aa5003476c602000062ff0000")

        let decrypted = try enc.decryptInitial(encrypted)
        XCTAssertEqual(decrypted, precommPlain)
    }

    func testEncryption2SessionFramesMatchJavaReference() throws {
        let enc = try NinebotEncryption2(bluetoothName: "47DBA2512A0001")
        let auth16 = hex("0102030405060708090a0b0c0d0e0f10")
        let pass16 = hex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
        try enc.establish(password16: pass16, auth16: auth16)

        let authPlain = hex("5aa50e3e045d003437444241323531324130303031")
        let authEnc = try enc.encryptFrame(counter: 2, plainFrame: authPlain)
        XCTAssertEqual(
            hexString(authEnc),
            "5aa50eefed44511abdab88aab258627e209b3e12abd16d22fc0002"
        )

        let authDec = try enc.decryptFrame(authEnc)
        XCTAssertEqual(authDec.counter, 2)
        XCTAssertTrue(authDec.valid)
        XCTAssertEqual(authDec.plain, authPlain)

        // 128-byte IAP_WRITE frame spanning 9 AES blocks
        var iap128 = Data([0x5A, 0xA5, 0x80, 0x3E, 0x01, 0x08, 0x00])
        for i in 0..<128 {
            iap128.append(UInt8((i * 7 + 3) & 0xFF))
        }
        let iap128Enc = try enc.encryptFrame(counter: 0x0123, plainFrame: iap128)
        XCTAssertEqual(
            hexString(iap128Enc),
            "5aa580a1c07d27ed8cc95a59e6c2edfd51d8699e2176d0e327e1a40b3f90d29438fd28a8f1b4ae6df8fe578ab8adb30a45cbf390c5d0b0a5115a41da151bb22c2bac65652f7a47f06ac696c4675c431f2dec4929eaf6b17a3c79515306f483b774a9d214a7157ceccdf0f9aa1a8fb3c95a2d0322f6233a34ecab5a1470aa24d7593b393fad8192a7a6ca2d0123"
        )
        let iap128Dec = try enc.decryptFrame(iap128Enc)
        XCTAssertEqual(iap128Dec.counter, 0x0123)
        XCTAssertTrue(iap128Dec.valid)
        XCTAssertEqual(iap128Dec.plain, iap128)
    }

    func testEncryption2LongNameFallbackPairingMatchesJavaReference() throws {
        let enc = try NinebotEncryption2(bluetoothName: "47DBA2512A0001XYZ99")
        let auth16 = hex("0102030405060708090a0b0c0d0e0f10")
        try enc.establishPairing(auth16: auth16)
        let pairReq = hex("5aa5043e010700009a0500")
        let encrypted = try enc.encryptFrame(counter: 5, plainFrame: pairReq)
        XCTAssertEqual(hexString(encrypted), "5aa504d9bad3d8519ace28a70b72a00005")
    }

    func testNinebotTeaMatchesJavaReference() throws {
        let tea = NinebotTea()
        let plain = Data("RAW F43VCU TEST PAYLOAD 0123456789ABCDEF".utf8)
        let encrypted = tea.encrypt(plain)
        XCTAssertEqual(
            hexString(encrypted),
            "0478cd3aeaeaffac0ab55aefb6238e45ac1fd5d933532a025c4acbc21775546655c1e651e5e212cc118c3c6dd7fa2a87"
        )
        let decrypted = try tea.decrypt(encrypted)
        XCTAssertEqual(
            hexString(decrypted),
            "524157204634335643552054455354205041594c4f4144203031323334353637383941424344454600000000"
        )
    }

    // MARK: - Bundled MZ1 30 Firmware Verification (SHA-256 + TEA + RAW F43VCU CRC32 + IAP CRC)

    func testBundledMz130FirmwareAssetsIntegrity() throws {
        let stock = try VerifiedFirmware.loadBuiltIn(.mz130Stock)
        XCTAssertEqual(stock.data.count, 367_104)
        XCTAssertEqual(stock.iapCrc, 0xFD34_F0E7)
        XCTAssertTrue(stock.teaVerified)
        XCTAssertNil(stock.warningMessage)
        let stockRaw = try XCTUnwrap(stock.rawContainer)
        XCTAssertEqual(stockRaw.platformTag, "RAW F43VCU")
        XCTAssertEqual(stockRaw.decryptedLength, 367_100)
        XCTAssertEqual(stockRaw.expectedCrc32, 0xB99B_B581)
        XCTAssertTrue(stockRaw.crc32Valid)

        let speed = try VerifiedFirmware.loadBuiltIn(.mz130SpeedKw)
        XCTAssertEqual(speed.data.count, 367_104)
        XCTAssertEqual(speed.iapCrc, 0xFD35_1CEB)
        XCTAssertTrue(speed.teaVerified)
        XCTAssertNil(speed.warningMessage)
        let speedRaw = try XCTUnwrap(speed.rawContainer)
        XCTAssertEqual(speedRaw.platformTag, "RAW F43VCU")
        XCTAssertEqual(speedRaw.expectedCrc32, 0x8170_F1E5)
        XCTAssertTrue(speedRaw.crc32Valid)
    }

    // MARK: - 47DB Catalog & MZ1 30 128B Locking + Handshake Schedule

    func testModelCatalogRecognizes47DBMz130() {
        let match = VehicleModelCatalog.find("47DBA2512A0001")
        XCTAssertEqual(match?.code, "47DB")
        XCTAssertEqual(match?.displayName, "Mz1 30")
        XCTAssertTrue(VehicleModelCatalog.isKnownSerial("47DBA2512A0001"))
        XCTAssertTrue(VehicleModelCatalog.isVehicleCandidate("47DBA2512A0001"))
        XCTAssertTrue(VehicleModelCatalog.isMz130Serial("47DBA2512A0001"))
        XCTAssertEqual(VehicleProfile.autoSelect(forSerial: "47DBA2512A0001"), .mz1_30)
        XCTAssertFalse(VehicleModelCatalog.isVehicleCandidate("NBNavi47DBA2512"))
    }

    func testDisOtaPlanLocks128BForMz130EvenWithLargeMtu() {
        let stockBytes = Data(repeating: 0xAA, count: 367_104)
        let plan = DisOtaPlan.forVehicle(
            firmware: stockBytes,
            effectiveMtu: 517,
            profile: .mz1_30,
            serial: "47DBA2512A0001"
        )
        XCTAssertTrue(plan.lockedTo128)
        XCTAssertFalse(plan.useFast224)
        XCTAssertFalse(plan.padFinalStandardPacket)
        XCTAssertEqual(plan.packetCount, 2868)
        XCTAssertEqual(plan.packet(at: 0).count, 128)
        XCTAssertEqual(plan.packet(at: 2867).count, 128)

        // Custom MZ1 30 size (8-byte aligned, non-128 multiple): tail must stay exact length for nanoboot
        let customMz1 = Data(repeating: 0x55, count: 128 * 3 + 16)
        let customPlan = DisOtaPlan.forVehicle(
            firmware: customMz1,
            effectiveMtu: 517,
            profile: .mz1_30,
            serial: "47DBA2512A0001"
        )
        XCTAssertEqual(customPlan.packetCount, 4)
        XCTAssertEqual(customPlan.packet(at: 3).count, 16)

        // Generic profile with large MTU still uses 224B sector-aligned fast mode
        let fastPlan = DisOtaPlan.forVehicle(
            firmware: stockBytes,
            effectiveMtu: 247,
            profile: .mz3_30,
            serial: "4LDAB2512A0001"
        )
        XCTAssertFalse(fastPlan.lockedTo128)
        XCTAssertTrue(fastPlan.useFast224)
        XCTAssertEqual(fastPlan.packet(at: 0).count, 224)
    }

    func testMz130HandshakeScheduleAndAckMatching() {
        let autoSchedule = Mz130HandshakePlanner.schedule(for: .auto)
        XCTAssertEqual(autoSchedule.first?.txSourceId, NinebotProtocol.btBoardId)
        XCTAssertEqual(autoSchedule.first?.isInitialKick, true)
        XCTAssertTrue(autoSchedule.contains { $0.txSourceId == NinebotProtocol.tftBoardId })

        let ackTo3E = Data([0x5A, 0xA5, 0x00, 0x01, 0x3E, 0x0B, 0x00])
        let ackTo23 = Data([0x5A, 0xA5, 0x00, 0x01, 0x23, 0x0B, 0x00])
        XCTAssertTrue(NinebotProtocol.matchesDisIapAck(ackTo3E, acceptTftDst: true))
        XCTAssertTrue(NinebotProtocol.matchesDisIapAck(ackTo23, acceptTftDst: true))
        XCTAssertFalse(NinebotProtocol.matchesDisIapAck(ackTo23, acceptTftDst: false))

        let upgradeScreen = Data([0x5A, 0xA5, 0x02, 0x01, 0x23, 0x03, 0x52, 0x10, 0x00])
        XCTAssertTrue(NinebotProtocol.isNanobootUpgradeScreenFrame(upgradeScreen))
    }

    func testNotificationBufferReassemblesFragmentedAndPipelinedFrames() {
        let buffer = EncryptedNotificationBuffer()
        let frame1 = hex("5aa5003476c602000062ff0000") // 13 bytes
        let frame2 = hex("5aa504d9bad3d8519ace28a70b72a00005") // 17 bytes
        let combined = Data([0xFF, 0x00]) + frame1 + frame2

        var collected: [Data] = []
        collected.append(contentsOf: buffer.append(combined.subdata(in: 0..<7)))
        XCTAssertTrue(collected.isEmpty)
        collected.append(contentsOf: buffer.append(combined.subdata(in: 7..<20)))
        XCTAssertEqual(collected.count, 1)
        XCTAssertEqual(collected[0], frame1)
        collected.append(contentsOf: buffer.append(combined.subdata(in: 20..<combined.count)))
        XCTAssertEqual(collected.count, 2)
        XCTAssertEqual(collected[1], frame2)
    }

    // MARK: - Helpers

    private func hex(_ value: String) -> Data {
        var bytes = [UInt8]()
        var idx = value.startIndex
        while idx < value.endIndex {
            let next = value.index(idx, offsetBy: 2)
            bytes.append(UInt8(value[idx..<next], radix: 16)!)
            idx = next
        }
        return Data(bytes)
    }

    private func hexString(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
