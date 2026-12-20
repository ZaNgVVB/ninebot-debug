import CoreBluetooth
import Foundation
import UIKit

struct DiscoveredVehicle: Identifiable, Equatable {
    let id: UUID
    let peripheral: CBPeripheral
    let advertisedName: String?
    let peripheralName: String?
    let rssi: Int
    let serviceUUIDs: [CBUUID]
    let manufacturerHex: String?
    let lastSeen: Date

    var effectiveName: String {
        if let adv = advertisedName?.trimmingCharacters(in: .whitespacesAndNewlines), !adv.isEmpty {
            return adv
        }
        if let name = peripheralName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            return name
        }
        return "(unnamed)"
    }

    var modelMatch: VehicleModelCatalog.Match? {
        VehicleModelCatalog.find(effectiveName)
    }

    var isVehicleCandidate: Bool {
        VehicleModelCatalog.isVehicleCandidate(effectiveName)
    }

    var shortIdentifier: String {
        let str = id.uuidString
        return "****" + String(str.suffix(5))
    }

    static func == (lhs: DiscoveredVehicle, rhs: DiscoveredVehicle) -> Bool {
        lhs.id == rhs.id
            && lhs.advertisedName == rhs.advertisedName
            && lhs.peripheralName == rhs.peripheralName
            && lhs.rssi == rhs.rssi
            && lhs.serviceUUIDs == rhs.serviceUUIDs
    }
}

struct VehicleIdentity: Equatable {
    let savedKeyOnVehicle: Bool
    let authParameter: Data
    let serialBytes: Data
    let serial: String

    var maskedSerial: String {
        guard serial.count >= 4 else { return "****" }
        return "****" + String(serial.suffix(4))
    }

    var modelLabel: String {
        VehicleModelCatalog.scanLabel(serial) ?? "未知车型 (\(serial.prefix(4)))"
    }
}

struct OtaProgressState: Equatable {
    let active: Bool
    let fileName: String
    let stage: String
    let percent: Int
    let completedPackets: Int
    let totalPackets: Int
    let bytesPerSecond: Double
    let estimatedRemainingSeconds: Int?
}

/// CoreBluetooth GATT & Ninebot Encryption2 / DIS OTA engine for iOS.
final class VehicleBleClient: NSObject, ObservableObject {
    // MARK: - GATT UUIDs (exact match to VehicleBleClient.java)
    private static let serviceNordic = CBUUID(string: "6E400001-B5A3-F393-E0A9-E50E24DCCA9E")
    private static let txNordic = CBUUID(string: "6E400002-B5A3-F393-E0A9-E50E24DCCA9E")
    private static let rxNordic = CBUUID(string: "6E400003-B5A3-F393-E0A9-E50E24DCCA9E")

    private static let serviceNinebot = CBUUID(string: "6E400001-0000-0000-006E-696E65626F74")
    private static let txNinebot = CBUUID(string: "6E400002-0000-0000-006E-696E65626F74")
    private static let rxNinebot = CBUUID(string: "6E400003-0000-0000-006E-696E65626F74")

    private static let disBeginTimeoutMs = 3000
    private static let disWriteTimeoutMs = 5000
    private static let disCrcTimeoutMs = 5000
    private static let iapResetSettleNs: UInt64 = 1_500_000_000

    // MARK: - Published UI State (Main thread)
    @Published var bluetoothState: CBManagerState = .unknown
    @Published var isScanning: Bool = false
    @Published var unfilteredScan: Bool = false
    @Published var discoveredVehicles: [DiscoveredVehicle] = []

    @Published var isConnected: Bool = false
    @Published var isAuthenticated: Bool = false
    @Published var isPairingInProgress: Bool = false
    @Published var isOperationInProgress: Bool = false

    @Published var connectedDeviceName: String?
    @Published var connectedPeripheralId: UUID?
    @Published var effectiveMtu: Int = 23
    @Published var maxWriteLengthWithoutResponse: Int = 20
    @Published var statusText: String = "等待扫描 Ninebot 车辆…"
    @Published var currentIdentity: VehicleIdentity?
    @Published var hasLocalSavedKey: Bool = false

    @Published var selectedProfile: VehicleProfile = .mz1_30
    @Published var mz130RouteMode: Mz130RouteMode = .auto
    @Published var verboseHexLogging: Bool = false

    @Published var lastHandshakeResult: Mz130HandshakeResult?
    @Published var lastHandshakeError: String?
    @Published var otaProgress = OtaProgressState(
        active: false,
        fileName: "",
        stage: "",
        percent: 0,
        completedPackets: 0,
        totalPackets: 0,
        bytesPerSecond: 0,
        estimatedRemainingSeconds: nil
    )
    @Published var logs: [BleLogEntry] = []

    // MARK: - Internal BLE State (accessed strictly on bleQueue)
    private let bleQueue = DispatchQueue(label: "com.zangvvb.ninebotdebug.ble", qos: .userInitiated)
    private var central: CBCentralManager!
    private let keyStore = PairingKeyStore()
    private let receiveBuffer = EncryptedNotificationBuffer()

    private var scanHits: [UUID: DiscoveredVehicle] = [:]
    private var scanStopWorkItem: DispatchWorkItem?

    private var activePeripheral: CBPeripheral?
    private var activeAdvertisedName: String?
    private var txChar: CBCharacteristic?
    private var rxChar: CBCharacteristic?
    private var encryption: NinebotEncryption2?
    private var counter: Int = 2
    private var highestReceived: Int = -1
    private var authenticatedInternal: Bool = false
    private var operationBusyInternal: Bool = false
    private var otaActiveInternal: Bool = false
    private var otaPacketCounterInternal: Int = 0
    private var verboseHexInternal: Bool = false

    private var pending: PendingRequest?
    private var writeWithResponseContinuation: CheckedContinuation<Void, Error>?
    private var readyToWriteContinuations: [CheckedContinuation<Void, Error>] = []
    private var unsolicitedObserver: ((Data) -> Void)?

    private final class PendingRequest {
        let predicate: (Data) -> Bool
        let initial: Bool
        let ignoreMacMismatch: Bool
        let interim: ((Data) -> Void)?
        let disconnectOnTimeout: Bool
        var continuation: CheckedContinuation<Data, Error>?
        var bufferedResult: Result<Data, Error>?
        var timeoutWorkItem: DispatchWorkItem?

        init(
            predicate: @escaping (Data) -> Bool,
            initial: Bool,
            ignoreMacMismatch: Bool,
            disconnectOnTimeout: Bool,
            interim: ((Data) -> Void)?
        ) {
            self.predicate = predicate
            self.initial = initial
            self.ignoreMacMismatch = ignoreMacMismatch
            self.disconnectOnTimeout = disconnectOnTimeout
            self.interim = interim
        }

        func finish(_ result: Result<Data, Error>) {
            timeoutWorkItem?.cancel()
            timeoutWorkItem = nil
            if let cont = continuation {
                continuation = nil
                cont.resume(with: result)
            } else if bufferedResult == nil {
                bufferedResult = result
            }
        }
    }

    override init() {
        super.init()
        central = CBCentralManager(delegate: self, queue: bleQueue)
    }

    func setVerboseHexLogging(_ enabled: Bool) {
        verboseHexLogging = enabled
        bleQueue.async { [weak self] in
            self?.verboseHexInternal = enabled
        }
    }

    // MARK: - Scanning

    func startScan(unfiltered: Bool) {
        bleQueue.async { [weak self] in
            guard let self else { return }
            guard self.central.state == .poweredOn else {
                self.updateStatus("蓝牙未开启或未授权，请在系统设置中打开蓝牙权限。")
                return
            }
            self.scanStopWorkItem?.cancel()
            self.scanHits.removeAll()
            DispatchQueue.main.async {
                self.unfilteredScan = unfiltered
                self.isScanning = true
                self.discoveredVehicles = []
                self.statusText = unfiltered ? "正在扫描附近全部 BLE 设备…" : "正在扫描 Ninebot 车辆（已含 47DB / MZ1 30）…"
            }
            self.appendLog(
                .sys,
                .general,
                unfiltered ? "开始无过滤扫描（12 秒）" : "开始车型过滤扫描（12 秒，含 47DB Mz1 30）"
            )
            self.central.scanForPeripherals(
                withServices: nil,
                options: [CBCentralManagerScanOptionAllowDuplicatesKey: true]
            )
            let stopWork = DispatchWorkItem { [weak self] in
                self?.stopScanInternal(reason: "扫描结束")
            }
            self.scanStopWorkItem = stopWork
            self.bleQueue.asyncAfter(deadline: .now() + 12.0, execute: stopWork)
        }
    }

    func stopScan() {
        bleQueue.async { [weak self] in
            self?.stopScanInternal(reason: "已停止扫描")
        }
    }

    private func stopScanInternal(reason: String) {
        scanStopWorkItem?.cancel()
        scanStopWorkItem = nil
        if central.isScanning {
            central.stopScan()
        }
        DispatchQueue.main.async {
            if self.isScanning {
                self.isScanning = false
                if !self.isConnected {
                    self.statusText = "\(reason)，发现 \(self.discoveredVehicles.count) 台设备"
                }
            }
        }
    }

    // MARK: - Connect / Disconnect

    func connect(to vehicle: DiscoveredVehicle) {
        bleQueue.async { [weak self] in
            guard let self else { return }
            self.stopScanInternal(reason: "已选择车辆")
            self.disconnectInternal(reason: "正在重新建立连接", notifyUI: false)

            let name = vehicle.effectiveName
            guard name != "(unnamed)", !name.isEmpty else {
                self.appendLog(.err, .auth, "所选设备缺少蓝牙广播名，无法派生 Encryption2 初始密钥")
                self.updateStatus("蓝牙广播名不可用，无法派生 Encryption2 初始密钥")
                return
            }

            self.activePeripheral = vehicle.peripheral
            self.activeAdvertisedName = name
            self.receiveBuffer.reset()
            self.counter = 2
            self.highestReceived = -1
            self.authenticatedInternal = false
            self.operationBusyInternal = false

            DispatchQueue.main.async {
                self.connectedDeviceName = name
                self.connectedPeripheralId = vehicle.id
                self.currentIdentity = nil
                self.hasLocalSavedKey = false
                self.lastHandshakeResult = nil
                self.lastHandshakeError = nil
                self.statusText = "正在建立 GATT 连接：\(name)…"
            }
            self.appendLog(
                .sys,
                .auth,
                "连接目标 name=\(name) id=\(vehicle.shortIdentifier) rssi=\(vehicle.rssi) dBm"
            )
            vehicle.peripheral.delegate = self
            self.central.connect(vehicle.peripheral, options: nil)
        }
    }

    func disconnect(reason: String = "已主动断开车辆连接") {
        bleQueue.async { [weak self] in
            self?.disconnectInternal(reason: reason, notifyUI: true)
        }
    }

    private func disconnectInternal(reason: String, notifyUI: Bool) {
        let error = NSError(
            domain: "VehicleBleClient",
            code: -10,
            userInfo: [NSLocalizedDescriptionKey: reason]
        )
        if let req = pending {
            pending = nil
            req.finish(.failure(error))
        }
        if let cont = writeWithResponseContinuation {
            writeWithResponseContinuation = nil
            cont.resume(throwing: error)
        }
        let waiters = readyToWriteContinuations
        readyToWriteContinuations.removeAll()
        waiters.forEach { $0.resume(throwing: error) }

        if let peripheral = activePeripheral {
            peripheral.delegate = nil
            central.cancelPeripheralConnection(peripheral)
        }
        activePeripheral = nil
        txChar = nil
        rxChar = nil
        encryption = nil
        receiveBuffer.reset()
        authenticatedInternal = false
        operationBusyInternal = false
        otaActiveInternal = false
        otaPacketCounterInternal = 0
        unsolicitedObserver = nil

        if notifyUI {
            appendLog(.sys, .general, "断开连接：\(reason)")
            DispatchQueue.main.async {
                UIApplication.shared.isIdleTimerDisabled = false
                self.isConnected = false
                self.isAuthenticated = false
                self.isPairingInProgress = false
                self.isOperationInProgress = false
                self.currentIdentity = nil
                self.hasLocalSavedKey = false
                self.effectiveMtu = 23
                self.maxWriteLengthWithoutResponse = 20
                self.statusText = reason
                if self.otaProgress.active {
                    self.otaProgress = OtaProgressState(
                        active: false,
                        fileName: self.otaProgress.fileName,
                        stage: reason,
                        percent: self.otaProgress.percent,
                        completedPackets: self.otaProgress.completedPackets,
                        totalPackets: self.otaProgress.totalPackets,
                        bytesPerSecond: 0,
                        estimatedRemainingSeconds: nil
                    )
                }
            }
        }
    }

    // MARK: - Auth: Precomm, Quick Login & Temporary Pairing

    private func startHandshakeOnBleQueue() {
        guard let name = activeAdvertisedName else {
            disconnectInternal(reason: "缺少广播名，无法初始化 Encryption2", notifyUI: true)
            return
        }
        do {
            encryption = try NinebotEncryption2(bluetoothName: name)
        } catch {
            appendLog(.err, .auth, "Encryption2 初始化失败：\(error.localizedDescription)")
            disconnectInternal(reason: "Encryption2 初始化失败", notifyUI: true)
            return
        }
        updateStatus("蓝牙通道已就绪，正在读取车辆身份 (PRECOMM)…")
        Task { [weak self] in
            guard let self else { return }
            do {
                let identity = try await self.precomm()
                let savedKey = self.keyStore.load(
                    forSerial: identity.serial,
                    peripheralId: self.activePeripheral?.identifier
                )
                DispatchQueue.main.async {
                    self.currentIdentity = identity
                    self.hasLocalSavedKey = (savedKey != nil)
                    if let autoProfile = VehicleProfile.autoSelect(forSerial: identity.serial) {
                        self.selectedProfile = autoProfile
                    }
                    if identity.savedKeyOnVehicle && savedKey != nil {
                        self.statusText = "已识别 \(identity.modelLabel)，可点击「快速认证」或「临时配对」"
                    } else {
                        self.statusText = "已识别 \(identity.modelLabel)，请点击「临时配对认证」"
                    }
                }
                self.appendLog(
                    .sys,
                    .auth,
                    "车辆身份就绪 serial=\(identity.maskedSerial) model=\(identity.modelLabel) savedKeyOnVehicle=\(identity.savedKeyOnVehicle) localKey=\(savedKey != nil)"
                )
            } catch {
                self.appendLog(.err, .auth, "PRECOMM 失败：\(error.localizedDescription)")
                self.bleQueue.async {
                    self.disconnectInternal(reason: "读取车辆身份失败：\(error.localizedDescription)", notifyUI: true)
                }
            }
        }
    }

    func precomm() async throws -> VehicleIdentity {
        let plain = Data([0x5A, 0xA5, 0x00, 0x3E, 0x04, 0x5B, 0x00])
        let response = try await sendInitialAndWait(
            plain: plain,
            timeoutMs: 6000,
            predicate: { frame in
                frame.count >= 37 && frame[3] == 0x04 && frame[5] == 0x5B
            }
        )
        let bytes = [UInt8](response)
        let savedKeyOnVehicle = bytes[6] != 0
        let authParameter = Data(bytes[7..<23])
        let serialBytes = Data(bytes[23..<37])
        let rawSerial = String(bytes: serialBytes, encoding: .ascii)?
            .replacingOccurrences(of: "\0", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .uppercased() ?? ""

        let isValidSerial = rawSerial.count == 14
            && rawSerial.allSatisfy { ($0 >= "A" && $0 <= "Z") || ($0 >= "0" && $0 <= "9") }
        guard isValidSerial else {
            throw NSError(
                domain: "VehicleBleClient",
                code: -20,
                userInfo: [NSLocalizedDescriptionKey: "车辆未返回有效的 14 字节序列号 (\(rawSerial))"]
            )
        }
        return VehicleIdentity(
            savedKeyOnVehicle: savedKeyOnVehicle,
            authParameter: authParameter,
            serialBytes: serialBytes,
            serial: rawSerial
        )
    }

    func quickLoginWithSavedKey() {
        guard let identity = currentIdentity else {
            updateStatus("尚未读取到车辆身份")
            return
        }
        guard let savedKey = keyStore.load(forSerial: identity.serial, peripheralId: connectedPeripheralId) else {
            updateStatus("本机未保存该车辆密钥，请使用临时配对")
            return
        }
        DispatchQueue.main.async {
            self.isPairingInProgress = true
            self.statusText = "正在使用本机 Keychain 密钥快速认证…"
        }
        Task { [weak self] in
            guard let self else { return }
            do {
                try await self.performOnBleQueue {
                    guard let enc = self.encryption else {
                        throw NSError(domain: "VehicleBleClient", code: -21, userInfo: [NSLocalizedDescriptionKey: "Encryption2 未初始化"])
                    }
                    try enc.establish(password16: savedKey, auth16: identity.authParameter)
                    self.counter = 2
                    self.highestReceived = -1
                }
                try await self.authenticate(serialBytes: identity.serialBytes)
                DispatchQueue.main.async {
                    self.isPairingInProgress = false
                    self.isAuthenticated = true
                    self.statusText = "快速认证成功，已就绪"
                }
                self.appendLog(.sys, .auth, "AUTHENTICATION: OK (Keychain 快速认证)")
            } catch {
                self.appendLog(.err, .auth, "快速认证失败：\(error.localizedDescription)（可尝试临时配对）")
                DispatchQueue.main.async {
                    self.isPairingInProgress = false
                    self.statusText = "快速认证失败：\(error.localizedDescription)，请尝试临时配对"
                }
            }
        }
    }

    func startTemporaryPairing() {
        guard let identity = currentIdentity else {
            updateStatus("尚未读取到车辆身份")
            return
        }
        DispatchQueue.main.async {
            self.isPairingInProgress = true
            self.statusText = "正在准备临时配对…"
        }
        Task { [weak self] in
            guard let self else { return }
            do {
                let key16 = try await self.pair(identity: identity)
                do {
                    try self.keyStore.save(
                        key16: key16,
                        forSerial: identity.serial,
                        peripheralId: self.connectedPeripheralId
                    )
                    self.appendLog(.sys, .auth, "配对密钥已安全保存至 iOS Keychain")
                } catch {
                    self.appendLog(.err, .auth, "Keychain 保存失败：\(error.localizedDescription)")
                }
                DispatchQueue.main.async {
                    self.isPairingInProgress = false
                    self.isAuthenticated = true
                    self.hasLocalSavedKey = true
                    self.statusText = "配对与认证成功，已就绪"
                }
                self.appendLog(.sys, .auth, "AUTHENTICATION: OK (临时配对完成)")
            } catch {
                self.appendLog(.err, .auth, "临时配对失败：\(error.localizedDescription)")
                DispatchQueue.main.async {
                    self.isPairingInProgress = false
                    self.statusText = "配对失败：\(error.localizedDescription)"
                }
            }
        }
    }

    private func pair(identity: VehicleIdentity) async throws -> Data {
        let secret = NinebotEncryption2.randomBytes(32)
        let key16 = Data(secret.prefix(16))

        try await performOnBleQueue {
            guard let enc = self.encryption else {
                throw NSError(domain: "VehicleBleClient", code: -21, userInfo: [NSLocalizedDescriptionKey: "Encryption2 未初始化"])
            }
            try enc.establish(password16: key16, auth16: identity.authParameter)
            self.counter = 2
            self.highestReceived = -1
        }

        // Exact match to VehicleBleClient.java lines 1488-1504: 3x dummy auth @ 510 ms interval
        var dummyAuth = Data([0x5A, 0xA5, 0x0E, 0x3E, 0x04, 0x5D, 0x00])
        dummyAuth.append(identity.serialBytes)
        for attempt in 1...3 {
            appendLog(.sys, .auth, "发送临时配对预热帧 (\(attempt)/3)")
            try await sendEncryptedNoWait(plain: dummyAuth, category: .auth)
            try await Task.sleep(nanoseconds: 510_000_000)
        }

        try await performOnBleQueue {
            guard let enc = self.encryption else {
                throw NSError(domain: "VehicleBleClient", code: -21, userInfo: [NSLocalizedDescriptionKey: "Encryption2 未初始化"])
            }
            try enc.establishPairing(auth16: identity.authParameter)
            self.receiveBuffer.reset()
            self.highestReceived = -1
        }

        var pairFrame = Data([0x5A, 0xA5, 0x20, 0x3E, 0x04, 0x5C, 0x00])
        pairFrame.append(secret)
        updateStatus("配对请求已发送，请在车辆按键上确认（最多等待 60 秒）…")
        let reply = try await sendEncryptedAndWait(
            plain: pairFrame,
            timeoutMs: 60_000,
            ignoreMacMismatch: true,
            disconnectOnTimeout: false,
            category: .auth,
            predicate: { frame in
                frame.count >= 7 && frame[3] == 0x04 && frame[5] == 0x5C && frame[6] != 0
            },
            interim: { [weak self] frame in
                if frame.count >= 7 && frame[3] == 0x04 && frame[5] == 0x5C && frame[6] == 0 {
                    self?.updateStatus("车辆已进入配对确认状态，请按下车辆按键确认…")
                }
            }
        )
        guard reply[6] == 1 else {
            throw NSError(
                domain: "VehicleBleClient",
                code: -22,
                userInfo: [NSLocalizedDescriptionKey: "车辆拒绝临时配对 (code=\(reply[6]))"]
            )
        }

        try await performOnBleQueue {
            guard let enc = self.encryption else {
                throw NSError(domain: "VehicleBleClient", code: -21, userInfo: [NSLocalizedDescriptionKey: "Encryption2 未初始化"])
            }
            try enc.establish(password16: key16, auth16: identity.authParameter)
            self.receiveBuffer.reset()
        }

        try await authenticate(serialBytes: identity.serialBytes)
        return key16
    }

    private func authenticate(serialBytes: Data) async throws {
        var authFrame = Data([0x5A, 0xA5, 0x0E, 0x3E, 0x04, 0x5D, 0x00])
        authFrame.append(serialBytes)
        let reply = try await sendEncryptedAndWait(
            plain: authFrame,
            timeoutMs: 6000,
            ignoreMacMismatch: true,
            disconnectOnTimeout: false,
            category: .auth,
            predicate: { frame in
                frame.count >= 7 && frame[3] == 0x04 && frame[5] == 0x5D
            }
        )
        guard reply[6] == 1 else {
            throw NSError(
                domain: "VehicleBleClient",
                code: -23,
                userInfo: [NSLocalizedDescriptionKey: "车辆拒绝认证 (code=\(reply[6]))"]
            )
        }
        try await performOnBleQueue {
            self.authenticatedInternal = true
        }
    }

    // MARK: - MZ1 30 Safe Handshake Probe (NO Flash Erase / Write!)

    func runMz130SafeHandshakeProbe(probeSize: Int = BuiltInFirmware.mz130Stock.expectedSize) {
        let routeMode = mz130RouteMode
        Task { [weak self] in
            guard let self else { return }
            do {
                try await self.beginExclusiveOperation(label: "MZ1 30 安全握手探测")
                defer {
                    self.endExclusiveOperation()
                }
                DispatchQueue.main.async {
                    self.lastHandshakeResult = nil
                    self.lastHandshakeError = nil
                    self.statusText = "正在探测 MZ1 30 nanoboot 握手（不写入 Flash）…"
                }
                let result = try await self.establishMz130NanobootSession(
                    firmwareSize: probeSize,
                    routeMode: routeMode
                ) { stage in
                    self.updateStatus(stage)
                }
                self.appendLog(
                    .sys,
                    .iap,
                    "安全握手探测成功！\(result.routeSummary) | verdict=\(result.verdict.rawValue) | attempts=\(result.attemptNumber) | elapsed=\(result.elapsedMs)ms | unsol=\(result.unsolicitedFrameCount) | upgradeNotify=\(result.observedUpgradeNotify) | 未发送任何 IAP_WRITE"
                )
                DispatchQueue.main.async {
                    self.lastHandshakeResult = result
                    self.lastHandshakeError = nil
                    self.statusText = "握手探测成功！未擦写 Flash，等待 ~10 秒仪表将自动安全退出升级界面"
                }
            } catch {
                self.appendLog(.err, .iap, "安全握手探测失败：\(error.localizedDescription)")
                DispatchQueue.main.async {
                    self.lastHandshakeResult = nil
                    self.lastHandshakeError = error.localizedDescription
                    self.statusText = "握手探测未收到应答：\(error.localizedDescription)"
                }
            }
        }
    }

    // MARK: - DIS OTA (MZ1 30 nanoboot + Standard DIS)

    func startDisOta(firmware: VerifiedFirmware) {
        let profile = selectedProfile
        let routeMode = mz130RouteMode
        let serial = currentIdentity?.serial
        let mtuSnapshot = effectiveMtu

        Task { [weak self] in
            guard let self else { return }
            do {
                try await self.beginExclusiveOperation(label: "DIS OTA")
                DispatchQueue.main.async {
                    UIApplication.shared.isIdleTimerDisabled = true
                    self.otaProgress = OtaProgressState(
                        active: true,
                        fileName: firmware.displayName,
                        stage: "准备 DIS OTA…",
                        percent: 0,
                        completedPackets: 0,
                        totalPackets: 0,
                        bytesPerSecond: 0,
                        estimatedRemainingSeconds: nil
                    )
                }
                defer {
                    DispatchQueue.main.async {
                        UIApplication.shared.isIdleTimerDisabled = false
                    }
                    self.endExclusiveOperation()
                }

                try await self.runDisOta(
                    firmware: firmware,
                    profile: profile,
                    serial: serial,
                    mtuSnapshot: mtuSnapshot,
                    mz130RouteMode: routeMode
                )
            } catch {
                self.appendLog(.err, .iap, "DIS OTA 失败：\(error.localizedDescription)")
                DispatchQueue.main.async {
                    self.statusText = "DIS 刷写失败：\(error.localizedDescription)"
                    self.otaProgress = OtaProgressState(
                        active: false,
                        fileName: firmware.displayName,
                        stage: "失败：\(error.localizedDescription)",
                        percent: self.otaProgress.percent,
                        completedPackets: self.otaProgress.completedPackets,
                        totalPackets: self.otaProgress.totalPackets,
                        bytesPerSecond: 0,
                        estimatedRemainingSeconds: nil
                    )
                }
            }
        }
    }

    private func runDisOta(
        firmware: VerifiedFirmware,
        profile: VehicleProfile,
        serial: String?,
        mtuSnapshot: Int,
        mz130RouteMode: Mz130RouteMode
    ) async throws {
        let data = firmware.data
        let isMz130 = profile.usesMz130Nanoboot || VehicleModelCatalog.isMz130Serial(serial)
        if isMz130, let sizeError = DisOtaPlan.validateMz130Size(data.count) {
            throw NSError(domain: "VehicleBleClient", code: -30, userInfo: [NSLocalizedDescriptionKey: sizeError])
        }

        let plan = DisOtaPlan.forVehicle(
            firmware: data,
            effectiveMtu: mtuSnapshot,
            profile: profile,
            serial: serial
        )
        let crc = DisOtaPlan.calculateIapCrc(data)
        let packetCount = plan.packetCount

        let planSummary = "DIS OTA：\(plan.modeDescription)，size=\(data.count) B，共 \(packetCount) 包，CRC=0x\(String(format: "%08X", crc))，MTU=\(mtuSnapshot)"
        appendLog(.sys, .iap, planSummary)
        updateOtaProgress(fileName: firmware.displayName, stage: planSummary, percent: 0, completed: 0, total: packetCount, bps: 0, eta: nil)

        var activeTxSource: UInt8 = NinebotProtocol.btBoardId
        let acceptTftDst = isMz130

        if isMz130 {
            let handshake = try await establishMz130NanobootSession(
                firmwareSize: data.count,
                routeMode: mz130RouteMode
            ) { stage in
                self.updateOtaProgress(
                    fileName: firmware.displayName,
                    stage: stage,
                    percent: 0,
                    completed: 0,
                    total: packetCount,
                    bps: 0,
                    eta: nil
                )
            }
            activeTxSource = handshake.txSourceId
            DispatchQueue.main.async {
                self.lastHandshakeResult = handshake
                self.lastHandshakeError = nil
            }
            appendLog(
                .sys,
                .iap,
                "MZ1 30 nanoboot 握手锁定路由：\(handshake.routeSummary)，开始写入 \(packetCount) 包（128B 锁定）"
            )
        } else {
            let beginPayload = NinebotProtocol.uint32LE(UInt32(data.count))
            let beginFrame = try NinebotProtocol.buildBoardPlainFrame(
                sourceId: activeTxSource,
                boardId: NinebotProtocol.disBoardId,
                command: NinebotProtocol.cmdIapBegin,
                index: 0,
                data: beginPayload
            )
            let beginResp = try await sendEncryptedAndWait(
                plain: beginFrame,
                timeoutMs: Self.disBeginTimeoutMs,
                ignoreMacMismatch: false,
                disconnectOnTimeout: false,
                category: .iap,
                predicate: { NinebotProtocol.matchesDisIapAck($0, acceptTftDst: false) }
            )
            try Self.requireIapSuccess(beginResp, stage: "DIS IAP BEGIN")
        }

        // Packet write loop
        bleQueue.async { [weak self] in
            self?.otaActiveInternal = true
            self?.otaPacketCounterInternal = 0
        }
        defer {
            bleQueue.async { [weak self] in
                self?.otaActiveInternal = false
                self?.otaPacketCounterInternal = 0
            }
        }
        let startTime = Date()
        var packetIndex = 0
        var retryCount = 0
        var bytesTransferred = 0
        var lastUiUpdate = Date.distantPast

        while packetIndex < packetCount {
            let currentIdx = packetIndex
            bleQueue.async { [weak self] in
                self?.otaPacketCounterInternal = currentIdx
            }
            let chunk = plan.packet(at: packetIndex)
            let writeFrame = try NinebotProtocol.buildBoardPlainFrame(
                sourceId: activeTxSource,
                boardId: NinebotProtocol.disBoardId,
                command: NinebotProtocol.cmdIapWrite,
                index: UInt8(packetIndex & 0xFF),
                data: chunk
            )
            let logThisPacket = verboseHexInternal
                || packetIndex < 3
                || packetIndex == packetCount - 1
                || packetIndex % 100 == 0
                || retryCount > 0

            let response = try await sendEncryptedAndWait(
                plain: writeFrame,
                timeoutMs: Self.disWriteTimeoutMs,
                ignoreMacMismatch: false,
                disconnectOnTimeout: false,
                category: .iap,
                logFrame: logThisPacket,
                predicate: { NinebotProtocol.matchesDisIapAck($0, acceptTftDst: acceptTftDst) }
            )
            let status = response[6]
            if status == 5 && retryCount < 3 {
                retryCount += 1
                let msg = "DIS 请求重传，第 \(packetIndex + 1)/\(packetCount) 包，重试 \(retryCount)/3"
                appendLog(.sys, .iap, msg)
                updateOtaProgress(
                    fileName: firmware.displayName,
                    stage: msg,
                    percent: min(99, packetIndex * 100 / max(1, packetCount)),
                    completed: packetIndex,
                    total: packetCount,
                    bps: 0,
                    eta: nil
                )
                continue
            }
            if status != 0 {
                throw NSError(
                    domain: "VehicleBleClient",
                    code: -31,
                    userInfo: [
                        NSLocalizedDescriptionKey: "DIS IAP WRITE 被设备拒绝，status=\(status)，packet=\(packetIndex)/\(packetCount)"
                    ]
                )
            }

            retryCount = 0
            bytesTransferred += chunk.count
            packetIndex += 1

            let now = Date()
            if packetIndex == packetCount || packetIndex <= 2 || now.timeIntervalSince(lastUiUpdate) >= 0.12 {
                lastUiUpdate = now
                let elapsed = max(0.05, now.timeIntervalSince(startTime))
                let bps = Double(bytesTransferred) / elapsed
                let remainingBytes = max(0, data.count - bytesTransferred)
                let eta = bps > 10 ? Int(ceil(Double(remainingBytes) / bps)) : nil
                let percent = min(99, packetIndex * 100 / max(1, packetCount))
                updateOtaProgress(
                    fileName: firmware.displayName,
                    stage: "正在写入 DIS 固件（\(plan.modeDescription)）…",
                    percent: percent,
                    completed: packetIndex,
                    total: packetCount,
                    bps: bps,
                    eta: eta
                )
            }
        }

        // IAP_CRC
        let crcStage = String(format: "分包完成，发送 IAP CRC 0x%08X…", crc)
        appendLog(.sys, .iap, crcStage)
        updateOtaProgress(fileName: firmware.displayName, stage: crcStage, percent: 99, completed: packetCount, total: packetCount, bps: 0, eta: 2)

        let crcFrame = try NinebotProtocol.buildBoardPlainFrame(
            sourceId: activeTxSource,
            boardId: NinebotProtocol.disBoardId,
            command: NinebotProtocol.cmdIapCrc,
            index: 0,
            data: NinebotProtocol.uint32LE(crc)
        )
        let crcResp = try await sendEncryptedAndWait(
            plain: crcFrame,
            timeoutMs: Self.disCrcTimeoutMs,
            ignoreMacMismatch: false,
            disconnectOnTimeout: false,
            category: .iap,
            predicate: { NinebotProtocol.matchesDisIapAck($0, acceptTftDst: acceptTftDst) }
        )
        try Self.requireIapSuccess(crcResp, stage: "DIS IAP CRC")

        // IAP_RESET
        appendLog(.sys, .iap, "DIS IAP CRC 校验通过！发送 IAP RESET (cmd=0x0A)")
        updateOtaProgress(fileName: firmware.displayName, stage: "校验通过，发送复位指令 (IAP RESET)…", percent: 99, completed: packetCount, total: packetCount, bps: 0, eta: 1)

        let resetFrame = try NinebotProtocol.buildBoardPlainFrame(
            sourceId: activeTxSource,
            boardId: NinebotProtocol.disBoardId,
            command: NinebotProtocol.cmdIapReset,
            index: 0,
            data: Data()
        )
        try await sendEncryptedNoWait(plain: resetFrame, category: .iap)
        try await Task.sleep(nanoseconds: Self.iapResetSettleNs)

        appendLog(.sys, .iap, "DIS OTA 完成！若蓝牙断开，请等待仪表重启恢复。")
        DispatchQueue.main.async {
            self.statusText = "DIS 刷写完成！请等待仪表重启"
            self.otaProgress = OtaProgressState(
                active: false,
                fileName: firmware.displayName,
                stage: "DIS OTA 完成！若蓝牙断开，等待仪表重启",
                percent: 100,
                completedPackets: packetCount,
                totalPackets: packetCount,
                bytesPerSecond: 0,
                estimatedRemainingSeconds: 0
            )
        }
    }

    private func establishMz130NanobootSession(
        firmwareSize: Int,
        routeMode: Mz130RouteMode,
        stageLogger: @escaping (String) -> Void
    ) async throws -> Mz130HandshakeResult {
        if let sizeError = DisOtaPlan.validateMz130Size(firmwareSize) {
            throw NSError(domain: "VehicleBleClient", code: -30, userInfo: [NSLocalizedDescriptionKey: sizeError])
        }

        let start = Date()
        let payload = NinebotProtocol.uint32LE(UInt32(firmwareSize))
        let schedule = Mz130HandshakePlanner.schedule(for: routeMode)

        var observedUpgradeNotify = false
        var unsolicitedCount = 0
        await setUnsolicitedObserver { frame in
            unsolicitedCount += 1
            if NinebotProtocol.isNanobootUpgradeScreenFrame(frame) {
                observedUpgradeNotify = true
            }
        }
        defer {
            bleQueue.async { [weak self] in
                self?.unsolicitedObserver = nil
            }
        }

        appendLog(
            .sys,
            .iap,
            "开始 MZ1 30 nanoboot 握手：routeMode=\(routeMode.rawValue), size=\(firmwareSize), 计划最多 \(schedule.count) 次尝试"
        )

        for step in schedule {
            let stepLabel = String(
                format: "MZ1 30 握手 %d/%d：发送 IAP_BEGIN (src=0x%02X -> 0x01, wait=%dms)%@",
                step.attemptNumber,
                schedule.count,
                step.txSourceId,
                step.waitMs,
                step.isInitialKick ? " [触发重启进 nanoboot]" : ""
            )
            appendLog(.sys, .iap, stepLabel)
            stageLogger(stepLabel)

            let beginFrame = try NinebotProtocol.buildBoardPlainFrame(
                sourceId: step.txSourceId,
                boardId: NinebotProtocol.disBoardId,
                command: NinebotProtocol.cmdIapBegin,
                index: 0,
                data: payload
            )

            do {
                let ack = try await sendEncryptedAndWait(
                    plain: beginFrame,
                    timeoutMs: step.waitMs,
                    ignoreMacMismatch: false,
                    disconnectOnTimeout: false,
                    category: .iap,
                    predicate: { NinebotProtocol.matchesDisIapAck($0, acceptTftDst: true) }
                )
                let status = ack[6]
                let rxDst = ack[4]
                let rxCmd = ack[5]

                if status == 0 {
                    let elapsed = Int(Date().timeIntervalSince(start) * 1000)
                    return Mz130HandshakeResult(
                        txSourceId: step.txSourceId,
                        rxDestinationId: rxDst,
                        ackCommand: rxCmd,
                        attemptNumber: step.attemptNumber,
                        elapsedMs: elapsed,
                        recoveredFromStatus5: false,
                        observedUpgradeNotify: observedUpgradeNotify,
                        unsolicitedFrameCount: unsolicitedCount,
                        rawAckFrame: ack
                    )
                }

                // nanoboot 0x08000514: status=5 means nanoboot IS alive and just reset iap_state back to 1!
                if status == 5 {
                    appendLog(
                        .sys,
                        .iap,
                        String(
                            format: "收到 nanoboot status=5 (src=0x%02X, rxDst=0x%02X)，状态机已复位至等待 IAP_BEGIN，150ms 后补发确认…",
                            step.txSourceId,
                            rxDst
                        )
                    )
                    try await Task.sleep(nanoseconds: 150_000_000)
                    let retryAck = try await sendEncryptedAndWait(
                        plain: beginFrame,
                        timeoutMs: 1200,
                        ignoreMacMismatch: false,
                        disconnectOnTimeout: false,
                        category: .iap,
                        predicate: { NinebotProtocol.matchesDisIapAck($0, acceptTftDst: true) }
                    )
                    try Self.requireIapSuccess(retryAck, stage: "MZ1 30 IAP BEGIN (status=5 补发)")
                    let elapsed = Int(Date().timeIntervalSince(start) * 1000)
                    return Mz130HandshakeResult(
                        txSourceId: step.txSourceId,
                        rxDestinationId: retryAck[4],
                        ackCommand: retryAck[5],
                        attemptNumber: step.attemptNumber,
                        elapsedMs: elapsed,
                        recoveredFromStatus5: true,
                        observedUpgradeNotify: observedUpgradeNotify,
                        unsolicitedFrameCount: unsolicitedCount,
                        rawAckFrame: retryAck
                    )
                }

                throw NSError(
                    domain: "VehicleBleClient",
                    code: -32,
                    userInfo: [
                        NSLocalizedDescriptionKey: String(
                            format: "nanoboot 拒绝 IAP_BEGIN（status=%d, txSrc=0x%02X, rxDst=0x%02X）",
                            status,
                            step.txSourceId,
                            rxDst
                        )
                    ]
                )
            } catch let err as NSError where err.domain == "VehicleBleClient" && err.code == -408 {
                // Timeout on this single attempt; keep BLE connected and advance to next retry
                try await Task.sleep(nanoseconds: 100_000_000)
                continue
            }
        }

        let elapsed = Int(Date().timeIntervalSince(start) * 1000)
        throw NSError(
            domain: "VehicleBleClient",
            code: -408,
            userInfo: [
                NSLocalizedDescriptionKey: "尝试 \(schedule.count) 次（耗时 \(elapsed)ms，模式 \(routeMode.title)）仍未收到 nanoboot 的 IAP_BEGIN 应答；期间收到非请求帧 \(unsolicitedCount) 条\(observedUpgradeNotify ? "（含 reg=0x52 正在升级帧）" : "")。请前往「日志」页导出完整 BLE 解密帧抓包记录用于排查。"
            ]
        )
    }

    // MARK: - Low-level Request / Wire Transport

    private func sendInitialAndWait(
        plain: Data,
        timeoutMs: Int,
        predicate: @escaping (Data) -> Bool
    ) async throws -> Data {
        let wire: Data = try await performOnBleQueue {
            guard let enc = self.encryption else {
                throw NSError(domain: "VehicleBleClient", code: -40, userInfo: [NSLocalizedDescriptionKey: "Encryption2 未初始化"])
            }
            return try enc.encryptInitial(plain)
        }
        appendLog(
            .tx,
            .auth,
            "[INIT] \(NinebotFrameFormatter.describePlainFrame(plain))",
            hex: NinebotFrameFormatter.hexString(plain)
        )
        return try await executePendingRequest(
            wire: wire,
            timeoutMs: timeoutMs,
            initial: true,
            ignoreMacMismatch: false,
            disconnectOnTimeout: true,
            predicate: predicate,
            interim: nil
        )
    }

    private func sendEncryptedNoWait(
        plain: Data,
        category: BleLogEntry.Category,
        logFrame: Bool = true
    ) async throws {
        let (wire, usedCounter): (Data, Int) = try await performOnBleQueue {
            guard let enc = self.encryption else {
                throw NSError(domain: "VehicleBleClient", code: -40, userInfo: [NSLocalizedDescriptionKey: "Encryption2 未初始化"])
            }
            let ctr = try self.nextCounterOnBleQueue()
            return (try enc.encryptFrame(counter: ctr, plainFrame: plain), ctr)
        }
        if logFrame {
            appendLog(
                .tx,
                category,
                NinebotFrameFormatter.describePlainFrame(plain, counter: usedCounter),
                hex: NinebotFrameFormatter.hexString(plain, maxBytes: verboseHexInternal ? nil : 24)
            )
        }
        try await writeWireAsync(wire)
    }

    private func sendEncryptedAndWait(
        plain: Data,
        timeoutMs: Int,
        ignoreMacMismatch: Bool,
        disconnectOnTimeout: Bool,
        category: BleLogEntry.Category,
        logFrame: Bool = true,
        predicate: @escaping (Data) -> Bool,
        interim: ((Data) -> Void)? = nil
    ) async throws -> Data {
        let (wire, usedCounter): (Data, Int) = try await performOnBleQueue {
            guard let enc = self.encryption else {
                throw NSError(domain: "VehicleBleClient", code: -40, userInfo: [NSLocalizedDescriptionKey: "Encryption2 未初始化"])
            }
            let ctr = try self.nextCounterOnBleQueue()
            return (try enc.encryptFrame(counter: ctr, plainFrame: plain), ctr)
        }
        if logFrame {
            appendLog(
                .tx,
                category,
                NinebotFrameFormatter.describePlainFrame(plain, counter: usedCounter),
                hex: NinebotFrameFormatter.hexString(plain, maxBytes: verboseHexInternal ? nil : 24)
            )
        }
        return try await executePendingRequest(
            wire: wire,
            timeoutMs: timeoutMs,
            initial: false,
            ignoreMacMismatch: ignoreMacMismatch,
            disconnectOnTimeout: disconnectOnTimeout,
            predicate: predicate,
            interim: interim
        )
    }

    private func executePendingRequest(
        wire: Data,
        timeoutMs: Int,
        initial: Bool,
        ignoreMacMismatch: Bool,
        disconnectOnTimeout: Bool,
        predicate: @escaping (Data) -> Bool,
        interim: ((Data) -> Void)?
    ) async throws -> Data {
        let request = PendingRequest(
            predicate: predicate,
            initial: initial,
            ignoreMacMismatch: ignoreMacMismatch,
            disconnectOnTimeout: disconnectOnTimeout,
            interim: interim
        )

        // Register pending BEFORE writing so fast BLE replies are never missed.
        try await performOnBleQueue {
            guard self.activePeripheral != nil, self.txChar != nil else {
                throw NSError(domain: "VehicleBleClient", code: -41, userInfo: [NSLocalizedDescriptionKey: "蓝牙连接已断开"])
            }
            guard self.pending == nil else {
                throw NSError(domain: "VehicleBleClient", code: -42, userInfo: [NSLocalizedDescriptionKey: "上一条 BLE 请求尚未完成"])
            }
            self.pending = request
        }

        do {
            try await writeWireAsync(wire)
        } catch {
            bleQueue.async { [weak self] in
                if self?.pending === request {
                    self?.pending = nil
                }
            }
            throw error
        }

        return try await withCheckedThrowingContinuation { continuation in
            bleQueue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: NSError(domain: "VehicleBleClient", code: -43, userInfo: [NSLocalizedDescriptionKey: "客户端已释放"]))
                    return
                }
                if let buffered = request.bufferedResult {
                    request.bufferedResult = nil
                    continuation.resume(with: buffered)
                    return
                }
                guard self.pending === request else {
                    continuation.resume(throwing: NSError(domain: "VehicleBleClient", code: -44, userInfo: [NSLocalizedDescriptionKey: "蓝牙请求已中断"]))
                    return
                }
                request.continuation = continuation
                let timeoutWork = DispatchWorkItem { [weak self] in
                    guard let self, self.pending === request else { return }
                    self.pending = nil
                    let timeoutErr = NSError(
                        domain: "VehicleBleClient",
                        code: -408,
                        userInfo: [NSLocalizedDescriptionKey: "车辆响应超时 (\(timeoutMs)ms)"]
                    )
                    if request.disconnectOnTimeout {
                        self.appendLog(.err, .general, "车辆响应超时 (\(timeoutMs)ms)，断开连接以确保状态一致")
                        request.finish(.failure(timeoutErr))
                        self.disconnectInternal(reason: "车辆响应超时，已断开连接", notifyUI: true)
                    } else {
                        self.appendLog(.sys, .iap, "等待应答超时 (\(timeoutMs)ms，保持蓝牙连接)")
                        request.finish(.failure(timeoutErr))
                    }
                }
                request.timeoutWorkItem = timeoutWork
                self.bleQueue.asyncAfter(deadline: .now() + .milliseconds(timeoutMs), execute: timeoutWork)
            }
        }
    }

    private func writeWireAsync(_ wire: Data) async throws {
        let (peripheral, char, writeType, chunkSize): (CBPeripheral, CBCharacteristic, CBCharacteristicWriteType, Int) = try await performOnBleQueue {
            guard let p = self.activePeripheral, let tx = self.txChar else {
                throw NSError(domain: "VehicleBleClient", code: -45, userInfo: [NSLocalizedDescriptionKey: "蓝牙写入通道不可用"])
            }
            let type: CBCharacteristicWriteType = tx.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
            let maxLen = max(20, p.maximumWriteValueLength(for: type))
            return (p, tx, type, maxLen)
        }

        var offset = 0
        while offset < wire.count {
            let end = min(wire.count, offset + chunkSize)
            let slice = wire.subdata(in: offset..<end)
            if writeType == .withoutResponse {
                try await waitUntilReadyForWriteWithoutResponse(peripheral: peripheral)
                try await performOnBleQueue {
                    guard self.activePeripheral === peripheral else {
                        throw NSError(domain: "VehicleBleClient", code: -46, userInfo: [NSLocalizedDescriptionKey: "蓝牙连接已变更"])
                    }
                    peripheral.writeValue(slice, for: char, type: .withoutResponse)
                }
                if end < wire.count {
                    try await Task.sleep(nanoseconds: 8_000_000)
                }
            } else {
                try await writeWithResponseAsync(peripheral: peripheral, char: char, slice: slice)
            }
            offset = end
        }
    }

    private func waitUntilReadyForWriteWithoutResponse(peripheral: CBPeripheral) async throws {
        let readyNow: Bool = try await performOnBleQueue {
            guard self.activePeripheral === peripheral else {
                throw NSError(domain: "VehicleBleClient", code: -46, userInfo: [NSLocalizedDescriptionKey: "蓝牙连接已断开"])
            }
            return peripheral.canSendWriteWithoutResponse
        }
        if readyNow { return }

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            bleQueue.async { [weak self] in
                guard let self else {
                    continuation.resume()
                    return
                }
                if peripheral.canSendWriteWithoutResponse {
                    continuation.resume()
                    return
                }
                self.readyToWriteContinuations.append(continuation)
                self.bleQueue.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                    guard let self, !self.readyToWriteContinuations.isEmpty else { return }
                    let pending = self.readyToWriteContinuations
                    self.readyToWriteContinuations.removeAll()
                    pending.forEach { $0.resume() }
                }
            }
        }
    }

    private func writeWithResponseAsync(
        peripheral: CBPeripheral,
        char: CBCharacteristic,
        slice: Data
    ) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            bleQueue.async { [weak self] in
                guard let self, self.activePeripheral === peripheral else {
                    continuation.resume(throwing: NSError(domain: "VehicleBleClient", code: -46, userInfo: [NSLocalizedDescriptionKey: "蓝牙连接已断开"]))
                    return
                }
                self.writeWithResponseContinuation = continuation
                peripheral.writeValue(slice, for: char, type: .withResponse)
                self.bleQueue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                    guard let self, let cont = self.writeWithResponseContinuation else { return }
                    self.writeWithResponseContinuation = nil
                    cont.resume(throwing: NSError(domain: "VehicleBleClient", code: -408, userInfo: [NSLocalizedDescriptionKey: "GATT 写入确认超时"]))
                }
            }
        }
    }

    // MARK: - Incoming Frame Dispatch (Always Decrypt & Log!)

    private func handleNotificationOnBleQueue(_ data: Data) {
        let frames = receiveBuffer.append(data)
        for wire in frames {
            dispatchWireFrameOnBleQueue(wire)
        }
    }

    private func dispatchWireFrameOnBleQueue(_ wire: Data) {
        guard let enc = encryption else {
            appendLog(.rx, .unsolicited, "未初始化加密上下文的帧", hex: NinebotFrameFormatter.hexString(wire))
            return
        }

        let activeReq = pending
        let useInitial = (activeReq?.initial == true) || !enc.hasSession

        do {
            let plain: Data
            let frameCounter: Int?
            let macValid: Bool?

            if useInitial {
                plain = try enc.decryptInitial(wire)
                frameCounter = nil
                macValid = nil
            } else {
                let decoded = try enc.decryptFrame(wire)
                frameCounter = decoded.counter
                macValid = decoded.valid

                if !decoded.valid {
                    let desc = NinebotFrameFormatter.describePlainFrame(decoded.plain, counter: decoded.counter, macValid: false)
                    appendLog(.rx, activeReq == nil ? .unsolicited : .auth, desc, hex: NinebotFrameFormatter.hexString(decoded.plain, maxBytes: 32))
                    if let req = activeReq {
                        if req.ignoreMacMismatch {
                            appendLog(.sys, .auth, "忽略配对/切换密钥期间的旧会话响应帧（MAC 不匹配）")
                            return
                        }
                        failPendingOnBleQueue(req, error: NSError(domain: "VehicleBleClient", code: -50, userInfo: [NSLocalizedDescriptionKey: "车辆响应 MAC 校验失败"]))
                    }
                    return
                }

                if decoded.counter <= highestReceived {
                    appendLog(.rx, .unsolicited, "忽略重复/回退计数器帧 ctr=\(decoded.counter) <= \(highestReceived)")
                    return
                }
                highestReceived = decoded.counter
                counter = max(counter, decoded.counter + 1)
                plain = decoded.plain
            }

            let isValidLength = plain.count >= 7 && plain.count == Int(plain[2]) + 7
            let matchedRequest = activeReq?.predicate(plain) ?? false

            let category: BleLogEntry.Category
            if useInitial {
                category = .auth
            } else if plain.count >= 6 && NinebotProtocol.isIapAckCommand(plain[5]) {
                category = .iap
            } else if !matchedRequest {
                category = .unsolicited
            } else {
                category = .general
            }

            // Avoid flooding UI during fast 2,868-packet ACK streams unless verbose logging is on or frame is non-trivial
            let isRoutineWriteOkAck = matchedRequest
                && plain.count >= 7
                && plain[3] == NinebotProtocol.disBoardId
                && plain[5] == NinebotProtocol.cmdIapAck
                && plain[6] == 0
                && !verboseHexInternal
                && otaActiveInternal
                && otaPacketCounterInternal > 3
                && (otaPacketCounterInternal % 100 != 0)

            if !isRoutineWriteOkAck {
                let prefix = useInitial ? "[INIT] " : (matchedRequest ? "" : "[UNSOL] ")
                appendLog(
                    .rx,
                    category,
                    prefix + NinebotFrameFormatter.describePlainFrame(plain, counter: frameCounter, macValid: macValid),
                    hex: NinebotFrameFormatter.hexString(plain, maxBytes: verboseHexInternal ? nil : 48)
                )
            }

            guard isValidLength else {
                if let req = activeReq {
                    failPendingOnBleQueue(req, error: NSError(domain: "VehicleBleClient", code: -51, userInfo: [NSLocalizedDescriptionKey: "车辆响应长度字段不一致"]))
                }
                return
            }

            if !matchedRequest {
                unsolicitedObserver?(plain)
            }

            if let req = activeReq {
                if matchedRequest {
                    pending = nil
                    req.finish(.success(plain))
                } else if let interim = req.interim {
                    interim(plain)
                }
            }
        } catch {
            appendLog(.err, .general, "解密/解析帧失败：\(error.localizedDescription)", hex: NinebotFrameFormatter.hexString(wire, maxBytes: 32))
            if let req = activeReq {
                failPendingOnBleQueue(req, error: error)
            }
        }
    }

    private func failPendingOnBleQueue(_ req: PendingRequest, error: Error) {
        guard pending === req else { return }
        pending = nil
        req.finish(.failure(error))
    }

    // MARK: - Helpers

    private func nextCounterOnBleQueue() throws -> Int {
        let value = counter
        guard value <= 0xFFFF else {
            throw NSError(domain: "VehicleBleClient", code: -52, userInfo: [NSLocalizedDescriptionKey: "Encryption2 计数器已耗尽，请重新连接车辆"])
        }
        counter += 1
        return value
    }

    private func beginExclusiveOperation(label: String) async throws {
        try await performOnBleQueue {
            guard self.authenticatedInternal else {
                throw NSError(domain: "VehicleBleClient", code: -60, userInfo: [NSLocalizedDescriptionKey: "车辆尚未完成 Encryption2 认证"])
            }
            guard !self.operationBusyInternal else {
                throw NSError(domain: "VehicleBleClient", code: -61, userInfo: [NSLocalizedDescriptionKey: "已有 OTA 或诊断操作正在执行"])
            }
            self.operationBusyInternal = true
        }
        appendLog(.sys, .iap, "启动任务：\(label)")
        DispatchQueue.main.async {
            self.isOperationInProgress = true
        }
    }

    private func endExclusiveOperation() {
        bleQueue.async { [weak self] in
            self?.operationBusyInternal = false
        }
        DispatchQueue.main.async {
            self.isOperationInProgress = false
        }
    }

    private func setUnsolicitedObserver(_ observer: @escaping (Data) -> Void) async {
        await withCheckedContinuation { continuation in
            bleQueue.async { [weak self] in
                self?.unsolicitedObserver = observer
                continuation.resume()
            }
        }
    }

    private func performOnBleQueue<T>(_ block: @escaping () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            bleQueue.async {
                do {
                    continuation.resume(returning: try block())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func requireIapSuccess(_ response: Data, stage: String) throws {
        guard response.count >= 7 else {
            throw NSError(domain: "VehicleBleClient", code: -70, userInfo: [NSLocalizedDescriptionKey: "\(stage) 应答过短"])
        }
        let status = response[6]
        guard status == 0 else {
            throw NSError(domain: "VehicleBleClient", code: -71, userInfo: [NSLocalizedDescriptionKey: "\(stage) 被设备拒绝，status=\(status)"])
        }
    }

    private func updateStatus(_ text: String) {
        DispatchQueue.main.async {
            self.statusText = text
        }
    }

    private func updateOtaProgress(
        fileName: String,
        stage: String,
        percent: Int,
        completed: Int,
        total: Int,
        bps: Double,
        eta: Int?
    ) {
        DispatchQueue.main.async {
            self.statusText = stage
            self.otaProgress = OtaProgressState(
                active: true,
                fileName: fileName,
                stage: stage,
                percent: percent,
                completedPackets: completed,
                totalPackets: total,
                bytesPerSecond: bps,
                estimatedRemainingSeconds: eta
            )
        }
    }

    func appendLog(
        _ direction: BleLogEntry.Direction,
        _ category: BleLogEntry.Category,
        _ summary: String,
        hex: String? = nil
    ) {
        let entry = BleLogEntry(
            timestamp: Date(),
            direction: direction,
            category: category,
            summary: summary,
            hexDump: hex
        )
        DispatchQueue.main.async {
            self.logs.append(entry)
            if self.logs.count > 2500 {
                self.logs.removeFirst(self.logs.count - 2000)
            }
        }
    }

    func clearLogs() {
        DispatchQueue.main.async {
            self.logs.removeAll()
        }
    }

    func exportLogText() -> String {
        var header: [String] = [
            "=== NinebotDebug iOS (MZ1 30 Fix & Diagnostics) BLE Capture ===",
            "Exported: \(ISO8601DateFormatter().string(from: Date()))",
            "Device: \(connectedDeviceName ?? "N/A") | Profile: \(selectedProfile.rawValue) | RouteMode: \(mz130RouteMode.rawValue)",
            "MTU: \(effectiveMtu) | MaxWriteNoResp: \(maxWriteLengthWithoutResponse)",
            "Serial: \(currentIdentity?.maskedSerial ?? "N/A") | Authenticated: \(isAuthenticated)",
            ""
        ]
        header.append(contentsOf: logs.map(\.exportLine))
        return header.joined(separator: "\n")
    }
}

// MARK: - CBCentralManagerDelegate

extension VehicleBleClient: CBCentralManagerDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        let state = central.state
        DispatchQueue.main.async {
            self.bluetoothState = state
            switch state {
            case .poweredOn:
                if !self.isConnected {
                    self.statusText = "蓝牙已就绪，点击「扫描车辆」搜索 MZ1 30 (47DB)"
                }
            case .poweredOff:
                self.statusText = "请开启 iPhone 蓝牙"
            case .unauthorized:
                self.statusText = "未授权蓝牙权限，请在系统设置中允许访问蓝牙"
            case .unsupported:
                self.statusText = "当前设备不支持 BLE 蓝牙"
            default:
                break
            }
        }
        if state != .poweredOn && activePeripheral != nil {
            disconnectInternal(reason: "蓝牙状态变更，已断开连接", notifyUI: true)
        }
    }

    func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        let advName = (advertisementData[CBAdvertisementDataLocalNameKey] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let periphName = peripheral.name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let services = (advertisementData[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID]) ?? []
        let mfgData = advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data
        let mfgHex = mfgData.map { NinebotFrameFormatter.hexString($0, maxBytes: 8) }

        let existing = scanHits[peripheral.identifier]
        let mergedAdv = (advName?.isEmpty == false) ? advName : existing?.advertisedName
        let mergedPeriph = (periphName?.isEmpty == false) ? periphName : existing?.peripheralName

        let hit = DiscoveredVehicle(
            id: peripheral.identifier,
            peripheral: peripheral,
            advertisedName: mergedAdv,
            peripheralName: mergedPeriph,
            rssi: RSSI.intValue,
            serviceUUIDs: services.isEmpty ? (existing?.serviceUUIDs ?? []) : services,
            manufacturerHex: mfgHex ?? existing?.manufacturerHex,
            lastSeen: Date()
        )
        scanHits[peripheral.identifier] = hit

        let allSorted = scanHits.values.sorted { lhs, rhs in
            if lhs.isVehicleCandidate != rhs.isVehicleCandidate {
                return lhs.isVehicleCandidate && !rhs.isVehicleCandidate
            }
            return lhs.rssi > rhs.rssi
        }

        DispatchQueue.main.async {
            if self.unfilteredScan {
                self.discoveredVehicles = allSorted
            } else {
                self.discoveredVehicles = allSorted.filter { $0.isVehicleCandidate }
            }
        }
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        guard peripheral === activePeripheral else { return }
        appendLog(.sys, .general, "GATT 已连接，开始发现服务…")
        DispatchQueue.main.async {
            self.isConnected = true
            self.statusText = "GATT 已连接，正在发现 Ninebot 服务…"
        }
        peripheral.discoverServices(nil)
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        guard peripheral === activePeripheral else { return }
        let msg = "GATT 连接失败：\(error?.localizedDescription ?? "未知错误")"
        disconnectInternal(reason: msg, notifyUI: true)
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        guard peripheral === activePeripheral else { return }
        let msg = error != nil ? "车辆蓝牙断开：\(error!.localizedDescription)" : "车辆蓝牙已断开"
        disconnectInternal(reason: msg, notifyUI: true)
    }
}

// MARK: - CBPeripheralDelegate

extension VehicleBleClient: CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard peripheral === activePeripheral else { return }
        if let error {
            disconnectInternal(reason: "服务发现失败：\(error.localizedDescription)", notifyUI: true)
            return
        }
        let services = peripheral.services ?? []
        var matchedService: CBService?
        if let nordic = services.first(where: { $0.uuid == Self.serviceNordic }) {
            matchedService = nordic
        } else if let ninebot = services.first(where: { $0.uuid == Self.serviceNinebot }) {
            matchedService = ninebot
        }
        guard let target = matchedService else {
            for (idx, svc) in services.enumerated() {
                appendLog(.sys, .general, "GATT service[\(idx + 1)] \(svc.uuid.uuidString)")
            }
            disconnectInternal(reason: "该设备没有官方 Ninebot GATT 服务，可能是选错 BLE 设备", notifyUI: true)
            return
        }
        appendLog(.sys, .general, "匹配 Ninebot service=\(target.uuid.uuidString)")
        peripheral.discoverCharacteristics(nil, for: target)
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        guard peripheral === activePeripheral else { return }
        if let error {
            disconnectInternal(reason: "特征发现失败：\(error.localizedDescription)", notifyUI: true)
            return
        }
        let chars = service.characteristics ?? []
        let expectedTx = (service.uuid == Self.serviceNordic) ? Self.txNordic : Self.txNinebot
        let expectedRx = (service.uuid == Self.serviceNordic) ? Self.rxNordic : Self.rxNinebot

        txChar = chars.first(where: { $0.uuid == expectedTx })
        rxChar = chars.first(where: { $0.uuid == expectedRx })

        guard let tx = txChar, let rx = rxChar else {
            for c in chars {
                appendLog(.sys, .general, "  char \(c.uuid.uuidString) props=0x\(String(format: "%02X", c.properties.rawValue))")
            }
            disconnectInternal(reason: "Ninebot GATT 服务缺少 TX/RX 特征", notifyUI: true)
            return
        }

        let maxNoResp = peripheral.maximumWriteValueLength(for: .withoutResponse)
        let maxWithResp = peripheral.maximumWriteValueLength(for: .withResponse)
        let computedMtu = max(23, maxNoResp + 3)

        appendLog(
            .sys,
            .general,
            String(
                format: "TX/RX 就绪 txProps=0x%02X rxProps=0x%02X maxWriteNoResp=%d maxWriteResp=%d effectiveMTU=%d",
                tx.properties.rawValue,
                rx.properties.rawValue,
                maxNoResp,
                maxWithResp,
                computedMtu
            )
        )
        DispatchQueue.main.async {
            self.maxWriteLengthWithoutResponse = maxNoResp
            self.effectiveMtu = computedMtu
        }
        peripheral.setNotifyValue(true, for: rx)
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        guard peripheral === activePeripheral else { return }
        if let error {
            disconnectInternal(reason: "启用车辆通知失败：\(error.localizedDescription)", notifyUI: true)
            return
        }
        guard characteristic.isNotifying else {
            disconnectInternal(reason: "车辆通知通道未开启", notifyUI: true)
            return
        }
        appendLog(.sys, .auth, "RX 通知已启用，开始 Encryption2 握手")
        startHandshakeOnBleQueue()
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard peripheral === activePeripheral else { return }
        if let error {
            appendLog(.err, .general, "读取通知失败：\(error.localizedDescription)")
            return
        }
        guard let value = characteristic.value, !value.isEmpty else { return }
        if characteristic.uuid == Self.rxNordic || characteristic.uuid == Self.rxNinebot {
            handleNotificationOnBleQueue(value)
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        guard peripheral === activePeripheral else { return }
        guard let cont = writeWithResponseContinuation else { return }
        writeWithResponseContinuation = nil
        if let error {
            cont.resume(throwing: error)
        } else {
            cont.resume()
        }
    }

    func peripheralIsReady(toSendWriteWithoutResponse peripheral: CBPeripheral) {
        guard peripheral === activePeripheral else { return }
        let waiters = readyToWriteContinuations
        readyToWriteContinuations.removeAll()
        waiters.forEach { $0.resume() }
    }
}
