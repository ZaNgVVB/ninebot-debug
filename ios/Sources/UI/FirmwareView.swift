import SwiftUI
import UniformTypeIdentifiers

struct FirmwareView: View {
    @EnvironmentObject var client: VehicleBleClient

    @State private var customFirmware: VerifiedFirmware?
    @State private var showFileImporter = false
    @State private var fileImportError: String?

    @State private var showProbeConfirm = false
    @State private var pendingFlashFirmware: VerifiedFirmware?
    @State private var showFirstFlashConfirm = false
    @State private var showSecondFlashConfirm = false

    private var isMz130Active: Bool {
        client.selectedProfile.usesMz130Nanoboot
            || VehicleModelCatalog.isMz130Serial(client.currentIdentity?.serial)
    }

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 16) {
                    profileCard
                    if isMz130Active {
                        mz130DiagnosticsCard
                    }
                    if client.otaProgress.active || client.otaProgress.percent > 0 {
                        otaProgressCard
                    }
                    builtInFirmwareCard
                    customFirmwareCard
                }
                .padding(16)
            }
            .background(Color(red: 0.06, green: 0.07, blue: 0.10).ignoresSafeArea())
            .navigationTitle("固件与 MZ1 30 诊断")
            .navigationBarTitleDisplayMode(.inline)
        }
        .navigationViewStyle(.stack)
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.data, .item],
            allowsMultipleSelection: false
        ) { result in
            handleFileImport(result)
        }
        .alert("开始安全握手探测（不写 Flash）？", isPresented: $showProbeConfirm) {
            Button("取消", role: .cancel) {}
            Button("开始探测") {
                client.runMz130SafeHandshakeProbe()
            }
        } message: {
            Text("将发送 MZ1 30 IAP_BEGIN 触发仪表重启进入 nanoboot 并测试 0x3E/0x23 路由应答，绝对不发送 IAP_WRITE、不擦写 Flash。探测成功后等待约 10 秒仪表会自动安全退出升级界面。")
        }
        .alert("第 1/2 次确认：核对目标与固件", isPresented: $showFirstFlashConfirm) {
            Button("取消", role: .cancel) {
                pendingFlashFirmware = nil
            }
            Button("继续进入最终确认") {
                showSecondFlashConfirm = true
            }
        } message: {
            if let fw = pendingFlashFirmware {
                Text("目标板：DIS (0x01)\n固件：\(fw.displayName)\n大小：\(fw.data.count) B | CRC：0x\(String(format: "%08X", fw.iapCrc))\n\(fw.rawContainer.map { "平台头：\($0.platformTag) (CRC32 \($0.crc32Valid ? "通过" : "异常"))" } ?? "未识别 RAW 头")\n\n请确认车型方案与当前车辆完全匹配。MZ1 30 首轮实车测试强烈建议先刷原厂恢复包 (stock.bin)。")
            }
        }
        .alert("第 2/2 次最终确认：即将写入 Flash", isPresented: $showSecondFlashConfirm) {
            Button("取消", role: .cancel) {
                pendingFlashFirmware = nil
            }
            Button("确认写入 DIS Flash", role: .destructive) {
                if let fw = pendingFlashFirmware {
                    pendingFlashFirmware = nil
                    client.startDisOta(firmware: fw)
                }
            }
        } message: {
            Text("刷写过程中请保持手机常亮、靠近车辆，切勿断电或退出应用。是否立即开始刷写？")
        }
        .alert("读取固件失败", isPresented: Binding(
            get: { fileImportError != nil },
            set: { if !$0 { fileImportError = nil } }
        )) {
            Button("确定", role: .cancel) {}
        } message: {
            Text(fileImportError ?? "")
        }
    }

    private var profileCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("车型固件方案")
                    .font(.headline)
                    .foregroundColor(.white)
                Spacer()
                if isMz130Active {
                    Text("128B 已锁定")
                        .font(.caption2.bold())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.cyan.opacity(0.2))
                        .foregroundColor(.cyan)
                        .clipShape(Capsule())
                }
            }

            Picker("车型方案", selection: $client.selectedProfile) {
                ForEach(VehicleProfile.allCases) { profile in
                    Text(profile.rawValue).tag(profile)
                }
            }
            .pickerStyle(.menu)
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.white.opacity(0.08))
            .cornerRadius(10)
            .disabled(client.isOperationInProgress)

            Text(client.selectedProfile.subtitle)
                .font(.caption)
                .foregroundColor(.secondary)
        }
        .padding(16)
        .background(Color.white.opacity(0.06))
        .cornerRadius(14)
    }

    private var mz130DiagnosticsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("MZ1 30 nanoboot 路由与安全探测", systemImage: "stethoscope")
                    .font(.headline)
                    .foregroundColor(.cyan)
                Spacer()
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("IAP 源地址路由策略")
                    .font(.caption.bold())
                    .foregroundColor(.secondary)
                Picker("路由策略", selection: $client.mz130RouteMode) {
                    ForEach(Mz130RouteMode.allCases) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .disabled(client.isOperationInProgress)

                Text(client.mz130RouteMode.detail)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }

            Button {
                showProbeConfirm = true
            } label: {
                HStack {
                    Image(systemName: "checkmark.shield.fill")
                    Text("仅测握手不写 Flash（安全探测 nanoboot）")
                        .font(.subheadline.bold())
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .background(client.isAuthenticated && !client.isOperationInProgress ? Color.green : Color.gray.opacity(0.3))
                .foregroundColor(client.isAuthenticated && !client.isOperationInProgress ? .black : .gray)
                .cornerRadius(10)
            }
            .disabled(!client.isAuthenticated || client.isOperationInProgress)

            if let res = client.lastHandshakeResult {
                VStack(alignment: .leading, spacing: 4) {
                    Label("握手成功（未写 Flash）", systemImage: "checkmark.circle.fill")
                        .font(.subheadline.bold())
                        .foregroundColor(.green)
                    Text(res.verdict.rawValue)
                        .font(.caption.bold())
                        .foregroundColor(.white)
                    Text(res.routeSummary)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundColor(.cyan)
                    Text("第 \(res.attemptNumber) 次成功 · 耗时 \(res.elapsedMs) ms · 非请求帧 \(res.unsolicitedFrameCount) 条\(res.observedUpgradeNotify ? "（含 reg=0x52 正在升级）" : "")\(res.recoveredFromStatus5 ? " · 已从 status=5 自动恢复" : "")")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.green.opacity(0.12))
                .cornerRadius(10)
            } else if let err = client.lastHandshakeError {
                VStack(alignment: .leading, spacing: 4) {
                    Label("握手探测未收到应答", systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline.bold())
                        .foregroundColor(.orange)
                    Text(err)
                        .font(.caption)
                        .foregroundColor(.white)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.12))
                .cornerRadius(10)
            }
        }
        .padding(16)
        .background(Color.white.opacity(0.06))
        .cornerRadius(14)
    }

    private var otaProgressCard: some View {
        let p = client.otaProgress
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(p.fileName)
                    .font(.subheadline.bold())
                    .foregroundColor(.white)
                    .lineLimit(1)
                Spacer()
                Text("\(p.percent)%")
                    .font(.headline.monospacedDigit())
                    .foregroundColor(p.percent == 100 ? .green : .cyan)
            }

            ProgressView(value: Double(p.percent), total: 100)
                .tint(p.percent == 100 ? .green : .cyan)

            Text(p.stage)
                .font(.caption)
                .foregroundColor(.secondary)

            if p.totalPackets > 0 {
                HStack {
                    Text("包进度 \(p.completedPackets)/\(p.totalPackets)")
                    Spacer()
                    if p.bytesPerSecond > 1 {
                        Text(String(format: "%.1f KB/s", p.bytesPerSecond / 1024.0))
                    }
                    if let eta = p.estimatedRemainingSeconds, p.active {
                        Text("预计剩余 \(eta)s")
                    }
                }
                .font(.caption2.monospacedDigit())
                .foregroundColor(.secondary)
            }
        }
        .padding(16)
        .background(Color.white.opacity(0.06))
        .cornerRadius(14)
    }

    private var builtInFirmwareCard: some View {
        let items = BuiltInFirmware.items(for: client.selectedProfile)
        return VStack(alignment: .leading, spacing: 12) {
            Text("内置 DIS 固件")
                .font(.headline)
                .foregroundColor(.white)

            if items.isEmpty {
                Text("当前所选方案无内置固件资产，请在下方「自定义 DIS 固件」中导入 .bin 文件。")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            } else {
                ForEach(items) { spec in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text(spec.title)
                                .font(.subheadline.bold())
                                .foregroundColor(.white)
                            Spacer()
                            Text(spec.warningBadge)
                                .font(.caption2.bold())
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background((spec.isStockRecovery ? Color.cyan : Color.orange).opacity(0.2))
                                .foregroundColor(spec.isStockRecovery ? .cyan : .orange)
                                .clipShape(Capsule())
                        }
                        Text(spec.subtitle)
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Text("\(spec.resourceName) · \(spec.expectedSize) B · SHA256 \(spec.expectedSha256.prefix(12))…")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundColor(.gray)

                        Button {
                            prepareBuiltInFlash(spec)
                        } label: {
                            Text(spec.isStockRecovery ? "校验并刷入原厂恢复包" : "校验并刷入解速 + KW 固件")
                                .font(.subheadline.bold())
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 10)
                                .background(
                                    client.isAuthenticated && !client.isOperationInProgress
                                        ? (spec.isStockRecovery ? Color.cyan : Color.orange)
                                        : Color.gray.opacity(0.3)
                                )
                                .foregroundColor(client.isAuthenticated && !client.isOperationInProgress ? .black : .gray)
                                .cornerRadius(10)
                        }
                        .disabled(!client.isAuthenticated || client.isOperationInProgress)
                    }
                    .padding(12)
                    .background(Color.white.opacity(0.05))
                    .cornerRadius(10)
                }
            }
        }
        .padding(16)
        .background(Color.white.opacity(0.06))
        .cornerRadius(14)
    }

    private var customFirmwareCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("自定义 DIS 固件 (.bin)")
                .font(.headline)
                .foregroundColor(.white)
            Text("导入后将自动校验 SHA-256、Ninebot TEA 密文校验和、RAW 平台头及内部 CRC32。")
                .font(.caption)
                .foregroundColor(.secondary)

            Button {
                showFileImporter = true
            } label: {
                Label("从「文件」App 选择 DIS 固件…", systemImage: "doc.badge.plus")
                    .font(.subheadline.bold())
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
                    .background(Color.white.opacity(0.12))
                    .foregroundColor(.white)
                    .cornerRadius(10)
            }
            .disabled(client.isOperationInProgress)

            if let fw = customFirmware {
                VStack(alignment: .leading, spacing: 5) {
                    Text(fw.displayName)
                        .font(.subheadline.bold())
                        .foregroundColor(.white)
                    Text("大小：\(fw.data.count) B | IAP CRC：0x\(String(format: "%08X", fw.iapCrc))")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundColor(.secondary)
                    Text("SHA-256：\(fw.sha256.prefix(24))…")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundColor(.secondary)
                    if let raw = fw.rawContainer {
                        Text("TEA 解密通过 · 平台头 \(raw.platformTag) · 内部 CRC32 \(raw.crc32Valid ? "通过" : "不匹配")")
                            .font(.caption2.bold())
                            .foregroundColor(raw.crc32Valid ? .green : .orange)
                    } else if let warn = fw.warningMessage {
                        Text(warn)
                            .font(.caption2)
                            .foregroundColor(.orange)
                    }

                    Button {
                        pendingFlashFirmware = fw
                        showFirstFlashConfirm = true
                    } label: {
                        Text("写入已选自定义 DIS 固件")
                            .font(.subheadline.bold())
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(client.isAuthenticated && !client.isOperationInProgress ? Color.cyan : Color.gray.opacity(0.3))
                            .foregroundColor(client.isAuthenticated && !client.isOperationInProgress ? .black : .gray)
                            .cornerRadius(10)
                    }
                    .disabled(!client.isAuthenticated || client.isOperationInProgress)
                    .padding(.top, 4)
                }
                .padding(12)
                .background(Color.white.opacity(0.05))
                .cornerRadius(10)
            }
        }
        .padding(16)
        .background(Color.white.opacity(0.06))
        .cornerRadius(14)
    }

    private func prepareBuiltInFlash(_ spec: BuiltInFirmware) {
        do {
            let verified = try VerifiedFirmware.loadBuiltIn(spec)
            client.appendLog(
                .sys,
                .iap,
                "内置固件校验通过：\(verified.displayName) size=\(verified.data.count) sha256=\(verified.sha256.prefix(12))… tea=\(verified.teaVerified) raw=\(verified.rawContainer?.platformTag ?? "N/A")"
            )
            pendingFlashFirmware = verified
            showFirstFlashConfirm = true
        } catch {
            fileImportError = error.localizedDescription
        }
    }

    private func handleFileImport(_ result: Result<[URL], Error>) {
        switch result {
        case let .failure(error):
            fileImportError = error.localizedDescription
        case let .success(urls):
            guard let url = urls.first else { return }
            let accessed = url.startAccessingSecurityScopedResource()
            defer {
                if accessed { url.stopAccessingSecurityScopedResource() }
            }
            do {
                let data = try Data(contentsOf: url)
                guard !data.isEmpty else {
                    fileImportError = "所选固件文件为空"
                    return
                }
                let inspected = VerifiedFirmware.inspect(data: data, displayName: url.lastPathComponent)
                customFirmware = inspected
                client.appendLog(
                    .sys,
                    .iap,
                    "已加载自定义固件：\(inspected.displayName) size=\(inspected.data.count) tea=\(inspected.teaVerified) raw=\(inspected.rawContainer?.platformTag ?? "N/A")"
                )
            } catch {
                fileImportError = "读取文件失败：\(error.localizedDescription)"
            }
        }
    }
}
