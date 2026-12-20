import CoreBluetooth
import SwiftUI

struct VehicleView: View {
    @EnvironmentObject var client: VehicleBleClient
    @State private var showPairingConfirm = false

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 16) {
                    connectionHeroCard
                    scanControlsCard
                    if let identity = client.currentIdentity {
                        identityCard(identity)
                    }
                    discoveredListCard
                }
                .padding(16)
            }
            .background(Color(red: 0.06, green: 0.07, blue: 0.10).ignoresSafeArea())
            .navigationTitle("Ninebot Debug")
            .navigationBarTitleDisplayMode(.inline)
        }
        .navigationViewStyle(.stack)
        .alert("确认临时配对", isPresented: $showPairingConfirm) {
            Button("取消", role: .cancel) {}
            Button("开始配对") {
                client.startTemporaryPairing()
            }
        } message: {
            Text("临时配对会下发新的 16 字节连接密钥并保存至本机 Keychain。请在发送后 60 秒内按下车辆按键确认。")
        }
    }

    private var connectionHeroCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Circle()
                    .fill(statusColor)
                    .frame(width: 10, height: 10)
                Text(connectionTitle)
                    .font(.headline)
                    .foregroundColor(.white)
                Spacer()
                Text(connectionBadge)
                    .font(.caption.bold())
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(statusColor.opacity(0.2))
                    .foregroundColor(statusColor)
                    .clipShape(Capsule())
            }

            Text(client.statusText)
                .font(.subheadline)
                .foregroundColor(.gray)

            if client.isConnected {
                Divider().background(Color.white.opacity(0.1))
                HStack(spacing: 16) {
                    metricItem(title: "设备", value: client.connectedDeviceName ?? "-")
                    metricItem(title: "有效 MTU", value: "\(client.effectiveMtu) B")
                    metricItem(title: "单次写入", value: "\(client.maxWriteLengthWithoutResponse) B")
                }
                Button(role: .destructive) {
                    client.disconnect()
                } label: {
                    Label("断开连接", systemImage: "xmark.circle")
                        .font(.subheadline.bold())
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(Color.red.opacity(0.18))
                        .foregroundColor(.red)
                        .cornerRadius(10)
                }
                .disabled(client.isOperationInProgress)
            }
        }
        .padding(16)
        .background(Color.white.opacity(0.06))
        .cornerRadius(14)
    }

    private var scanControlsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("蓝牙发现")
                    .font(.headline)
                    .foregroundColor(.white)
                Spacer()
                if client.isScanning {
                    ProgressView()
                        .scaleEffect(0.8)
                }
            }
            Text("默认过滤已收录 47DB (MZ1 30) 及全部已知车型前缀；若找不到车辆可使用「全部设备」。")
                .font(.caption)
                .foregroundColor(.secondary)

            HStack(spacing: 10) {
                Button {
                    if client.isScanning {
                        client.stopScan()
                    } else {
                        client.startScan(unfiltered: false)
                    }
                } label: {
                    Label(client.isScanning && !client.unfilteredScan ? "停止扫描" : "扫描车辆", systemImage: "magnifyingglass")
                        .font(.subheadline.bold())
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                        .background(Color.cyan)
                        .foregroundColor(.black)
                        .cornerRadius(10)
                }
                .disabled(client.bluetoothState != .poweredOn || client.isOperationInProgress)

                Button {
                    if client.isScanning {
                        client.stopScan()
                    } else {
                        client.startScan(unfiltered: true)
                    }
                } label: {
                    Label(client.isScanning && client.unfilteredScan ? "停止扫描" : "全部设备", systemImage: "antenna.radiowaves.left.and.right")
                        .font(.subheadline.bold())
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                        .background(Color.white.opacity(0.12))
                        .foregroundColor(.white)
                        .cornerRadius(10)
                }
                .disabled(client.bluetoothState != .poweredOn || client.isOperationInProgress)
            }
        }
        .padding(16)
        .background(Color.white.opacity(0.06))
        .cornerRadius(14)
    }

    private func identityCard(_ identity: VehicleIdentity) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("车辆身份与认证", systemImage: "lock.shield.fill")
                    .font(.headline)
                    .foregroundColor(.white)
                Spacer()
                if client.isAuthenticated {
                    Text("已认证")
                        .font(.caption.bold())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.green.opacity(0.2))
                        .foregroundColor(.green)
                        .clipShape(Capsule())
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                infoRow("识别车型", identity.modelLabel)
                infoRow("车辆序列号", identity.maskedSerial)
                infoRow("车端密钥状态", identity.savedKeyOnVehicle ? "已存在保存密钥" : "未保存密钥")
                infoRow("本机 Keychain", client.hasLocalSavedKey ? "已缓存 16B 密钥" : "无本地密钥")
                infoRow("已选固件方案", client.selectedProfile.rawValue)
            }
            .font(.footnote)

            if !client.isAuthenticated {
                HStack(spacing: 10) {
                    if client.hasLocalSavedKey && identity.savedKeyOnVehicle {
                        Button {
                            client.quickLoginWithSavedKey()
                        } label: {
                            Label("快速认证", systemImage: "bolt.fill")
                                .font(.subheadline.bold())
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 11)
                                .background(Color.green)
                                .foregroundColor(.black)
                                .cornerRadius(10)
                        }
                        .disabled(client.isPairingInProgress)
                    }

                    Button {
                        showPairingConfirm = true
                    } label: {
                        Label(client.isPairingInProgress ? "等待按键确认…" : "临时配对认证", systemImage: "key.fill")
                            .font(.subheadline.bold())
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 11)
                            .background(Color.cyan)
                            .foregroundColor(.black)
                            .cornerRadius(10)
                    }
                    .disabled(client.isPairingInProgress)
                }
            } else {
                Text("认证已完成，请切换到下方「固件」页进行 MZ1 30 握手探测或 DIS 刷写。")
                    .font(.caption)
                    .foregroundColor(.green)
            }
        }
        .padding(16)
        .background(Color.white.opacity(0.06))
        .cornerRadius(14)
    }

    private var discoveredListCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("发现的设备 (\(client.discoveredVehicles.count))")
                    .font(.headline)
                    .foregroundColor(.white)
                Spacer()
                if client.unfilteredScan {
                    Text("无过滤")
                        .font(.caption2)
                        .foregroundColor(.orange)
                }
            }

            if client.discoveredVehicles.isEmpty {
                Text(client.isScanning ? "正在搜索附近蓝牙广播…" : "暂无设备，请确认车辆已上电开机并点击扫描。")
                    .font(.footnote)
                    .foregroundColor(.secondary)
                    .padding(.vertical, 12)
            } else {
                ForEach(client.discoveredVehicles) { item in
                    Button {
                        client.connect(to: item)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                if let match = item.modelMatch {
                                    Text("\(match.displayName) (\(match.code))")
                                        .font(.subheadline.bold())
                                        .foregroundColor(.cyan)
                                }
                                Text(item.effectiveName)
                                    .font(.system(.footnote, design: .monospaced))
                                    .foregroundColor(.white)
                                Text("ID \(item.shortIdentifier)\(item.manufacturerHex.map { " · mfg \($0)" } ?? "")")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                            VStack(alignment: .trailing, spacing: 4) {
                                Text("\(item.rssi) dBm")
                                    .font(.caption.monospacedDigit())
                                    .foregroundColor(item.rssi > -75 ? .green : .orange)
                                Image(systemName: "chevron.right")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                        }
                        .padding(12)
                        .background(Color.white.opacity(0.05))
                        .cornerRadius(10)
                    }
                    .disabled(client.isOperationInProgress)
                }
            }
        }
        .padding(16)
        .background(Color.white.opacity(0.06))
        .cornerRadius(14)
    }

    private func metricItem(title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption2)
                .foregroundColor(.secondary)
            Text(value)
                .font(.caption.bold().monospacedDigit())
                .foregroundColor(.white)
                .lineLimit(1)
        }
    }

    private func infoRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .foregroundColor(.secondary)
            Spacer()
            Text(value)
                .foregroundColor(.white)
                .font(.system(.footnote, design: .monospaced))
        }
    }

    private var statusColor: Color {
        if client.isAuthenticated { return .green }
        if client.isConnected { return .cyan }
        if client.bluetoothState != .poweredOn { return .orange }
        return .gray
    }

    private var connectionTitle: String {
        if client.isAuthenticated { return "车辆已就绪" }
        if client.isConnected { return "蓝牙已连接（待认证）" }
        return "未连接车辆"
    }

    private var connectionBadge: String {
        if client.isAuthenticated { return "AUTH OK" }
        if client.isConnected { return "CONNECTED" }
        return client.bluetoothState == .poweredOn ? "BLE READY" : "BLE OFF"
    }
}
