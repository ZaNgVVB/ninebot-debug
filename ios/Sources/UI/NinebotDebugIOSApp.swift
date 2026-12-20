import SwiftUI

@main
struct NinebotDebugIOSApp: App {
    @StateObject private var bleClient = VehicleBleClient()
    @State private var disclaimerAccepted = false

    var body: some Scene {
        WindowGroup {
            Group {
                if disclaimerAccepted {
                    RootTabView()
                        .environmentObject(bleClient)
                } else {
                    DisclaimerView(accepted: $disclaimerAccepted)
                }
            }
            .preferredColorScheme(.dark)
            .tint(Color("AccentColor"))
        }
    }
}

private struct DisclaimerView: View {
    @Binding var accepted: Bool

    var body: some View {
        ZStack {
            Color(red: 0.06, green: 0.07, blue: 0.10).ignoresSafeArea()
            VStack(alignment: .leading, spacing: 20) {
                Spacer()
                HStack(spacing: 12) {
                    Image(systemName: "bolt.shield.fill")
                        .font(.system(size: 36))
                        .foregroundColor(.cyan)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Ninebot Debug iOS")
                            .font(.title.bold())
                            .foregroundColor(.white)
                        Text("MZ1 30 nanoboot 修复与诊断版 · v2.9.1-ios")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                    }
                }

                VStack(alignment: .leading, spacing: 12) {
                    Label("固件刷写直接写入车辆仪表主控 (DIS) Flash，操作前请确保车辆电量充足且手机不锁屏。", systemImage: "exclamationmark.triangle.fill")
                        .foregroundColor(.orange)
                    Label("MZ1 30 实车调试建议：先执行「仅测握手不写 Flash」确认 0x3E/0x23 路由与 nanoboot 应答；首轮真实刷写请优先使用原厂恢复包 (stock.bin) 验证完整链路。", systemImage: "checkmark.shield.fill")
                        .foregroundColor(.cyan)
                    Label("请严格遵守当地道路交通安全法规，本工具仅供协议研究与个人设备恢复调试，风险由使用者自行承担。", systemImage: "info.circle.fill")
                        .foregroundColor(.gray)
                }
                .font(.footnote)
                .padding(16)
                .background(Color.white.opacity(0.06))
                .cornerRadius(14)

                Spacer()

                Button {
                    accepted = true
                } label: {
                    Text("我已了解风险并继续")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(Color.cyan)
                        .foregroundColor(.black)
                        .cornerRadius(12)
                }
            }
            .padding(24)
        }
    }
}
