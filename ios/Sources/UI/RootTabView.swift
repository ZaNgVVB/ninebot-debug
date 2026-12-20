import SwiftUI

struct RootTabView: View {
    @EnvironmentObject var client: VehicleBleClient
    @State private var selectedTab = 0

    var body: some View {
        TabView(selection: $selectedTab) {
            VehicleView()
                .tabItem {
                    Label("车辆", systemImage: "dot.radiowaves.left.and.right")
                }
                .tag(0)

            FirmwareView()
                .tabItem {
                    Label("固件", systemImage: "cpu")
                }
                .tag(1)

            DiagnosticsLogView()
                .tabItem {
                    Label("日志", systemImage: "terminal")
                }
                .tag(2)
        }
    }
}
