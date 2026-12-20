import SwiftUI
import UIKit

struct DiagnosticsLogView: View {
    @EnvironmentObject var client: VehicleBleClient

    enum FilterMode: String, CaseIterable, Identifiable {
        case all = "全部"
        case frames = "TX/RX 帧"
        case iap = "IAP"
        case unsolicited = "非请求帧"
        case errors = "错误"

        var id: String { rawValue }
    }

    @State private var filter: FilterMode = .all
    @State private var searchText: String = ""
    @State private var shareFileURL: URL?
    @State private var showCopiedToast = false

    private var filteredLogs: [BleLogEntry] {
        client.logs.filter { entry in
            switch filter {
            case .all:
                break
            case .frames:
                guard entry.direction == .tx || entry.direction == .rx else { return false }
            case .iap:
                guard entry.category == .iap else { return false }
            case .unsolicited:
                guard entry.category == .unsolicited else { return false }
            case .errors:
                guard entry.direction == .err else { return false }
            }

            if !searchText.isEmpty {
                let q = searchText.lowercased()
                let matchSummary = entry.summary.lowercased().contains(q)
                let matchHex = entry.hexDump?.lowercased().contains(q) ?? false
                return matchSummary || matchHex
            }
            return true
        }
    }

    var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                controlsBar
                Divider().background(Color.white.opacity(0.1))
                logList
            }
            .background(Color(red: 0.06, green: 0.07, blue: 0.10).ignoresSafeArea())
            .navigationTitle("BLE 解密帧日志 (\(filteredLogs.count))")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button {
                        UIPasteboard.general.string = client.exportLogText()
                        showCopiedToast = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) {
                            showCopiedToast = false
                        }
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }

                    Button {
                        exportAndShare()
                    } label: {
                        Image(systemName: "square.and.arrow.up")
                    }

                    Button(role: .destructive) {
                        client.clearLogs()
                    } label: {
                        Image(systemName: "trash")
                    }
                }
            }
        }
        .navigationViewStyle(.stack)
        .sheet(item: Binding(
            get: { shareFileURL.map(IdentifiableURL.init) },
            set: { if $0 == nil { shareFileURL = nil } }
        )) { item in
            ShareSheet(items: [item.url])
        }
        .overlay(alignment: .bottom) {
            if showCopiedToast {
                Text("已复制完整 BLE 抓包日志到剪贴板")
                    .font(.caption.bold())
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(Color.cyan)
                    .foregroundColor(.black)
                    .clipShape(Capsule())
                    .padding(.bottom, 16)
            }
        }
    }

    private var controlsBar: some View {
        VStack(spacing: 8) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(FilterMode.allCases) { mode in
                        Button {
                            filter = mode
                        } label: {
                            Text(mode.rawValue)
                                .font(.caption.bold())
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(filter == mode ? Color.cyan : Color.white.opacity(0.08))
                                .foregroundColor(filter == mode ? .black : .white)
                                .clipShape(Capsule())
                        }
                    }
                }
                .padding(.horizontal, 12)
            }

            HStack(spacing: 10) {
                TextField("过滤 hex / cmd / 0x23 / 0x3E…", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)

                Toggle(isOn: Binding(
                    get: { client.verboseHexLogging },
                    set: { client.setVerboseHexLogging($0) }
                )) {
                    Text("全量 Hex")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                .toggleStyle(.switch)
                .labelsHidden()
                Text("全量")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            .padding(.horizontal, 12)
        }
        .padding(.vertical, 8)
        .background(Color.white.opacity(0.04))
    }

    private var logList: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 6) {
                    ForEach(filteredLogs) { entry in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(entry.formattedTimestamp)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundColor(.gray)
                                Text(entry.direction.rawValue)
                                    .font(.system(.caption2, design: .monospaced).bold())
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background(badgeColor(for: entry).opacity(0.22))
                                    .foregroundColor(badgeColor(for: entry))
                                    .cornerRadius(4)
                                Text(entry.category.rawValue)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                            Text(entry.summary)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundColor(.white)
                                .textSelection(.enabled)
                            if let hex = entry.hexDump, !hex.isEmpty {
                                Text(hex)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundColor(.cyan.opacity(0.85))
                                    .textSelection(.enabled)
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.white.opacity(0.04))
                        .cornerRadius(8)
                        .id(entry.id)
                    }
                }
                .padding(10)
            }
            .onChange(of: client.logs.count) { _ in
                if let lastId = filteredLogs.last?.id {
                    proxy.scrollTo(lastId, anchor: .bottom)
                }
            }
        }
    }

    private func badgeColor(for entry: BleLogEntry) -> Color {
        switch entry.direction {
        case .tx: return .cyan
        case .rx: return entry.category == .unsolicited ? .yellow : .green
        case .sys: return .gray
        case .err: return .red
        }
    }

    private func exportAndShare() {
        let text = client.exportLogText()
        let df = DateFormatter()
        df.dateFormat = "yyyyMMdd_HHmmss"
        let fileName = "NinebotDebug_MZ130_\(df.string(from: Date())).txt"
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(fileName)
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
            shareFileURL = url
        } catch {
            client.appendLog(.err, .general, "导出日志文件失败：\(error.localizedDescription)")
        }
    }
}

private struct IdentifiableURL: Identifiable {
    let url: URL
    var id: String { url.absoluteString }
}
