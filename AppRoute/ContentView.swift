import SwiftUI
import NetworkExtension
import AppRouteCore

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase

    @State private var config: AppRouteConfig = AppRouteStore.shared.loadConfig()
    @State private var logs: [FlowLogEntry] = []
    @State private var latencies: [String: Int] = [:]
    @State private var isTestingLatency = false

    // Collapsible sections
    @State private var isDiagnosticsExpanded = false
    @State private var isNodesExpanded = false
    @State private var isLogsExpanded = false

    // Self-check states
    @State private var appGroupOK = false
    @State private var appexPresent = false
    @State private var appexBundleId = "-"
    @State private var appexProvisionAppId = "-"
    @State private var managerStatusText = "检测中…"
    @State private var vpnStatus: NEVPNStatus = .invalid
    @State private var lastDisconnectErrorText = "无"
    @State private var mdmProviderId = "-"
    @State private var mdmManagers: [NEAppProxyProviderManager] = []
    @State private var toastMessage: String?

    // Sheets
    @State private var showImportSub = false
    @State private var showAddNode = false
    @State private var showAddRule = false
    @State private var showScanLocal = false

    private var enabledRulesCount: Int {
        config.rules.filter(\.enabled).count
    }

    var body: some View {
        NavigationStack {
            List {
                heroStatusSection
                appRulesSection
                nodesCollapsibleSection
                logsCollapsibleSection
            }
            .listStyle(.insetGrouped)
            .navigationTitle("AppRoute")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Menu {
                        Button {
                            showImportSub = true
                        } label: {
                            Label("导入订阅 / 分享链接", systemImage: "square.and.arrow.down")
                        }
                        Button {
                            showScanLocal = true
                        } label: {
                            Label("扫描本机 VPN 端口 (1~65535)", systemImage: "antenna.radiowaves.left.and.right")
                        }
                        Button {
                            showAddNode = true
                        } label: {
                            Label("手动添加 SOCKS5 / HTTP", systemImage: "server.rack")
                        }
                    } label: {
                        Image(systemName: "plus.circle.fill")
                            .font(.title3)
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        refreshAll()
                        showToast("已刷新状态与日志")
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                }
            }
            .onAppear {
                refreshAll()
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase == .active {
                    refreshAll()
                }
            }
            .sheet(isPresented: $showImportSub) {
                ImportSubscriptionSheet(initialURL: config.subscriptionURL ?? "") { newNodes, subURL, replaceAll in
                    if replaceAll {
                        config.nodes = newNodes
                    } else {
                        let existingIds = Set(config.nodes.map(\.id))
                        let toAdd = newNodes.filter { !existingIds.contains($0.id) }
                        config.nodes.append(contentsOf: toAdd)
                    }
                    if let subURL, !subURL.isEmpty {
                        config.subscriptionURL = subURL
                    }
                    persistAndNotify(changedBundleId: nil)
                    isNodesExpanded = true
                    showToast("已导入 \(newNodes.count) 个节点")
                }
            }
            .sheet(isPresented: $showAddNode) {
                AddNodeSheet { newNode in
                    config.nodes.append(newNode)
                    persistAndNotify(changedBundleId: nil)
                    isNodesExpanded = true
                    showToast("已添加节点 \(newNode.name)")
                }
            }
            .sheet(isPresented: $showAddRule) {
                AddRuleSheet(nodes: config.nodes) { newRule in
                    config.rules.removeAll { $0.bundleId.caseInsensitiveCompare(newRule.bundleId) == .orderedSame }
                    config.rules.append(newRule)
                    persistAndNotify(changedBundleId: newRule.bundleId)
                    showToast("已添加 \(newRule.displayName)")
                }
            }
            .sheet(isPresented: $showScanLocal) {
                ScanLocalVPNSheet { node, setAsDefault in
                    config.nodes.removeAll { $0.host == node.host && $0.port == node.port }
                    config.nodes.append(node)
                    if setAsDefault {
                        config.defaultNodeId = node.id
                    }
                    persistAndNotify(changedBundleId: nil)
                    showToast(setAsDefault ? "已添加并设为默认回退节点" : "已添加本机 VPN 节点")
                }
            }
            .overlay(alignment: .bottom) {
                if let msg = toastMessage {
                    Text(msg)
                        .font(.footnote.weight(.medium))
                        .padding(.horizontal, 16)
                        .padding(.vertical, 9)
                        .background(.ultraThinMaterial, in: Capsule())
                        .shadow(color: Color.black.opacity(0.12), radius: 8, y: 4)
                        .padding(.bottom, 14)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .animation(.easeInOut(duration: 0.2), value: toastMessage)
        }
    }

    // MARK: - 1. Hero Status Card
    private var heroStatusSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(statusColor.opacity(0.16))
                            .frame(width: 44, height: 44)
                        Image(systemName: statusIcon)
                            .font(.title3.weight(.semibold))
                            .foregroundStyle(statusColor)
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text("应用分流引擎")
                                .font(.headline)
                            Text("sing-box")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.accentColor.opacity(0.14), in: Capsule())
                                .foregroundStyle(Color.accentColor)
                        }
                        Text(managerStatusText)
                            .font(.caption)
                            .foregroundStyle(Color.secondary)
                            .lineLimit(2)
                    }
                    Spacer()
                }

                // Quick Stats Row
                HStack(spacing: 10) {
                    statPill(title: "分流应用", value: "\(enabledRulesCount)/\(config.rules.count)", color: Color.blue)
                    statPill(title: "可用节点", value: "\(config.nodes.count)", color: Color.indigo)
                    statPill(title: "拦截日志", value: "\(logs.count)", color: Color.teal)
                }

                if !mdmManagers.isEmpty {
                    HStack(spacing: 10) {
                        Button {
                            notifyProvider(changedBundleId: "__ping__")
                        } label: {
                            Label("检测内核", systemImage: "waveform.path.ecg")
                                .font(.caption.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)

                        Button {
                            testStartTunnel()
                        } label: {
                            Label("唤醒扩展", systemImage: "bolt.fill")
                                .font(.caption.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            .padding(.vertical, 4)

            DisclosureGroup(isExpanded: $isDiagnosticsExpanded) {
                diagnosticRow(label: "内嵌扩展 (.appex)", value: appexPresent ? "已保留 ✅" : "缺失 ❌", isAlert: !appexPresent)
                diagnosticRow(label: "App Group 共享", value: appGroupOK ? "正常 ✅" : "失败 ❌", isAlert: !appGroupOK)
                diagnosticRow(label: "当前 App Group", value: AppRouteConstants.appGroupId, isMono: true)
                diagnosticRow(label: "主 Bundle ID", value: Bundle.main.bundleIdentifier ?? "-", isMono: true)
                diagnosticRow(label: "扩展 Bundle ID", value: appexBundleId, isMono: true)
                diagnosticRow(label: "MDM Provider ID", value: mdmProviderId, isMono: true)
                diagnosticRow(label: "最近断开/报错", value: lastDisconnectErrorText, isAlert: lastDisconnectErrorText != "无")
                Toggle("拦截 UDP 443 (QUIC 回退 TCP)", isOn: $config.rejectQUIC443)
                    .font(.subheadline)
                    .onChange(of: config.rejectQUIC443) { _, _ in
                        persistAndNotify(changedBundleId: nil)
                    }
                Button {
                    showScanLocal = true
                } label: {
                    Label("扫描本机全端口 (1~65535)", systemImage: "antenna.radiowaves.left.and.right")
                        .font(.subheadline)
                }
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.shield")
                        .foregroundStyle(lastDisconnectErrorText == "无" && appexPresent && appGroupOK ? Color.green : Color.orange)
                    Text("签名诊断与高级设置")
                        .font(.subheadline)
                    Spacer()
                    if lastDisconnectErrorText != "无" {
                        Text("有报错")
                            .font(.caption2.bold())
                            .foregroundStyle(Color.red)
                    }
                }
            }
        }
    }

    // MARK: - 2. Per-App Split Rules
    private var appRulesSection: some View {
        Section {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(Color.orange.opacity(0.15))
                        .frame(width: 30, height: 30)
                    Image(systemName: "arrow.triangle.branch")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(Color.orange)
                }
                Picker("关闭开关 / 默认回退", selection: $config.defaultNodeId) {
                    Text("直连 (DIRECT)").tag(AppRouteConstants.directNodeId)
                    ForEach(config.nodes) { node in
                        Text("\(node.name) [\(node.protocolType)]").tag(node.id)
                    }
                }
                .pickerStyle(.menu)
                .onChange(of: config.defaultNodeId) { _, _ in
                    persistAndNotify(changedBundleId: nil)
                }
            }

            ForEach($config.rules) { $rule in
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 10) {
                        appBadgeIcon(for: rule.bundleId)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(rule.displayName)
                                .font(.subheadline.weight(.semibold))
                            Text(rule.bundleId)
                                .font(.caption2.monospaced())
                                .foregroundStyle(Color.secondary)
                        }
                        Spacer()
                        Toggle("", isOn: $rule.enabled)
                            .labelsHidden()
                            .onChange(of: rule.enabled) { _, _ in
                                persistAndNotify(changedBundleId: rule.bundleId)
                            }
                    }

                    HStack {
                        Text("出站节点")
                            .font(.caption)
                            .foregroundStyle(Color.secondary)
                        Spacer()
                        Picker("", selection: $rule.targetNodeId) {
                            Text("直连 (DIRECT)").tag(AppRouteConstants.directNodeId)
                            ForEach(config.nodes) { node in
                                Text("\(node.name) [\(node.protocolType)]").tag(node.id)
                            }
                        }
                        .labelsHidden()
                        .pickerStyle(.menu)
                        .disabled(!rule.enabled)
                        .opacity(rule.enabled ? 1.0 : 0.45)
                        .onChange(of: rule.targetNodeId) { _, _ in
                            persistAndNotify(changedBundleId: rule.bundleId)
                        }
                    }
                }
                .padding(.vertical, 3)
            }
            .onDelete { idx in
                let removed = idx.map { config.rules[$0].bundleId }
                config.rules.remove(atOffsets: idx)
                persistAndNotify(changedBundleId: removed.first)
            }

            Button {
                showAddRule = true
            } label: {
                Label("添加应用分流规则", systemImage: "plus.circle.fill")
                    .font(.subheadline.weight(.medium))
            }
        } header: {
            Text("按应用指定节点")
        } footer: {
            Text("开启独立开关时按选定节点转发，关闭开关或未配置规则的应用按上方「默认回退」转发（默认直连 DIRECT，也可设为本机 VPN 端口）；切换节点后会自动断开旧连接秒级生效。")
        }
    }

    // MARK: - 3. Collapsible Proxy Nodes
    private var nodesCollapsibleSection: some View {
        Section {
            DisclosureGroup(isExpanded: $isNodesExpanded) {
                HStack(spacing: 8) {
                    Button {
                        showImportSub = true
                    } label: {
                        Label("导入订阅", systemImage: "square.and.arrow.down")
                            .font(.caption.weight(.medium))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)

                    Button {
                        runLatencyTests()
                    } label: {
                        Label(isTestingLatency ? "测速中" : "全部测速", systemImage: "speedometer")
                            .font(.caption.weight(.medium))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(config.nodes.isEmpty || isTestingLatency)
                }
                .padding(.vertical, 2)

                if config.nodes.isEmpty {
                    Text("尚未导入节点，点击上方「导入订阅」或右上角「+」添加。")
                        .font(.caption)
                        .foregroundStyle(Color.secondary)
                } else {
                    ForEach(config.nodes) { node in
                        HStack(spacing: 10) {
                            Text(node.protocolType)
                                .font(.caption2.bold())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 3)
                                .background(protocolColor(node.protocolType).opacity(0.15), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                                .foregroundStyle(protocolColor(node.protocolType))

                            VStack(alignment: .leading, spacing: 2) {
                                Text(node.name)
                                    .font(.subheadline.weight(.medium))
                                    .lineLimit(1)
                                Text("\(node.host):\(node.port)")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(Color.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            if let ms = latencies[node.id] {
                                Text(ms > 0 ? "\(ms) ms" : "超时")
                                    .font(.caption.monospacedDigit().weight(.semibold))
                                    .foregroundStyle(ms > 0 ? (ms < 180 ? Color.green : Color.orange) : Color.red)
                            }
                        }
                    }
                    .onDelete { idx in
                        config.nodes.remove(atOffsets: idx)
                        persistAndNotify(changedBundleId: nil)
                    }
                }
            } label: {
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(Color.indigo.opacity(0.15))
                            .frame(width: 30, height: 30)
                        Image(systemName: "server.rack")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(Color.indigo)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text("代理节点列表")
                            .font(.subheadline.weight(.semibold))
                        Text(nodesSummaryText)
                            .font(.caption2)
                            .foregroundStyle(Color.secondary)
                    }
                    Spacer()
                    Text("\(config.nodes.count)")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.14), in: Capsule())
                        .foregroundStyle(Color.secondary)
                }
            }
        }
    }

    // MARK: - 4. Collapsible Flow Logs
    private var logsCollapsibleSection: some View {
        Section {
            DisclosureGroup(isExpanded: $isLogsExpanded) {
                if logs.isEmpty {
                    Text("暂无扩展拦截记录（打开被分流 App 后切回会自动刷新）")
                        .font(.caption)
                        .foregroundStyle(Color.secondary)
                } else {
                    ForEach(logs.prefix(50)) { log in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Text(log.bundleId)
                                    .font(.caption.weight(.semibold).monospaced())
                                    .lineLimit(1)
                                Spacer()
                                Text(log.routedVia)
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(logBadgeColor(log.routedVia).opacity(0.16), in: Capsule())
                                    .foregroundStyle(logBadgeColor(log.routedVia))
                            }
                            HStack {
                                Text("\(log.destination) · \(log.status)")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(Color.secondary)
                                    .lineLimit(1)
                                Spacer()
                                Text(Self.timeFormatter.string(from: log.timestamp))
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(Color.secondary)
                            }
                        }
                        .padding(.vertical, 2)
                    }

                    Button(role: .destructive) {
                        AppRouteStore.shared.clearLogs()
                        logs = []
                        showToast("已清空拦截日志")
                    } label: {
                        Label("清空全部日志", systemImage: "trash")
                            .font(.caption.weight(.medium))
                    }
                }
            } label: {
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(Color.teal.opacity(0.15))
                            .frame(width: 30, height: 30)
                        Image(systemName: "list.bullet.rectangle")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(Color.teal)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text("扩展拦截日志")
                            .font(.subheadline.weight(.semibold))
                        Text(logsSummaryText)
                            .font(.caption2.monospaced())
                            .foregroundStyle(Color.secondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    Text("\(logs.count)")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.14), in: Capsule())
                        .foregroundStyle(Color.secondary)
                }
            }
        }
    }

    // MARK: - UI Helpers
    private var statusColor: Color {
        switch vpnStatus {
        case .connected: return .green
        case .connecting, .reasserting: return .orange
        case .disconnected: return mdmManagers.isEmpty ? .orange : .blue
        default: return .gray
        }
    }

    private var statusIcon: String {
        switch vpnStatus {
        case .connected: return "shield.lefthalf.filled.badge.checkmark"
        case .connecting, .reasserting: return "arrow.triangle.2.circlepath"
        case .disconnected: return mdmManagers.isEmpty ? "exclamationmark.shield" : "bolt.shield.fill"
        default: return "shield"
        }
    }

    private var nodesSummaryText: String {
        if config.nodes.isEmpty { return "点击展开导入订阅或添加节点" }
        let tested = latencies.values.filter { $0 > 0 }
        if let best = tested.min() {
            return "点击展开管理 · 最低延迟 \(best) ms"
        }
        return "点击展开管理、测速或左滑删除"
    }

    private var logsSummaryText: String {
        guard let latest = logs.first else { return "暂无记录 · 切回前台自动刷新" }
        return "\(latest.bundleId) → \(latest.routedVia)"
    }

    private func statPill(title: String, value: String, color: Color) -> some View {
        VStack(spacing: 2) {
            Text(value)
                .font(.subheadline.bold().monospacedDigit())
                .foregroundStyle(color)
            Text(title)
                .font(.caption2)
                .foregroundStyle(Color.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
        .background(color.opacity(0.09), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private func diagnosticRow(label: String, value: String, isMono: Bool = false, isAlert: Bool = false) -> some View {
        HStack {
            Text(label).font(.caption)
            Spacer()
            Text(value)
                .font(isMono ? .caption2.monospaced() : .caption)
                .foregroundStyle(isAlert ? Color.red : Color.secondary)
                .multilineTextAlignment(.trailing)
        }
    }

    private func appBadgeIcon(for bundleId: String) -> some View {
        let lower = bundleId.lowercased()
        let (icon, color): (String, Color) = {
            if lower.contains("safari") { return ("safari.fill", .blue) }
            if lower.contains("chrome") { return ("globe", .green) }
            if lower.contains("msedge") { return ("globe.americas.fill", .teal) }
            if lower.contains("telegraph") || lower.contains("telegram") { return ("paperplane.fill", .cyan) }
            if lower.contains("youtube") { return ("play.rectangle.fill", .red) }
            if lower.contains("musically") || lower.contains("tiktok") { return ("music.note", .pink) }
            if lower.contains("openai") || lower.contains("claude") || lower.contains("gemini") || lower.contains("grok") || lower.contains("hatch") || lower.contains("antigravity") { return ("sparkles", .purple) }
            if lower.contains("discord") { return ("headphones", .indigo) }
            if lower.contains("whatsapp") { return ("phone.bubble.fill", .green) }
            if lower.contains("instagram") { return ("camera.fill", .pink) }
            if lower.contains("barcelona") || lower.contains("threads") { return ("at", .primary) }
            if lower.contains("reddit") { return ("flame.fill", .orange) }
            if lower.contains("tweetie") { return ("bubble.left.fill", .indigo) }
            return ("app.fill", .accentColor)
        }()
        return ZStack {
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(color.opacity(0.15))
                .frame(width: 32, height: 32)
            Image(systemName: icon)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(color)
        }
    }

    private func protocolColor(_ proto: String) -> Color {
        switch proto.uppercased() {
        case "VLESS": return .purple
        case "TROJAN": return .orange
        case "VMESS": return .blue
        case "HY2": return .pink
        case "SS": return .teal
        default: return .indigo
        }
    }

    private func logBadgeColor(_ route: String) -> Color {
        let upper = route.uppercased()
        if upper.contains("ERROR") { return .red }
        if upper == "DIRECT" { return .secondary }
        if upper == "PING" || upper == "RELOAD" || upper == "SING-BOX" { return .green }
        return .blue
    }

    private static let timeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        return df
    }()

    // MARK: - Actions
    private func refreshAll() {
        config = AppRouteStore.shared.loadConfig()
        logs = AppRouteStore.shared.loadLogs()
        runSelfCheck()
    }

    private func runLatencyTests() {
        guard !isTestingLatency else { return }
        isTestingLatency = true
        let nodesSnapshot = config.nodes
        DispatchQueue.global(qos: .userInitiated).async {
            let group = DispatchGroup()
            let lock = NSLock()
            var results: [String: Int] = [:]
            for node in nodesSnapshot {
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    let ms = ApproutecoreTestTCP(node.host, Int(node.port), 3000)
                    lock.lock()
                    results[node.id] = ms
                    lock.unlock()
                    group.leave()
                }
            }
            group.notify(queue: .main) {
                latencies = results
                isTestingLatency = false
                showToast("测速完成")
            }
        }
    }

    private func runSelfCheck() {
        if let plugInsURL = Bundle.main.builtInPlugInsURL {
            let appexURL = plugInsURL.appendingPathComponent("AppRouteProxy.appex")
            appexPresent = FileManager.default.fileExists(atPath: appexURL.path)
            if let plist = NSDictionary(contentsOf: appexURL.appendingPathComponent("Info.plist")),
               let bid = plist["CFBundleIdentifier"] as? String {
                appexBundleId = bid
            }
            appexProvisionAppId = Self.readProvisionAppId(at: appexURL.appendingPathComponent("embedded.mobileprovision"))
        } else {
            appexPresent = false
        }

        appGroupOK = AppRouteStore.shared.saveConfig(config)

        NEAppProxyProviderManager.loadAllFromPreferences { managers, error in
            DispatchQueue.main.async {
                if let error {
                    managerStatusText = "加载错误: \(error.localizedDescription)"
                    mdmManagers = []
                    vpnStatus = .invalid
                    return
                }
                let list = managers ?? []
                mdmManagers = list
                if list.isEmpty {
                    managerStatusText = "权限正常 ✅（待安装 MDM 描述文件）"
                    mdmProviderId = "-"
                    vpnStatus = .disconnected
                } else {
                    vpnStatus = list.first?.connection.status ?? .disconnected
                    let states = list.map { "\($0.localizedDescription ?? "Per-App"): \(statusName($0.connection.status))" }
                    managerStatusText = states.joined(separator: " | ")
                    if let proto = list.first?.protocolConfiguration as? NETunnelProviderProtocol {
                        mdmProviderId = proto.providerBundleIdentifier ?? "(未指定)"
                    }
                    list.first?.connection.fetchLastDisconnectError { err in
                        DispatchQueue.main.async {
                            if let err {
                                let ns = err as NSError
                                lastDisconnectErrorText = "[\(ns.domain):\(ns.code)] \(ns.localizedDescription)"
                            } else {
                                lastDisconnectErrorText = "无"
                            }
                        }
                    }
                }
            }
        }
    }

    private func testStartTunnel() {
        guard let manager = mdmManagers.first else { return }
        do {
            try manager.connection.startVPNTunnel()
            showToast("已请求唤醒扩展…")
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                refreshAll()
            }
        } catch {
            let ns = error as NSError
            lastDisconnectErrorText = "[\(ns.domain):\(ns.code)] \(ns.localizedDescription)"
            showToast("启动失败")
        }
    }

    private func persistAndNotify(changedBundleId: String?) {
        appGroupOK = AppRouteStore.shared.saveConfig(config)
        notifyProvider(changedBundleId: changedBundleId ?? "")
    }

    private func notifyProvider(changedBundleId: String) {
        guard let manager = mdmManagers.first,
              let session = manager.connection as? NETunnelProviderSession else {
            showToast("配置已保存到本地")
            return
        }
        let payload = Data(changedBundleId.utf8)
        do {
            try session.sendProviderMessage(payload) { reply in
                DispatchQueue.main.async {
                    let text = reply.flatMap { String(data: $0, encoding: .utf8) } ?? "ok"
                    showToast("扩展已响应: \(text)")
                    logs = AppRouteStore.shared.loadLogs()
                }
            }
        } catch {
            showToast("发送通知失败: \(error.localizedDescription)")
        }
    }

    private func statusName(_ s: NEVPNStatus) -> String {
        switch s {
        case .invalid: return "无效"
        case .disconnected: return "待机 (按需唤醒)"
        case .connecting: return "连接中"
        case .connected: return "运行中 ✅"
        case .reasserting: return "重连中"
        case .disconnecting: return "断开中"
        @unknown default: return "未知"
        }
    }

    private static func readProvisionAppId(at url: URL) -> String {
        guard let data = try? Data(contentsOf: url),
              let raw = String(data: data, encoding: .isoLatin1),
              let startRange = raw.range(of: "<?xml"),
              let endRange = raw.range(of: "</plist>") else {
            return "未找到描述文件"
        }
        let xml = String(raw[startRange.lowerBound..<endRange.upperBound])
        guard let xmlData = xml.data(using: .utf8),
              let plist = try? PropertyListSerialization.propertyList(from: xmlData, format: nil) as? [String: Any],
              let ent = plist["Entitlements"] as? [String: Any],
              let appId = ent["application-identifier"] as? String else {
            return "解析失败"
        }
        return appId
    }

    private func showToast(_ msg: String) {
        toastMessage = msg
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.4) {
            if toastMessage == msg { toastMessage = nil }
        }
    }
}
