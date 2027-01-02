import SwiftUI
import UIKit
import NetworkExtension
import AppRouteCore

private enum MainTab: String, CaseIterable, Identifiable {
    case overview
    case rules
    case nodes
    case logs

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return "概览"
        case .rules: return "分流"
        case .nodes: return "节点"
        case .logs: return "日志"
        }
    }

    var icon: String {
        switch self {
        case .overview: return "square.grid.2x2.fill"
        case .rules: return "arrow.triangle.branch"
        case .nodes: return "server.rack"
        case .logs: return "waveform.path.ecg.rectangle"
        }
    }
}

private enum LogFilter: String, CaseIterable, Identifiable {
    case all
    case proxy
    case direct
    case events

    var id: String { rawValue }
}

private enum ActiveSheet: String, Identifiable {
    case importSub
    case editSub
    case addNode
    case scanLocal
    case diagnostics
    case ruleConfig
    case shareLogs

    var id: String { rawValue }
}

private struct DiagnosticShareSheet: UIViewControllerRepresentable {
    let fileURL: URL

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [fileURL], applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

private enum MDMAppFilter: String, CaseIterable, Identifiable {
    case all
    case inTunnel
    case notInTunnel

    var id: String { rawValue }
}

private final class ExitProbeReplyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var didResume = false
    private let continuation: CheckedContinuation<Data?, Never>

    init(_ continuation: CheckedContinuation<Data?, Never>) {
        self.continuation = continuation
    }

    func resume(_ data: Data?) {
        lock.lock()
        guard !didResume else { lock.unlock(); return }
        didResume = true
        lock.unlock()
        continuation.resume(returning: data)
    }
}

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase

    @State private var config: AppRouteConfig = AppRouteStore.shared.loadConfig()
    @State private var logs: [FlowLogEntry] = []
    @State private var diagnosticEvents: [DiagnosticEvent] = []
    @State private var extensionHeartbeat: ExtensionHeartbeat?
    @State private var latencies: [String: Int] = [:]
    @State private var isTestingLatency = false
    @State private var trafficUsage: [TrafficUsageRecord] = []
    @State private var exitResults: [String: ExitProbeResult] = [:]
    @State private var probingTargets: Set<String> = []
    @State private var refreshingSubscriptionIDs: Set<String> = []
    @State private var autoRefreshAttemptedIDs: Set<String> = []
    @State private var pendingSubscriptionResult: SubscriptionImportResult?
    @State private var showSubscriptionAnomalyAlert = false
    @State private var editingSubscription: SubscriptionSource?
    @State private var exportedLogFileURL: URL?
    @State private var didLogAppLaunch = false

    // Navigation & local UI state
    @State private var selectedTab: MainTab = .overview
    @State private var nodeSearch = ""
    @State private var selectedNodeSourceFilter = "__all__"
    @State private var logFilter: LogFilter = .all

    // Self-check states
    @State private var appGroupOK = false
    @State private var configWriteErrorText = "无"
    @State private var showClearLocalDataAlert = false
    @State private var appexPresent = false
    @State private var appexBundleId = "-"
    @State private var appexProvisionAppId = "-"
    @State private var managerStatusText = "检测中…"
    @State private var vpnStatus: NEVPNStatus = .invalid
    @State private var lastDisconnectErrorText = "无"
    @State private var mdmProviderId = "-"
    @State private var mdmManagers: [NETunnelProviderManager] = []
    @State private var legacyAppProxyProfileDetected = false
    @State private var systemOnDemandEnabled = false
    @State private var mdmBoundAppIDs: [String] = []
    @State private var mdmBoundSafariDomains: [String] = []
    @State private var mdmManagerDebugInfo: String = ""
    @State private var mdmAppFilter: MDMAppFilter = .all
    @State private var mdmAppSearch = ""
    @State private var pendingDeleteRule: AppSplitRule?
    @State private var showDeleteRuleAlert = false
    @State private var isTogglingMaster = false
    @State private var toastMessage: String?

    // Single unified sheet coordinator (prevents multi-.sheet UIKit presentation crashes)
    @State private var activeSheet: ActiveSheet?

    private var enabledRulesCount: Int {
        config.rules.filter(\.enabled).count
    }

    private var sourcesForDisplay: [SubscriptionSource] {
        config.subscriptionSources.map { source in
            var copy = source
            copy.lastNodeCount = config.nodes.filter { $0.subscriptionSourceId == source.id }.count
            return copy
        }
    }

    private var connectedTunnelSession: NETunnelProviderSession? {
        guard config.isEnabled,
              let manager = mdmManagers.first,
              manager.connection.status == .connected,
              let session = manager.connection as? NETunnelProviderSession else {
            return nil
        }
        return session
    }

    private var preferredActiveProxyNodeID: String? {
        if config.defaultRouteMode != .direct,
           config.defaultNodeId != AppRouteConstants.directNodeId,
           config.nodes.contains(where: { $0.id == config.defaultNodeId }) {
            return config.defaultNodeId
        }
        if let ruleNode = config.rules.first(where: {
            $0.enabled && $0.routeMode != .direct && $0.targetNodeId != AppRouteConstants.directNodeId
        })?.targetNodeId {
            return ruleNode
        }
        return ProxyNode.preferredDefault(from: config.nodes)?.id
    }

    private var effectiveNodeSourceFilter: String {
        if selectedNodeSourceFilter == "__all__" || selectedNodeSourceFilter == "__manual__" {
            return selectedNodeSourceFilter
        }
        if config.subscriptionSources.contains(where: { $0.id == selectedNodeSourceFilter }) {
            return selectedNodeSourceFilter
        }
        return "__all__"
    }

    private var filteredNodes: [ProxyNode] {
        let validSourceIDs = Set(config.subscriptionSources.map(\.id))
        let sourceFiltered = config.nodes.filter { node in
            if let sid = node.subscriptionSourceId, !validSourceIDs.contains(sid) {
                return false
            }
            switch effectiveNodeSourceFilter {
            case "__all__":
                return true
            case "__manual__":
                return node.subscriptionSourceId == nil
            default:
                return node.subscriptionSourceId == effectiveNodeSourceFilter
            }
        }
        let keyword = nodeSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !keyword.isEmpty else { return sourceFiltered }
        return sourceFiltered.filter {
            $0.name.lowercased().contains(keyword) ||
            $0.protocolType.lowercased().contains(keyword) ||
            $0.host.lowercased().contains(keyword)
        }
    }

    private var filteredLogs: [FlowLogEntry] {
        let filtered: [FlowLogEntry]
        switch logFilter {
        case .all, .events:
            filtered = logs
        case .proxy:
            filtered = logs.filter { isProxyRoute($0.routedVia) }
        case .direct:
            filtered = logs.filter { !isProxyRoute($0.routedVia) }
        }
        return Array(filtered.prefix(AppRouteConstants.maxFlowLogCount))
    }

    private var proxyLogCount: Int {
        logs.filter { isProxyRoute($0.routedVia) }.count
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color(uiColor: .systemGroupedBackground)
                    .ignoresSafeArea()

                VStack(spacing: 0) {
                    if selectedTab == .overview {
                        topBar
                    }
                    currentPage
                }
            }
            .toolbar(.hidden, for: .navigationBar)
            .onAppear { refreshAll() }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase == .active { refreshAll() }
            }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { notification in
                if let connection = notification.object as? NEVPNConnection {
                    vpnStatus = connection.status
                } else if let status = mdmManagers.first?.connection.status {
                    vpnStatus = status
                }
                updateManagerStatusSummary()
            }
            .task {
                while !Task.isCancelled {
                    if scenePhase == .active {
                        trafficUsage = AppRouteStore.shared.loadTrafficUsage()
                    }
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                }
            }
            .alert("订阅节点数大幅减少", isPresented: $showSubscriptionAnomalyAlert) {
                Button("取消", role: .cancel) { pendingSubscriptionResult = nil }
                Button("仍然更新", role: .destructive) {
                    if let result = pendingSubscriptionResult { applySubscriptionImport(result) }
                    pendingSubscriptionResult = nil
                }
            } message: {
                if let result = pendingSubscriptionResult {
                    let oldCount = config.subscriptionSources.first(where: { $0.url == result.sourceURL })?.lastNodeCount ?? 0
                    Text("「\(result.sourceName)」上次有 \(oldCount) 个节点，本次只有 \(result.nodes.count) 个，可能是订阅临时异常。确定继续替换该来源的节点吗？")
                }
            }
            .sheet(item: $activeSheet) { sheet in
                switch sheet {
                case .importSub:
                    ImportSubscriptionSheet(
                        initialURL: "",
                        initialSources: sourcesForDisplay,
                        tunnelSession: connectedTunnelSession,
                        preferredProxyNodeID: preferredActiveProxyNodeID
                    ) { result in
                        applySubscriptionImport(result)
                        selectedTab = .nodes
                    }
                case .editSub:
                    if let source = editingSubscription {
                        EditSubscriptionSheet(source: source) { newName, newURL, refreshNow in
                            updateSubscriptionSource(source, newName: newName, newURL: newURL, refreshNow: refreshNow)
                        }
                    }
                case .addNode:
                    AddNodeSheet { newNode in
                        config.nodes.append(newNode)
                        AppRouteStore.shared.appendDiagnosticEvent(level: "INFO", category: "CONFIG", message: "手动添加代理节点: \(newNode.name) (\(newNode.protocolType) \(newNode.host):\(newNode.port))")
                        persistAndNotify(changedBundleId: nil, quiet: true)
                        selectedTab = .nodes
                        showToast("已添加节点 \(newNode.name)")
                    }
                case .scanLocal:
                    ScanLocalVPNSheet { node, setAsDefault in
                        config.nodes.removeAll { $0.host == node.host && $0.port == node.port }
                        config.nodes.append(node)
                        sanitizeNodeReferences()
                        if setAsDefault {
                            config.defaultNodeId = node.id
                            if config.defaultRouteMode == .direct {
                                config.defaultRouteMode = .global
                            }
                        }
                        AppRouteStore.shared.appendDiagnosticEvent(level: "INFO", category: "CONFIG", message: "添加本机/局域网代理端口节点: \(node.name), default=\(setAsDefault)")
                        persistAndNotify(changedBundleId: nil, quiet: true)
                        selectedTab = .nodes
                        showToast(setAsDefault ? "已添加并设为默认回退节点" : "已添加本机 VPN 节点")
                    }
                case .diagnostics:
                    diagnosticsSheet
                case .ruleConfig:
                    RuleConfigSheet(
                        currentProfileName: config.ruleProfileName,
                        currentSourceURL: config.ruleSourceURL ?? "",
                        currentDirectCount: config.ruleDirectCount,
                        currentProxyCount: config.ruleProxyCount,
                        currentRejectCount: config.ruleRejectCount,
                        currentHasGeoIPCN: config.ruleHasGeoIPCN
                    ) { name, sourceURL, compiledJSON, directCount, proxyCount, rejectCount, hasGeoIPCN, failedRuleSets in
                        AppRouteStore.shared.saveCompiledRulesJSON(compiledJSON)
                        config.ruleProfileName = name
                        config.ruleSourceURL = sourceURL
                        config.ruleUpdatedAt = Date()
                        config.ruleDirectCount = directCount
                        config.ruleProxyCount = proxyCount
                        config.ruleRejectCount = rejectCount
                        config.ruleHasGeoIPCN = hasGeoIPCN
                        AppRouteStore.shared.appendDiagnosticEvent(
                            level: failedRuleSets > 0 ? "WARN" : "INFO",
                            category: "RULES",
                            message: "更新分流规则集「\(name)」: 直连 \(directCount), 代理 \(proxyCount), 拦截 \(rejectCount), GeoIP-CN=\(hasGeoIPCN), 失败远程集=\(failedRuleSets)"
                        )
                        persistAndNotify(changedBundleId: nil, quiet: true)
                        if failedRuleSets > 0 {
                            showToast("已更新规则：\(name)（\(failedRuleSets) 个远程 RULE-SET 拉取失败）")
                        } else {
                            showToast("已更新分流规则：\(name)")
                        }
                    }
                case .shareLogs:
                    if let url = exportedLogFileURL {
                        DiagnosticShareSheet(fileURL: url)
                            .ignoresSafeArea()
                    }
                }
            }
            .overlay(alignment: .bottom) {
                bottomDock
                    .padding(.horizontal, 20)
                    .padding(.bottom, 6)
            }
            .overlay(alignment: .bottom) {
                if let toastMessage {
                    HStack(spacing: 8) {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(GlassTheme.mint)
                        Text(toastMessage)
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(.primary)
                            .lineLimit(2)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 11)
                    .background(Color(uiColor: .secondarySystemBackground), in: Capsule())
                    .overlay { Capsule().stroke(Color.primary.opacity(0.08), lineWidth: 0.5) }
                    .shadow(color: Color.black.opacity(0.08), radius: 8, y: 3)
                    .padding(.horizontal, 24)
                    .padding(.bottom, 92)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .animation(.easeInOut(duration: 0.22), value: toastMessage)
        }
    }

    // MARK: - Shell & Navigation

    private var topBar: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text("AppRoute")
                        .font(.title.bold())
                }
                Text("应用分流管理 · \(AppRouteConstants.versionDisplayString)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer()

            Menu {
                Button { activeSheet = .importSub } label: {
                    Label("导入订阅 / 分享链接", systemImage: "square.and.arrow.down")
                }
                Button { activeSheet = .scanLocal } label: {
                    Label("扫描本机 VPN 端口", systemImage: "antenna.radiowaves.left.and.right")
                }
                Button { activeSheet = .addNode } label: {
                    Label("手动添加 SOCKS5 / HTTP", systemImage: "server.rack")
                }
            } label: {
                Image(systemName: "plus")
                    .font(.body.weight(.bold))
                    .frame(width: 38, height: 38)
                    .background(Color(uiColor: .secondarySystemGroupedBackground), in: Circle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("添加")

            Button {
                refreshAll()
                showToast("已刷新状态与日志")
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.body.weight(.semibold))
                    .frame(width: 38, height: 38)
                    .background(Color(uiColor: .secondarySystemGroupedBackground), in: Circle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("刷新")

            Button {
                activeSheet = .diagnostics
            } label: {
                ZStack(alignment: .topTrailing) {
                    Image(systemName: "slider.horizontal.3")
                        .font(.body.weight(.semibold))
                        .frame(width: 38, height: 38)
                        .background(Color(uiColor: .secondarySystemGroupedBackground), in: Circle())
                    if hasDiagnosticAlert {
                        Circle()
                            .fill(GlassTheme.coral)
                            .frame(width: 8, height: 8)
                            .offset(x: -2, y: 2)
                    }
                }
            }
            .buttonStyle(.plain)
            .accessibilityLabel("诊断与高级设置")
        }
        .padding(.horizontal, 20)
        .padding(.top, 8)
        .padding(.bottom, 10)
    }

    @ViewBuilder
    private var currentPage: some View {
        switch selectedTab {
        case .overview: overviewPage
        case .rules: rulesPage
        case .nodes: nodesPage
        case .logs: logsPage
        }
    }

    private var bottomDock: some View {
        HStack(spacing: 0) {
            ForEach(MainTab.allCases) { tab in
                Button {
                    selectedTab = tab
                } label: {
                    VStack(spacing: 3) {
                        Image(systemName: tab.icon)
                            .font(.body.weight(.medium))
                        Text(tab.title)
                            .font(.caption2)
                    }
                    .foregroundStyle(selectedTab == tab ? GlassTheme.accent : Color.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selectedTab == tab ? .isSelected : [])
            }
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 4)
        .liquidGlass(in: RoundedRectangle(cornerRadius: 24, style: .continuous), interactive: true)
    }

    private func pageTitle<Trailing: View>(_ title: String, subtitle: String, @ViewBuilder trailing: () -> Trailing) -> some View {
        HStack(alignment: .bottom, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.title2.bold())
                Text(subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            trailing()
        }
        .padding(.horizontal, 2)
        .padding(.bottom, 4)
    }

    private func scrollPage<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        ScrollView(showsIndicators: false) {
            VStack(spacing: 18) {
                content()
            }
            .padding(.horizontal, 20)
            .padding(.top, 6)
            .padding(.bottom, 116)
        }
        .scrollDismissesKeyboard(.interactively)
    }

    // MARK: - Overview

    private var overviewPage: some View {
        scrollPage {
            heroCard

            VStack(alignment: .leading, spacing: 12) {
                GlassSectionHeader("快捷操作", subtitle: "高频配置一步直达")
                LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)], spacing: 12) {
                    quickActionTile("导入订阅", "批量解析节点", "square.and.arrow.down", GlassTheme.accent) { activeSheet = .importSub }
                    quickActionTile("扫描本机 VPN", "协同现有代理", "antenna.radiowaves.left.and.right", GlassTheme.accent) { activeSheet = .scanLocal }
                    quickActionTile("手动添加", "SOCKS5 / HTTP", "server.rack", GlassTheme.accent) { activeSheet = .addNode }
                    quickActionTile("重读绑定应用", "读取描述文件", "arrow.clockwise", GlassTheme.accent) { reloadProfileBoundApps() }
                }
            }

            ExitPassportSection(
                rules: config.rules,
                nodes: config.nodes,
                results: exitResults,
                probingTargets: probingTargets,
                trafficUsage: trafficUsage,
                onProbe: { rule in probeExit(for: rule) },
                onProbeAll: { probeAllExits() },
                onClearTraffic: {
                    AppRouteStore.shared.clearTrafficUsage()
                    trafficUsage = []
                    showToast("已重置流量统计")
                }
            )

            GlassCard {
                GlassSectionHeader(
                    "默认回退策略",
                    subtitle: "未开启独立规则的应用将按此策略转发",
                    icon: "arrow.triangle.2.circlepath",
                    iconColor: GlassTheme.accent
                )
                defaultRouteControls
            }

            GlassCard {
                GlassSectionHeader(
                    "应用分流",
                    subtitle: "描述文件绑定 \(mdmDisplayApps.count) 个 · 不支持 App 内手动绑定",
                    icon: "square.stack.3d.up.fill",
                    iconColor: .secondary
                ) {
                    Button("管理") { withAnimation { selectedTab = .rules } }
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(GlassTheme.accent)
                }

                if mdmDisplayApps.isEmpty {
                    GlassEmptyState(icon: "building.2", title: "还没读到绑定应用", message: "确认 MDM Per-App VPN 描述文件已关联 App 后，点上方「重读绑定应用」或右上角刷新。", color: .secondary)
                } else {
                    VStack(spacing: 10) {
                        ForEach(Array(mdmDisplayApps.prefix(3))) { item in
                            Button { withAnimation { selectedTab = .rules } } label: {
                                compactRuleRow(effectiveRule(for: item))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }

            GlassCard {
                GlassSectionHeader(
                    "最近流量",
                    subtitle: logs.isEmpty ? "等待扩展产生拦截记录" : "实时更新 · 点击日志页查看更多",
                    icon: "waveform.path",
                    iconColor: GlassTheme.cyan
                ) {
                    Button("全部") { withAnimation { selectedTab = .logs } }
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(GlassTheme.accent)
                }

                if logs.isEmpty {
                    GlassEmptyState(icon: "antenna.radiowaves.left.and.right", title: "暂无流量记录", message: "打开已配置分流的 App 后切回前台，这里会自动刷新。", color: GlassTheme.cyan)
                } else {
                    VStack(spacing: 10) {
                        ForEach(logs.prefix(3)) { log in
                            logRow(log, compact: true)
                        }
                    }
                }
            }
        }
    }

    private var heroCard: some View {
        let masterBinding = Binding<Bool>(
            get: { config.isEnabled },
            set: { newValue in
                guard newValue != config.isEnabled else { return }
                setMasterEnabled(newValue)
            }
        )

        return GlassCard(cornerRadius: 20, padding: 18) {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    GlassPill(text: statusBadgeText, color: statusColor, icon: "circle.fill")
                    Spacer()
                    Text(AppRouteConstants.versionDisplayString)
                        .font(.caption2.monospaced().weight(.medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                HStack(alignment: .center, spacing: 14) {
                    Image(systemName: statusIcon)
                        .font(.system(size: 28, weight: .regular))
                        .foregroundStyle(statusColor)
                        .frame(width: 48, height: 48)
                        .background(statusColor.opacity(0.10), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                    VStack(alignment: .leading, spacing: 4) {
                        Text("AppRoute 总开关")
                            .font(.headline)
                        Text(masterSubtitleText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(3)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    Spacer(minLength: 8)

                    Toggle("", isOn: masterBinding)
                        .labelsHidden()
                        .tint(GlassTheme.mint)
                        .disabled(isTogglingMaster)
                        .accessibilityLabel("AppRoute 总开关")
                }

                if !config.isEnabled {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "info.circle")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.top, 1)
                        Text(systemOnDemandEnabled
                            ? "当前为待机直连：代理核心已停止，绑定 App 直接上网；系统按需连接保持开启以按需唤醒扩展。如需彻底退出 VPN 改用其他 VPN，请到系统「设置 → VPN」手动断开 AppRoute。"
                            : "当前已关闭分流：系统按需连接未开启，绑定 App 走系统默认网络。")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(10)
                    .background(Color.secondary.opacity(0.10), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                }

                HStack(spacing: 10) {
                    metricTile("已绑定应用", "\(mdmDisplayApps.count)", "app.fill", GlassTheme.accent)
                    metricTile("可用节点", "\(config.nodes.count)", "server.rack", GlassTheme.accent)
                    metricTile("拦截日志", "\(logs.count)", "waveform", GlassTheme.accent)
                }

                if legacyAppProxyProfileDetected {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                            .padding(.top, 1)
                        Text(mdmManagers.isEmpty
                             ? "检测到旧版 App Proxy MDM 配置：当前版本已升级为 Packet Tunnel（50 MB 内存上限）。请到 ManageEngine MDM 将该 Per-App VPN 策略的 Provider Type 改为 Packet Tunnel 并重新下发（无需改 Bundle ID 或重新关联 App）。"
                             : "检测到残留的旧版 App Proxy MDM 配置：建议在 MDM 中移除旧 App Proxy 策略，仅保留 Packet Tunnel 策略以避免冲突。")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                }

                if mdmManagers.isEmpty {
                    Button { activeSheet = .diagnostics } label: {
                        Label("查看环境自检与接入指引", systemImage: "checkmark.shield.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .glassButton(prominent: true, tint: GlassTheme.accent)
                } else if config.isEnabled {
                    HStack(spacing: 10) {
                        Button { testStartTunnel() } label: {
                            Label(vpnStatus == .connected ? "重新连接" : "唤醒扩展", systemImage: "bolt.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .glassButton(prominent: true, tint: GlassTheme.accent)

                        Button { notifyProvider(changedBundleId: "__ping__") } label: {
                            Label("检测内核", systemImage: "waveform.path.ecg")
                                .frame(maxWidth: .infinity)
                        }
                        .glassButton(prominent: false, tint: GlassTheme.accent)
                    }
                } else {
                    Text("打开上方总开关后，分流规则与代理内核才会生效。")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func quickActionTile(_ title: String, _ subtitle: String, _ icon: String, _ color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 12) {
                GlassIconBadge(icon: icon, color: color, size: 40)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text(subtitle)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(14)
            .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    // MARK: - Rules

    private var rulesPage: some View {
        scrollPage {
            pageTitle("应用分流", subtitle: "直接读取描述文件已绑定的 App 配置出站策略") {
                Button { reloadProfileBoundApps() } label: {
                    Label("重新读取", systemImage: "arrow.clockwise")
                        .font(.caption.weight(.semibold))
                }
                .glassButton(tint: GlassTheme.accent)
            }

            if !config.isEnabled {
                GlassCard(padding: 14, tint: .orange) {
                    HStack(spacing: 12) {
                        Image(systemName: "power.circle")
                            .font(.title3)
                            .foregroundStyle(.orange)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("AppRoute 总开关已关闭")
                                .font(.subheadline.weight(.semibold))
                            Text("当前分流规则暂不生效，开启总开关后立即启用。")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 8)
                        Button("开启") { setMasterEnabled(true) }
                            .font(.caption.weight(.semibold))
                            .glassButton(prominent: true, tint: GlassTheme.mint)
                    }
                }
            }

            GlassCard {
                GlassSectionHeader(
                    "小火箭分流规则集",
                    subtitle: ruleSummarySubtitle,
                    icon: "doc.text.magnifyingglass",
                    iconColor: GlassTheme.violet
                ) {
                    Button("管理") { activeSheet = .ruleConfig }
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(GlassTheme.accent)
                }
            }

            GlassCard {
                GlassSectionHeader(
                    "全局默认回退",
                    subtitle: "开关关闭或未配置规则时生效",
                    icon: "arrow.triangle.2.circlepath",
                    iconColor: GlassTheme.accent
                )
                defaultRouteControls
                Text("切换模式或节点后会自动断开该应用的存量连接，新策略秒级生效。")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            rulesListSection
        }
    }

    // MARK: - MDM-driven rules list

    private var profileBoundLowerSet: Set<String> {
        Set(mdmBoundAppIDs.map { $0.lowercased() })
    }

    /// Apps strictly bound in the MDM-delivered VPN profile. No tunnel-observation fallback.
    private var mdmDisplayApps: [ManageEngineAppItem] {
        var result: [ManageEngineAppItem] = []
        var seen = Set<String>()
        for bid in mdmBoundAppIDs {
            let key = bid.lowercased()
            guard !key.isEmpty, !seen.contains(key), !AppRouteStore.isAuxiliaryAppExtension(bid) else { continue }
            seen.insert(key)
            let knownName = matchingRule(for: bid)?.displayName ?? Self.presetName(for: bid) ?? bid
            result.append(ManageEngineAppItem(bundleId: bid, name: knownName, sourceGroup: "profile"))
        }
        return result
    }

    private var visibleMDMDisplayApps: [ManageEngineAppItem] {
        let kw = mdmAppSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return mdmDisplayApps.filter { item in
            let inTunnel = profileBoundLowerSet.contains(item.bundleId.lowercased())
            switch mdmAppFilter {
            case .all: break
            case .inTunnel: if matchingRule(for: item.bundleId) == nil { return false }
            case .notInTunnel: if inTunnel { return false }
            }
            guard !kw.isEmpty else { return true }
            return item.name.lowercased().contains(kw) || item.bundleId.lowercased().contains(kw)
        }
    }

    private var orphanLocalRules: [AppSplitRule] {
        let universe = Set(mdmDisplayApps.map { $0.bundleId.lowercased() })
        return config.rules.filter { !universe.contains($0.bundleId.lowercased()) }
    }

    private func effectiveRule(for item: ManageEngineAppItem) -> AppSplitRule {
        if let existing = matchingRule(for: item.bundleId) {
            return existing
        }
        return AppSplitRule(
            displayName: item.name,
            bundleId: item.bundleId,
            targetNodeId: config.defaultNodeId,
            routeMode: config.defaultRouteMode,
            enabled: true
        )
    }

    private func hasCustomRule(for item: ManageEngineAppItem) -> Bool {
        matchingRule(for: item.bundleId) != nil
    }

    private func mutateMDMAppRule(_ item: ManageEngineAppItem, _ change: (inout AppSplitRule) -> Void) {
        var working = effectiveRule(for: item)
        change(&working)
        config.rules.removeAll { $0.bundleId.caseInsensitiveCompare(item.bundleId) == .orderedSame }
        config.rules.append(working)
        persistAndNotify(changedBundleId: item.bundleId, quiet: true)
    }

    private var rulesListSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            GlassCard {
                VStack(alignment: .leading, spacing: 12) {
                    GlassSectionHeader(
                        "描述文件绑定应用",
                        subtitle: "直接读取本机 VPN 描述文件已绑定的 App，不支持 App 内手动绑定或添加",
                        icon: "building.2.fill",
                        iconColor: GlassTheme.accent
                    ) {
                        Text("\(mdmDisplayApps.count) 个")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                    }

                    if !mdmBoundAppIDs.isEmpty {
                        Text("已精确读取系统 VPN 描述文件绑定的 \(mdmBoundAppIDs.count) 个 App（与系统设置「包含的 App」一致）。App 的分享/通知扩展小进程不会混入列表；MDM 后台改关联后点「重新读取」刷新。")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text(mdmManagers.isEmpty
                            ? "尚未检测到 MDM Per-App VPN 配置。请先通过 MDM 下发并安装 AppRoute 的 Per-App VPN 描述文件。"
                            : "系统已加载 VPN 配置，但未在运行时 appRules 字段中返回可读的应用列表（部分 iOS 版本或 MDM 下发方式会这样）。可点「重新读取」重试，或在「诊断详情」里查看运行时字段扫描结果。")
                            .font(.caption2)
                            .foregroundStyle(mdmManagers.isEmpty ? Color.secondary : Color.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    HStack(spacing: 10) {
                        Button { reloadProfileBoundApps() } label: {
                            Label("重新读取", systemImage: "arrow.clockwise")
                                .font(.caption.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .glassButton(prominent: true, tint: GlassTheme.accent)

                        Button { activeSheet = .diagnostics } label: {
                            Label("诊断详情", systemImage: "stethoscope")
                                .font(.caption.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .glassButton(tint: GlassTheme.accent)
                    }

                    GlassSegmentedControl(
                        options: [
                            .init(value: MDMAppFilter.all, title: "全部 (\(mdmDisplayApps.count))"),
                            .init(value: MDMAppFilter.inTunnel, title: "已配策略")
                        ],
                        selection: $mdmAppFilter
                    )

                    HStack(spacing: 10) {
                        Image(systemName: "magnifyingglass")
                            .foregroundStyle(.secondary)
                        TextField("搜索应用名称或 Bundle ID", text: $mdmAppSearch)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    .padding(10)
                    .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                }
            }

            if visibleMDMDisplayApps.isEmpty {
                GlassCard {
                    GlassEmptyState(
                        icon: "building.2",
                        title: mdmDisplayApps.isEmpty ? "暂未读到已绑定的 App" : "没有匹配的应用",
                        message: mdmDisplayApps.isEmpty ? "点上方「重新读取」刷新系统 VPN 配置；若仍为空，请确认 MDM 已下发 Per-App VPN 描述文件并关联了受管 App。" : "换个关键词或切换上方筛选条件试试。",
                        color: .secondary
                    )
                }
            } else {
                ForEach(visibleMDMDisplayApps) { item in
                    mdmAppRuleCard(item)
                }
            }

            if !orphanLocalRules.isEmpty {
                GlassCard {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            Label("历史本地规则（\(orphanLocalRules.count)）", systemImage: "tray.full")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text("不支持手动绑定")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.orange)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.orange.opacity(0.12), in: Capsule())
                        }

                        Text("这些是你之前填写、但不在上方描述文件绑定列表中的规则。规则数据不会自动删除，仅作只读保留；若该 App 未在描述文件中绑定，规则不会生效。在描述文件中绑定后会自动恢复匹配。")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)

                        ForEach(Array(orphanLocalRules.enumerated()), id: \.element.id) { idx, rule in
                            orphanRuleRow(rule)
                            if idx < orphanLocalRules.count - 1 {
                                Divider().overlay(Color.primary.opacity(0.08))
                            }
                        }
                    }
                }
                .alert("删除此条本地保留规则？", isPresented: $showDeleteRuleAlert, presenting: pendingDeleteRule) { rule in
                    Button("仅删除本地规则", role: .destructive) {
                        config.rules.removeAll { $0.id == rule.id }
                        persistAndNotify(changedBundleId: rule.bundleId, quiet: true)
                        showToast("已删除本地保留规则 \(rule.displayName)（MDM 不受影响）")
                    }
                    Button("取消", role: .cancel) {}
                } message: { rule in
                    Text("只会删除本机保存的 \(rule.displayName) (\(rule.bundleId)) 这条规则记录，不会修改或删除 MDM 的任何配置。")
                }
            }
        }
    }

    private func mdmAppRuleCard(_ item: ManageEngineAppItem) -> some View {
        let effective = effectiveRule(for: item)
        let hasRule = hasCustomRule(for: item)

        let enabledBinding = Binding<Bool>(
            get: { self.matchingRule(for: item.bundleId)?.enabled ?? effective.enabled },
            set: { newValue in
                self.mutateMDMAppRule(item) { $0.enabled = newValue }
            }
        )
        let modeBinding = Binding<RouteMode>(
            get: { self.matchingRule(for: item.bundleId)?.routeMode ?? effective.routeMode },
            set: { newMode in
                if newMode != .direct && self.config.nodes.isEmpty {
                    self.showToast("请先导入或添加至少一个代理节点")
                    return
                }
                self.mutateMDMAppRule(item) { rule in
                    rule.routeMode = newMode
                    if newMode == .direct {
                        rule.targetNodeId = AppRouteConstants.directNodeId
                    } else if rule.targetNodeId == AppRouteConstants.directNodeId, let first = ProxyNode.preferredDefault(from: self.config.nodes) {
                        rule.targetNodeId = first.id
                    }
                }
            }
        )
        let targetNodeBinding = Binding<String>(
            get: { self.matchingRule(for: item.bundleId)?.targetNodeId ?? effective.targetNodeId },
            set: { newValue in
                self.mutateMDMAppRule(item) { rule in
                    rule.targetNodeId = newValue
                    if newValue == AppRouteConstants.directNodeId {
                        rule.routeMode = .direct
                    } else if rule.routeMode == .direct {
                        rule.routeMode = .rule
                    }
                }
            }
        )

        return GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    mdmAppIcon(item, size: 42)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(item.name)
                            .font(.body.weight(.semibold))
                            .foregroundStyle(.primary)
                        Text(item.bundleId)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    Toggle("", isOn: enabledBinding)
                        .labelsHidden()
                        .tint(GlassTheme.accent)
                }

                HStack(spacing: 8) {
                    Text("描述文件已绑定")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(GlassTheme.mint)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(GlassTheme.mint.opacity(0.12), in: Capsule())
                    Text(hasRule ? "独立策略" : "跟随默认回退")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(hasRule ? GlassTheme.accent : Color.secondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background((hasRule ? GlassTheme.accent : Color.secondary).opacity(0.10), in: Capsule())
                    if let ver = item.version, !ver.isEmpty {
                        Spacer()
                        Text("v\(ver)")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                    }
                }

                GlassSegmentedControl(
                    options: [
                        .init(value: RouteMode.direct, title: "直连"),
                        .init(value: RouteMode.rule, title: "规则分流"),
                        .init(value: RouteMode.global, title: "全部代理")
                    ],
                    selection: modeBinding,
                    tint: GlassTheme.accent
                )
                .disabled(!effective.enabled)
                .opacity(effective.enabled ? 1 : 0.45)

                Divider().overlay(Color.primary.opacity(0.08))

                HStack(spacing: 10) {
                    Text(effective.routeMode == .rule ? "代理节点" : "出站节点")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if effective.routeMode == .direct {
                        Text("直连 (DIRECT)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                    } else {
                        nodeMenu(selection: targetNodeBinding, showsProtocol: false, compact: true, includeDirect: false)
                            .disabled(!effective.enabled)
                            .opacity(effective.enabled ? 1 : 0.45)
                    }
                    if hasRule {
                        Button("恢复默认") {
                            self.config.rules.removeAll { $0.bundleId.caseInsensitiveCompare(item.bundleId) == .orderedSame }
                            self.persistAndNotify(changedBundleId: item.bundleId, quiet: true)
                            self.showToast("已恢复 \(item.name) 为默认回退策略")
                        }
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func orphanRuleRow(_ rule: AppSplitRule) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                appBadgeIcon(for: rule.bundleId, size: 36)
                    .opacity(0.7)
                VStack(alignment: .leading, spacing: 2) {
                    Text(rule.displayName)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.primary)
                    Text(rule.bundleId)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                Image(systemName: "lock.fill")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            HStack {
                Text("保留配置：" + ruleRouteSummary(rule))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button(role: .destructive) {
                    pendingDeleteRule = rule
                    showDeleteRuleAlert = true
                } label: {
                    Label("删除保留记录", systemImage: "trash")
                        .font(.caption2)
                }
            }
        }
        .padding(12)
        .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .opacity(0.85)
    }

    @ViewBuilder
    private func mdmAppIcon(_ item: ManageEngineAppItem, size: CGFloat) -> some View {
        if let urlStr = item.iconURL, !urlStr.isEmpty, let url = URL(string: urlStr) {
            AsyncImage(url: url) { phase in
                switch phase {
                case .success(let image):
                    image
                        .resizable()
                        .scaledToFill()
                        .frame(width: size, height: size)
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                default:
                    appBadgeIcon(for: item.bundleId, size: size)
                }
            }
        } else {
            appBadgeIcon(for: item.bundleId, size: size)
        }
    }

    private static func presetName(for bundleId: String) -> String? {
        let map: [String: String] = [
            "com.openai.chat": "ChatGPT",
            "com.anthropic.claude": "Claude",
            "com.google.gemini": "Gemini",
            "ai.x.grokapp": "Grok",
            "com.atebits.tweetie2": "X (Twitter)",
            "com.twitter.twitter": "X (Twitter)",
            "com.reddit.reddit": "Reddit",
            "ph.telegra.telegraph": "Telegram",
            "com.google.ios.youtube": "YouTube",
            "com.apple.mobilesafari": "Safari浏览器",
            "com.apple.webapp": "Web",
            "com.google.chrome.ios": "Chrome",
            "com.google.antigravity": "Antigravity",
            "com.google.one": "Google One"
        ]
        return map[bundleId.lowercased()]
    }

    private func reloadProfileBoundApps() {
        refreshAll()
        showToast("正在重新读取系统 VPN 描述文件绑定…")
    }

    private var defaultRouteControls: some View {
        let modeBinding = Binding<RouteMode>(
            get: { config.defaultRouteMode },
            set: { newMode in
                if newMode != .direct && config.nodes.isEmpty {
                    showToast("请先导入或添加至少一个代理节点")
                    return
                }
                config.defaultRouteMode = newMode
                if newMode == .direct {
                    config.defaultNodeId = AppRouteConstants.directNodeId
                } else if config.defaultNodeId == AppRouteConstants.directNodeId, let first = ProxyNode.preferredDefault(from: config.nodes) {
                    config.defaultNodeId = first.id
                }
                persistAndNotify(changedBundleId: nil)
            }
        )
        let nodeBinding = Binding<String>(
            get: { config.defaultNodeId },
            set: { newValue in
                config.defaultNodeId = newValue
                if newValue == AppRouteConstants.directNodeId {
                    config.defaultRouteMode = .direct
                } else if config.defaultRouteMode == .direct {
                    config.defaultRouteMode = .global
                }
                persistAndNotify(changedBundleId: nil)
            }
        )
        return VStack(alignment: .leading, spacing: 10) {
            GlassSegmentedControl(
                options: [
                    .init(value: RouteMode.direct, title: "直连"),
                    .init(value: RouteMode.rule, title: "规则分流"),
                    .init(value: RouteMode.global, title: "全部代理")
                ],
                selection: modeBinding,
                tint: GlassTheme.accent
            )
            if config.defaultRouteMode != .direct {
                nodeMenu(selection: nodeBinding, showsProtocol: true, includeDirect: false)
            }
        }
    }

    private var ruleSummarySubtitle: String {
        let total = config.ruleDirectCount + config.ruleProxyCount + config.ruleRejectCount
        if total > 0 {
            return "\(config.ruleProfileName) · 直连 \(config.ruleDirectCount) / 代理 \(config.ruleProxyCount) / 拦截 \(config.ruleRejectCount)"
        }
        return "\(config.ruleProfileName) · 点击管理或导入 .conf"
    }

    private func compactRuleRow(_ rule: AppSplitRule) -> some View {
        HStack(spacing: 11) {
            appBadgeIcon(for: rule.bundleId, size: 38)
            VStack(alignment: .leading, spacing: 2) {
                Text(rule.displayName)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)
                Text(ruleRouteSummary(rule))
                    .font(.caption2)
                    .foregroundStyle(rule.enabled ? GlassTheme.accent : Color.secondary)
                    .lineLimit(1)
            }
            Spacer()
            Circle()
                .fill(rule.enabled ? GlassTheme.mint : Color.secondary.opacity(0.4))
                .frame(width: 7, height: 7)
            Image(systemName: "chevron.right")
                .font(.caption2.weight(.bold))
                .foregroundStyle(.tertiary)
        }
        .padding(10)
        .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private func ruleRouteSummary(_ rule: AppSplitRule) -> String {
        if rule.routeMode == .direct || rule.targetNodeId == AppRouteConstants.directNodeId {
            return "直连 (DIRECT)"
        }
        let prefix = rule.routeMode == .rule ? "规则" : "全局"
        return "\(prefix) · \(shortNodeDisplayName(for: rule.targetNodeId))"
    }

    // MARK: - Nodes

    private var nodesPage: some View {
        scrollPage {
            pageTitle("代理节点", subtitle: "按订阅来源分组 · TCP 握手测速与流量统计") {
                Text("\(config.nodes.count) 个")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            GlassCard {
                VStack(spacing: 14) {
                    HStack(spacing: 10) {
                        Image(systemName: "magnifyingglass")
                            .foregroundStyle(.secondary)
                        TextField("搜索名称、协议或服务器", text: $nodeSearch)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        if !nodeSearch.isEmpty {
                            Button { nodeSearch = "" } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .glassField()

                    HStack(spacing: 10) {
                        Button { activeSheet = .importSub } label: {
                            Label("导入订阅", systemImage: "square.and.arrow.down")
                                .frame(maxWidth: .infinity)
                        }
                        .glassButton(prominent: true)

                        Button { runLatencyTests() } label: {
                            HStack(spacing: 6) {
                                if isTestingLatency { ProgressView().controlSize(.small) }
                                Label(isTestingLatency ? "测速中" : "全部测速", systemImage: "speedometer")
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .glassButton(prominent: false, tint: GlassTheme.accent)
                        .disabled(config.nodes.isEmpty || isTestingLatency)
                    }

                    HStack(spacing: 10) {
                        Button { activeSheet = .scanLocal } label: {
                            Label("扫描本机端口", systemImage: "antenna.radiowaves.left.and.right")
                                .font(.caption.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .glassButton(prominent: false, tint: GlassTheme.cyan)

                        Button { activeSheet = .addNode } label: {
                            Label("手动添加节点", systemImage: "plus")
                                .font(.caption.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .glassButton(prominent: false, tint: GlassTheme.accent)
                    }
                }
            }

            SubscriptionHealthSection(
                sources: sourcesForDisplay,
                globalAutoUpdate: config.subscriptionAutoUpdate,
                refreshingIDs: refreshingSubscriptionIDs,
                onToggleGlobalAuto: { enabled in
                    config.subscriptionAutoUpdate = enabled
                    AppRouteStore.shared.saveConfig(config)
                    if enabled { maybeAutoUpdateSubscriptions() }
                },
                onToggleSourceAuto: { source, enabled in
                    if let idx = config.subscriptionSources.firstIndex(where: { $0.id == source.id }) {
                        config.subscriptionSources[idx].autoUpdate = enabled
                        AppRouteStore.shared.saveConfig(config)
                    }
                },
                onRefresh: { source in refreshSubscription(source, manual: true) },
                onRefreshAll: {
                    for source in config.subscriptionSources { refreshSubscription(source, manual: false) }
                    showToast("已开始批量更新全部订阅，异常掉节点会自动保护")
                },
                onEdit: { source in
                    editingSubscription = source
                    activeSheet = .editSub
                },
                onDelete: { source in removeSubscriptionSource(source) },
                onAdd: { activeSheet = .importSub }
            )

            if nodeSourceFilterOptions.count > 2 {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(nodeSourceFilterOptions, id: \.id) { chip in
                            let selected = effectiveNodeSourceFilter == chip.id
                            Button {
                                selectedNodeSourceFilter = chip.id
                            } label: {
                                Text("\(chip.title) (\(chip.count))")
                                    .font(.caption.weight(selected ? .semibold : .regular))
                                    .foregroundStyle(selected ? Color.white : Color.primary)
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 7)
                                    .background(
                                        selected ? GlassTheme.accent : Color(uiColor: .secondarySystemGroupedBackground),
                                        in: Capsule()
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 2)
                }
            }

            if config.nodes.isEmpty {
                GlassCard {
                    GlassEmptyState(icon: "server.rack", title: "节点池为空", message: "导入订阅链接或粘贴批量节点，也可以添加局域网 SOCKS5 / HTTP 代理。", color: GlassTheme.violet)
                }
            } else if filteredNodes.isEmpty {
                GlassCard {
                    GlassEmptyState(icon: "magnifyingglass", title: "没有匹配的节点", message: "换个关键词或切换上方订阅分类筛选试试。")
                }
            } else {
                ForEach(filteredNodes.groupedForDisplay(sources: config.subscriptionSources, searchText: nodeSearch)) { group in
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text(group.title)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text("\(group.nodes.count) 个")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 4)
                        ForEach(group.nodes) { node in
                            nodeCard(node)
                        }
                    }
                }
            }
        }
    }

    private func nodeCard(_ node: ProxyNode) -> some View {
        let isDefault = config.defaultNodeId == node.id
        let nodeTraffic = nodeTrafficBytes(node.id)
        let exitInfo = exitResults[node.id]
        return GlassCard(cornerRadius: 18, padding: 14) {
            HStack(spacing: 12) {
                Image(systemName: protocolIcon(node.protocolType))
                    .font(.body.weight(.medium))
                    .foregroundStyle(.secondary)
                    .frame(width: 36, height: 36)
                    .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 9, style: .continuous))

                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 7) {
                        Text(node.name)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                        if isDefault {
                            GlassPill(text: "默认", color: GlassTheme.accent)
                        }
                    }
                    Text(verbatim: "\(node.host):\(node.port)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        Text(node.protocolType)
                        if let sourceID = node.subscriptionSourceId, let source = config.subscriptionSources.first(where: { $0.id == sourceID }) {
                            Text("· \(source.name)").lineLimit(1)
                        }
                    }
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.secondary)
                    if nodeTraffic > 0 || (exitInfo?.ok == true) {
                        HStack(spacing: 6) {
                            if nodeTraffic > 0 {
                                Image(systemName: "arrow.up.arrow.down")
                                    .font(.system(size: 9))
                                Text(ExitPassportSection.formatBytes(nodeTraffic))
                            }
                            if let exitInfo, exitInfo.ok, !exitInfo.country.isEmpty {
                                Text("· \(exitInfo.country)")
                                    .foregroundStyle(GlassTheme.mint)
                            }
                        }
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    }
                }

                Spacer(minLength: 6)

                VStack(alignment: .trailing, spacing: 8) {
                    if let ms = latencies[node.id] {
                        Text(ms > 0 ? "\(ms) ms" : "超时")
                            .font(.caption.monospacedDigit().weight(.bold))
                            .foregroundStyle(latencyColor(ms))
                    }
                    HStack(spacing: 10) {
                        Button { setDefaultNode(node) } label: {
                            Image(systemName: isDefault ? "star.fill" : "star")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(isDefault ? GlassTheme.accent : Color.secondary)
                                .frame(width: 28, height: 28)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("设为默认回退")

                        Button(role: .destructive) { deleteNode(node) } label: {
                            Image(systemName: "trash")
                                .font(.caption)
                                .foregroundStyle(GlassTheme.coral)
                                .frame(width: 28, height: 28)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("删除节点")
                    }
                }
            }
        }
    }

    private var nodeSourceFilterOptions: [(id: String, title: String, count: Int)] {
        let validIDs = Set(config.subscriptionSources.map(\.id))
        let totalValid = config.nodes.filter {
            if let sid = $0.subscriptionSourceId { return validIDs.contains(sid) }
            return true
        }.count
        var items: [(id: String, title: String, count: Int)] = [
            ("__all__", "全部", totalValid)
        ]
        for source in config.subscriptionSources {
            let c = config.nodes.filter { $0.subscriptionSourceId == source.id }.count
            items.append((source.id, source.name, c))
        }
        let manualCount = config.nodes.filter { $0.subscriptionSourceId == nil }.count
        if manualCount > 0 {
            items.append(("__manual__", "手动 / 本机", manualCount))
        }
        return items
    }

    // MARK: - Logs

    private var logsPage: some View {
        scrollPage {
            pageTitle("实时日志", subtitle: "支持一键导出完整脱敏诊断文件供排查") {
                HStack(spacing: 8) {
                    Button {
                        exportAndShareDiagnosticLogs()
                    } label: {
                        Image(systemName: "square.and.arrow.up")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(GlassTheme.accent)
                            .frame(width: 38, height: 38)
                            .background(Color(uiColor: .secondarySystemGroupedBackground), in: Circle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("导出日志文件")

                    if !logs.isEmpty || !diagnosticEvents.isEmpty {
                        Button(role: .destructive) {
                            AppRouteStore.shared.clearLogs()
                            AppRouteStore.shared.clearDiagnosticEvents()
                            logs = []
                            diagnosticEvents = []
                            showToast("已清空拦截与诊断事件日志")
                        } label: {
                            Image(systemName: "trash")
                                .font(.subheadline.weight(.semibold))
                                .frame(width: 38, height: 38)
                                .background(Color(uiColor: .secondarySystemGroupedBackground), in: Circle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("清空日志")
                    }
                }
            }

            HStack(spacing: 10) {
                metricTile("流量记录", "\(logs.count)", "list.bullet", GlassTheme.accent)
                metricTile("代理转发", "\(proxyLogCount)", "arrow.up.forward.app", GlassTheme.accent)
                metricTile("系统事件", "\(diagnosticEvents.count)", "doc.text.magnifyingglass", GlassTheme.accent)
            }

            HStack(spacing: 10) {
                Button {
                    logs = AppRouteStore.shared.loadLogs()
                    diagnosticEvents = AppRouteStore.shared.loadDiagnosticEvents()
                    extensionHeartbeat = AppRouteStore.shared.loadExtensionHeartbeat()
                    runSelfCheck()
                    showToast("已同步最新日志与心跳")
                } label: {
                    Label("同步最新日志", systemImage: "arrow.triangle.2.circlepath")
                        .font(.caption.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .glassButton(prominent: false, tint: GlassTheme.accent)

                Button {
                    exportAndShareDiagnosticLogs()
                } label: {
                    Label("导出日志文件", systemImage: "square.and.arrow.up")
                        .font(.caption.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .glassButton(prominent: true, tint: GlassTheme.accent)
            }

            GlassSegmentedControl(
                options: [
                    .init(value: LogFilter.all, title: "全部"),
                    .init(value: LogFilter.proxy, title: "代理"),
                    .init(value: LogFilter.direct, title: "直连/系统"),
                    .init(value: LogFilter.events, title: "诊断事件")
                ],
                selection: $logFilter,
                tint: GlassTheme.accent
            )

            if logFilter == .events {
                if diagnosticEvents.isEmpty {
                    GlassCard {
                        GlassEmptyState(
                            icon: "doc.text.magnifyingglass",
                            title: "暂无关键诊断事件",
                            message: "订阅拉取、核心启动原因、内存监控与网络异常会自动记录在这里，并包含在导出的日志文件中。",
                            color: GlassTheme.accent
                        )
                    }
                } else {
                    ForEach(diagnosticEvents.prefix(120)) { ev in
                        GlassCard(padding: 14) {
                            diagnosticEventRow(ev)
                        }
                    }
                }
            } else if filteredLogs.isEmpty {
                GlassCard {
                    GlassEmptyState(
                        icon: "waveform.path.ecg.rectangle",
                        title: logs.isEmpty ? "暂无拦截记录" : "当前筛选下暂无记录",
                        message: logs.isEmpty ? "确认 MDM 与 Per-App VPN 配置后，打开被分流的 App 再切回前台。" : "切换到「全部」或「诊断事件」查看其他记录。",
                        color: GlassTheme.cyan
                    )
                }
            } else {
                ForEach(filteredLogs) { log in
                    GlassCard(padding: 15) {
                        logRow(log)
                    }
                }
            }
        }
    }

    private func diagnosticEventRow(_ ev: DiagnosticEvent) -> some View {
        let levelColor: Color = {
            switch ev.level.uppercased() {
            case "ERROR": return GlassTheme.coral
            case "WARN": return .orange
            default: return GlassTheme.accent
            }
        }()
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                GlassPill(text: "\(ev.source) · \(ev.category)", color: levelColor)
                Spacer()
                Text(Self.timeFormatter.string(from: ev.timestamp))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.tertiary)
            }
            Text(ev.message)
                .font(.caption)
                .foregroundStyle(ev.level == "ERROR" ? GlassTheme.coral : .primary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func logRow(_ log: FlowLogEntry, compact: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: compact ? 5 : 9) {
            HStack(spacing: 8) {
                Text(log.bundleId)
                    .font(.caption.weight(.semibold).monospaced())
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Spacer(minLength: 6)
                GlassPill(text: log.routedVia, color: logBadgeColor(log.routedVia))
            }
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(log.destination)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(compact ? 1 : 2)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 4)
                if !compact {
                    let isFailure = log.status.contains("未连通") || log.status.contains("异常断连") || log.status.contains("失败") || log.status.contains("无回包")
                    Text(log.status)
                        .font(.caption2.weight(isFailure ? .semibold : .medium))
                        .foregroundStyle(isFailure ? GlassTheme.coral : .secondary)
                        .multilineTextAlignment(.trailing)
                }
                Text(Self.timeFormatter.string(from: log.timestamp))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(compact ? 10 : 0)
        .background(compact ? Color(uiColor: .secondarySystemFill) : Color.clear, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    // MARK: - Diagnostics Sheet

    private var diagnosticsSheet: some View {
        NavigationStack {
            ZStack {
                Color(uiColor: .systemGroupedBackground)
                    .ignoresSafeArea()
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 18) {
                        GlassSheetHeader(
                            icon: hasDiagnosticAlert ? "exclamationmark.shield.fill" : "checkmark.shield.fill",
                            title: "环境与签名自检",
                            message: "检查扩展保留、App Group 共享、MDM 描述文件与最近断开原因。",
                            tint: hasDiagnosticAlert ? .orange : GlassTheme.mint
                        )

                        GlassCard {
                            VStack(spacing: 14) {
                                diagnosticRow(label: "主程序版本", value: AppRouteConstants.versionDisplayString, isMono: true)
                                if !AppRouteConstants.buildTime.isEmpty {
                                    diagnosticRow(label: "构建时间 (UTC+8)", value: AppRouteConstants.buildTime, isMono: true)
                                }
                                diagnosticRow(label: "内嵌扩展包版本", value: AppRouteConstants.embeddedExtensionVersionDisplayString, isMono: true)
                                if let hb = extensionHeartbeat {
                                    let verMismatch = hb.version != AppRouteConstants.embeddedExtensionVersionDisplayString
                                    diagnosticRow(
                                        label: "扩展运行进程",
                                        value: "PID \(hb.pid) · \(hb.version)",
                                        isMono: true,
                                        isAlert: verMismatch
                                    )
                                    diagnosticRow(
                                        label: "扩展内存水位",
                                        value: "驻留 \(AppRouteConstants.formatMegabytes(hb.footprintBytes)) / 峰值 \(AppRouteConstants.formatMegabytes(hb.peakFootprintBytes)) / 余 \(AppRouteConstants.formatMegabytes(hb.availableBytes))"
                                    )
                                    diagnosticRow(
                                        label: "核心启动次数",
                                        value: "\(hb.coreStartCount) 次 (\(hb.lastReloadReason))"
                                    )
                                    if verMismatch {
                                        Text("检测到系统后台仍运行着覆盖安装前的旧版扩展进程（iOS 升级覆盖 IPA 时可能不自动重启常驻 VPN 扩展）。请前往系统「设置 → VPN」手动关开一次 AppRoute 或重启手机，让新版本扩展生效。")
                                            .font(.caption2)
                                            .foregroundStyle(.orange)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                                diagnosticRow(label: "AppRoute 总开关", value: config.isEnabled ? "已开启 ✅" : "已关闭")
                                diagnosticRow(label: "系统按需连接 (On-Demand)", value: systemOnDemandEnabled ? "已开启" : "已关闭")
                                diagnosticRow(label: "内嵌扩展 (.appex)", value: appexPresent ? "已保留 ✅" : "缺失 ❌", isAlert: !appexPresent)
                                diagnosticRow(label: "App Group 共享", value: appGroupOK ? "正常 ✅" : "失败 ❌", isAlert: !appGroupOK)
                                diagnosticRow(label: "最近配置写入", value: configWriteErrorText == "无" ? "正常 ✅" : configWriteErrorText, isAlert: configWriteErrorText != "无")
                                diagnosticRow(label: "当前 App Group", value: AppRouteConstants.appGroupId, isMono: true)
                                diagnosticRow(label: "主 Bundle ID", value: Bundle.main.bundleIdentifier ?? "-", isMono: true)
                                diagnosticRow(label: "扩展 Bundle ID", value: appexBundleId, isMono: true)
                                diagnosticRow(label: "MDM Provider ID", value: mdmProviderId, isMono: true)
                                diagnosticRow(
                                    label: "MDM 隧道类型",
                                    value: !mdmManagers.isEmpty
                                        ? "Packet Tunnel (50 MB 预算) ✅"
                                        : (legacyAppProxyProfileDetected ? "旧版 App Proxy（需迁移为 Packet Tunnel）⚠️" : "待下发 Packet Tunnel"),
                                    isAlert: legacyAppProxyProfileDetected
                                )
                                diagnosticRow(label: "签名 App ID", value: appexProvisionAppId, isMono: true)
                                diagnosticRow(label: "最近断开 / 报错", value: lastDisconnectErrorText, isAlert: lastDisconnectErrorText != "无")
                                if legacyAppProxyProfileDetected {
                                    Text("检测到手机上仍装有旧版 App Proxy 类型的 MDM 描述文件。请登录 ManageEngine MDM，编辑现有 Per-App VPN 策略，将 Provider Type 从 App Proxy 切换为 Packet Tunnel 后保存并重新下发即可（Bundle ID、App Group 与已关联 App 全部无需改动）。")
                                        .font(.caption2)
                                        .foregroundStyle(.orange)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                if !appGroupOK {
                                    Text("App Group 容器不可写：重签时主 App / 扩展二进制 Entitlements 里的 App Group 必须与描述文件一致，且该 Group 已在开发者后台绑定到 App ID。否则修改规则无法保存并同步给扩展。候选组：\(AppRouteConstants.appGroupCandidatesForDiagnostics().joined(separator: ", "))")
                                        .font(.caption2)
                                        .foregroundStyle(.orange)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }

                        mdmBoundAppsCard

                        GlassCard {
                            VStack(spacing: 14) {
                                Toggle(isOn: $config.rejectQUIC443) {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text("拦截 UDP 443")
                                            .font(.subheadline.weight(.semibold))
                                        Text("使 QUIC 回退 TCP，避免部分 App 绕过代理")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .tint(GlassTheme.accent)
                                .onChange(of: config.rejectQUIC443) { _, _ in persistAndNotify(changedBundleId: nil) }

                                Divider().overlay(Color.primary.opacity(0.08))

                                Button {
                                    activeSheet = nil
                                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { activeSheet = .scanLocal }
                                } label: {
                                    Label("扫描本机全端口 (1~65535)", systemImage: "antenna.radiowaves.left.and.right")
                                        .frame(maxWidth: .infinity)
                                }
                                .glassButton(prominent: false, tint: GlassTheme.cyan)

                                Button {
                                    exportAndShareDiagnosticLogs(fromDiagnosticsSheet: true)
                                } label: {
                                    Label("导出完整诊断日志文件", systemImage: "square.and.arrow.up")
                                        .frame(maxWidth: .infinity)
                                }
                                .glassButton(prominent: true, tint: GlassTheme.accent)

                                Button {
                                    refreshAll()
                                    showToast("诊断状态已重新检测")
                                } label: {
                                    Label("重新运行自检", systemImage: "arrow.clockwise")
                                        .frame(maxWidth: .infinity)
                                }
                                .glassButton(prominent: false, tint: GlassTheme.accent)

                                Divider().overlay(Color.primary.opacity(0.08))

                                Button(role: .destructive) {
                                    showClearLocalDataAlert = true
                                } label: {
                                    Label("清空本地配置与缓存", systemImage: "trash.fill")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(.red)
                                        .frame(maxWidth: .infinity)
                                }
                                .glassButton(prominent: false, tint: .red)
                                Text("用于彻底清掉共享容器里残留的旧订阅、节点与规则记录（删除 App 不会自动清除 App Group 目录）。不会改动 MDM 描述文件与系统绑定。")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    .padding(20)
                    .padding(.bottom, 28)
                }
            }
            .navigationTitle("诊断与高级设置")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                refreshAll()
            }
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    GlassCloseButton { activeSheet = nil }
                }
            }
        }
        .presentationDragIndicator(.visible)
        .alert("清空本地所有配置与缓存？", isPresented: $showClearLocalDataAlert) {
            Button("取消", role: .cancel) {}
            Button("确认清空并恢复默认", role: .destructive) {
                clearAllLocalDataConfirmed()
            }
        } message: {
            Text("将删除共享容器中的订阅、节点、分流覆盖、日志与流量统计，并让隧道进入待机直连。MDM 下发的 VPN 描述文件和绑定 App 不会被删除。")
        }
    }

    private func clearAllLocalDataConfirmed() {
        if let session = mdmManagers.first?.connection as? NETunnelProviderSession,
           mdmManagers.first?.connection.status == .connected {
            try? session.sendProviderMessage(Data("__master_off__".utf8)) { _ in }
        }
        let ok = AppRouteStore.shared.clearAllLocalData()
        config = AppRouteStore.shared.loadConfig()
        logs = []
        diagnosticEvents = []
        extensionHeartbeat = nil
        trafficUsage = []
        configWriteErrorText = AppRouteStore.shared.lastConfigWriteError() ?? "无"
        appGroupOK = AppRouteStore.shared.isAppGroupAccessible()
        refreshAll()
        showToast(ok ? "已清空本地数据，恢复出厂默认状态" : "已清理文件，但写入默认配置失败，请检查 App Group")
    }

    private func diagnosticRow(label: String, value: String, isMono: Bool = false, isAlert: Bool = false) -> some View {
        HStack(alignment: .top, spacing: 14) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer(minLength: 12)
            Text(value)
                .font(isMono ? .caption2.monospaced() : .caption.weight(.medium))
                .foregroundStyle(isAlert ? GlassTheme.coral : Color.primary)
                .multilineTextAlignment(.trailing)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: - Menus & Formatting

    private func nodeMenu(selection: Binding<String>, showsProtocol: Bool, compact: Bool = false, includeDirect: Bool = true) -> some View {
        let groups = config.nodes.groupedForDisplay(sources: config.subscriptionSources, searchText: "")
        return Menu {
            if includeDirect {
                Button { selection.wrappedValue = AppRouteConstants.directNodeId } label: {
                    HStack {
                        Label("直连 (DIRECT)", systemImage: "network")
                        if selection.wrappedValue == AppRouteConstants.directNodeId {
                            Image(systemName: "checkmark")
                        }
                    }
                }
            }
            if groups.count > 1 {
                ForEach(groups) { group in
                    Section(group.title) {
                        ForEach(group.nodes) { node in
                            Button { selection.wrappedValue = node.id } label: {
                                HStack {
                                    Text(showsProtocol ? "\(node.name) [\(node.protocolType)]" : node.name)
                                    if selection.wrappedValue == node.id {
                                        Image(systemName: "checkmark")
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                ForEach(groups.first?.nodes ?? config.nodes) { node in
                    Button { selection.wrappedValue = node.id } label: {
                        HStack {
                            Text(showsProtocol ? "\(node.name) [\(node.protocolType)]" : node.name)
                            if selection.wrappedValue == node.id {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
            }
        } label: {
            HStack(spacing: 8) {
                Circle()
                    .fill(selection.wrappedValue == AppRouteConstants.directNodeId ? Color.secondary : GlassTheme.accent)
                    .frame(width: 7, height: 7)
                Text(compact ? shortNodeDisplayName(for: selection.wrappedValue) : nodeDisplayName(for: selection.wrappedValue))
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                Image(systemName: "chevron.up.chevron.down")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, compact ? 11 : 14)
            .padding(.vertical, compact ? 8 : 11)
            .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private func metricTile(_ title: String, _ value: String, _ icon: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.secondary)
                Text(title)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Text(value)
                .font(.title3.bold().monospacedDigit())
                .foregroundStyle(.primary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
            .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func nodeDisplayName(for id: String) -> String {
        if id == AppRouteConstants.directNodeId { return "直连 (DIRECT)" }
        guard let node = config.nodes.first(where: { $0.id == id }) else { return id }
        return "\(node.name) [\(node.protocolType)]"
    }

    private func shortNodeDisplayName(for id: String) -> String {
        if id == AppRouteConstants.directNodeId { return "DIRECT" }
        return config.nodes.first(where: { $0.id == id })?.name ?? id
    }

    private func isProxyRoute(_ route: String) -> Bool {
        let upper = route.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if upper.isEmpty || upper == "DIRECT" || upper == "DIRECT-ONLY" || upper.hasPrefix("DIRECT ") || upper.hasPrefix("DIRECT(") {
            return false
        }
        if upper == "PING" || upper == "RELOAD" || upper == "SING-BOX" || upper == "STOP" || upper == "ERROR" || upper == "STANDBY" {
            return false
        }
        return true
    }

    private func latencyColor(_ ms: Int) -> Color {
        if ms <= 0 { return GlassTheme.coral }
        if ms < 180 { return GlassTheme.mint }
        if ms < 400 { return .orange }
        return GlassTheme.coral
    }

    private var hasDiagnosticAlert: Bool {
        let verMismatch: Bool = {
            guard let hb = extensionHeartbeat else { return false }
            return hb.version != AppRouteConstants.embeddedExtensionVersionDisplayString
        }()
        return !appexPresent || !appGroupOK || lastDisconnectErrorText != "无" || verMismatch || legacyAppProxyProfileDetected
    }

    private var masterSubtitleText: String {
        if !config.isEnabled {
            if mdmManagers.isEmpty {
                return "已关闭 · 待安装 MDM 描述文件"
            }
            if vpnStatus == .connected {
                return "已关闭 · 待机直连中（绑定 App 直接上网）"
            }
            return systemOnDemandEnabled ? "已关闭 · 待机直连（按需唤醒扩展）" : "已关闭 · 应用走系统默认网络"
        }
        return managerStatusText
    }

    private var statusBadgeText: String {
        if mdmManagers.isEmpty {
            return "待配置 MDM"
        }
        if !config.isEnabled {
            return "已关闭"
        }
        switch vpnStatus {
        case .connected: return "运行中"
        case .connecting, .reasserting: return "连接中"
        case .disconnecting: return "停止中"
        case .disconnected: return systemOnDemandEnabled ? "按需待机" : "已开启"
        default: return "未就绪"
        }
    }

    private var statusColor: Color {
        if mdmManagers.isEmpty {
            return .orange
        }
        if !config.isEnabled {
            return .secondary
        }
        switch vpnStatus {
        case .connected: return GlassTheme.mint
        case .connecting, .reasserting, .disconnecting: return .orange
        case .disconnected: return GlassTheme.accent
        default: return .gray
        }
    }

    private var statusIcon: String {
        if mdmManagers.isEmpty {
            return "exclamationmark.shield"
        }
        if !config.isEnabled {
            return "power.circle"
        }
        switch vpnStatus {
        case .connected: return "shield.lefthalf.filled.badge.checkmark"
        case .connecting, .reasserting, .disconnecting: return "arrow.triangle.2.circlepath"
        case .disconnected: return "bolt.shield.fill"
        default: return "shield"
        }
    }

    private func appBadgeIcon(for bundleId: String, size: CGFloat = 44) -> some View {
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
            return ("app.fill", GlassTheme.accent)
        }()
        return GlassIconBadge(icon: icon, color: color, size: size)
    }

    private func protocolIcon(_ proto: String) -> String {
        switch proto.uppercased() {
        case "SOCKS5": return "network"
        case "HTTP": return "globe"
        case "VLESS", "VMESS": return "bolt.horizontal.circle.fill"
        case "TROJAN": return "lock.shield.fill"
        default: return "server.rack"
        }
    }

    private func logBadgeColor(_ route: String) -> Color {
        let upper = route.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if upper.contains("ERROR") || upper == "WARN" { return GlassTheme.coral }
        if upper == "DIRECT" || upper == "DIRECT-ONLY" || upper.hasPrefix("DIRECT ") || upper.hasPrefix("DIRECT(") || upper == "STOP" || upper == "STANDBY" {
            return .secondary
        }
        if upper == "PING" || upper == "RELOAD" || upper == "SING-BOX" { return GlassTheme.mint }
        return GlassTheme.accent
    }

    private static let timeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        return df
    }()

    // MARK: - Actions

    private func refreshAll() {
        AppRouteStore.shared.ensureRuntimeArtifactsSynced()
        var loaded = AppRouteStore.shared.loadConfig()
        let cleanup = loaded.cleanupLegacyAndDuplicateNodes()
        if cleanup.removedCount > 0 {
            AppRouteStore.shared.saveConfig(loaded)
            AppRouteStore.shared.appendDiagnosticEvent(
                level: "INFO",
                category: "CONFIG",
                message: "已自动清理历史导入/重复节点 \(cleanup.removedCount) 个，平滑迁移规则引用 \(cleanup.remappedCount) 处，当前有效节点 \(loaded.nodes.count) 个"
            )
            DispatchQueue.main.async {
                if self.vpnStatus == .connected {
                    self.notifyProvider(changedBundleId: "", quiet: true)
                }
                self.showToast("已自动清理 \(cleanup.removedCount) 个重复历史节点")
            }
        }
        config = loaded
        logs = AppRouteStore.shared.loadLogs()
        diagnosticEvents = AppRouteStore.shared.loadDiagnosticEvents()
        extensionHeartbeat = AppRouteStore.shared.loadExtensionHeartbeat()
        trafficUsage = AppRouteStore.shared.loadTrafficUsage()
        if !didLogAppLaunch {
            didLogAppLaunch = true
            AppRouteStore.shared.appendDiagnosticEvent(
                level: "INFO",
                category: "LIFECYCLE",
                message: "主程序启动: \(AppRouteConstants.versionDisplayString), 扩展包=\(AppRouteConstants.embeddedExtensionVersionDisplayString), 订阅数=\(loaded.subscriptionSources.count), 节点数=\(loaded.nodes.count)"
            )
        }
        ensureDefaultRulesInitialized()
        runSelfCheck()
        maybeAutoUpdateSubscriptions()
    }

    private func ensureDefaultRulesInitialized() {
        // Bump when builtin default_shadowrocket.conf changes so existing installs on the
        // builtin profile automatically pick up fixes without touching custom rules.
        let builtinRevisionKey = "approute.builtinRulesRevision"
        let builtinRevision = 3
        let hasCompiled = AppRouteStore.shared.hasCompiledRulesFile()
        let currentCfg = AppRouteStore.shared.loadConfig()
        let isBuiltinProfile = currentCfg.ruleSourceURL == nil &&
            (currentCfg.ruleProfileName.isEmpty || currentCfg.ruleProfileName == "内置白名单 (sr_top500_whitelist)")
        let needsBuiltinUpgrade = isBuiltinProfile &&
            UserDefaults.standard.integer(forKey: builtinRevisionKey) < builtinRevision

        guard !hasCompiled || needsBuiltinUpgrade else { return }
        DispatchQueue.global(qos: .utility).async {
            var err: NSError?
            let compiled = ApproutecoreParseShadowrocketConf("", false, &err)
            guard err == nil,
                  let data = compiled.data(using: .utf8),
                  let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let stats = obj["stats"] as? [String: Any] else { return }
            let direct = stats["directCount"] as? Int ?? 0
            let proxy = stats["proxyCount"] as? Int ?? 0
            let reject = stats["rejectCount"] as? Int ?? 0
            let geoCN = stats["hasGeoIPCN"] as? Bool ?? true
            AppRouteStore.shared.saveCompiledRulesJSON(compiled)
            UserDefaults.standard.set(builtinRevision, forKey: builtinRevisionKey)
            DispatchQueue.main.async {
                config.ruleDirectCount = direct
                config.ruleProxyCount = proxy
                config.ruleRejectCount = reject
                config.ruleHasGeoIPCN = geoCN
                config.ruleUpdatedAt = Date()
                persistAndNotify(changedBundleId: nil, quiet: true)
            }
        }
    }

    private func deleteRule(_ rule: AppSplitRule) {
        config.rules.removeAll { $0.id == rule.id }
        persistAndNotify(changedBundleId: rule.bundleId, quiet: true)
        showToast("已移除 \(rule.displayName)")
    }

    private func deleteNode(_ node: ProxyNode) {
        config.nodes.removeAll { $0.id == node.id }
        sanitizeNodeReferences()
        persistAndNotify(changedBundleId: nil, quiet: true)
        showToast("已删除节点 \(node.name)")
    }

    private func sanitizeNodeReferences() {
        let validIds = Set(config.nodes.map(\.id))
        if config.defaultNodeId != AppRouteConstants.directNodeId && !validIds.contains(config.defaultNodeId) {
            config.defaultNodeId = AppRouteConstants.directNodeId
            config.defaultRouteMode = .direct
        }
        for i in config.rules.indices {
            let tid = config.rules[i].targetNodeId
            if tid != AppRouteConstants.directNodeId && !validIds.contains(tid) {
                config.rules[i].targetNodeId = AppRouteConstants.directNodeId
                config.rules[i].routeMode = .direct
            }
        }
    }

    private func setDefaultNode(_ node: ProxyNode) {
        config.defaultNodeId = node.id
        if config.defaultRouteMode == .direct {
            config.defaultRouteMode = .global
        }
        persistAndNotify(changedBundleId: nil, quiet: true)
        showToast("默认回退已设为 \(node.name)")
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

        appGroupOK = AppRouteStore.shared.isAppGroupAccessible()
        configWriteErrorText = AppRouteStore.shared.lastConfigWriteError() ?? "无"

        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            NEAppProxyProviderManager.loadAllFromPreferences { legacyManagers, _ in
                DispatchQueue.main.async {
                    let hasLegacyFromProxyAPI = !(legacyManagers ?? []).isEmpty
                    if let error {
                        managerStatusText = "加载错误: \(error.localizedDescription)"
                        mdmManagers = []
                        legacyAppProxyProfileDetected = hasLegacyFromProxyAPI
                        mdmBoundAppIDs = []
                        mdmBoundSafariDomains = []
                        mdmManagerDebugInfo = ""
                        vpnStatus = .invalid
                        return
                    }
                    let rawList = managers ?? []
                    let hasLegacyInTunnelList = rawList.contains { $0 is NEAppProxyProviderManager }
                    let list = rawList.filter { !($0 is NEAppProxyProviderManager) }
                    legacyAppProxyProfileDetected = hasLegacyFromProxyAPI || hasLegacyInTunnelList
                    mdmManagers = list
                    mdmManagerDebugInfo = list.isEmpty ? "" : (list.map { String(describing: $0) }.joined(separator: "\n\n") + "\n\n--- 运行时字段扫描 ---\n" + AppRouteRuntimeDiagnostics(list))
                    mdmBoundAppIDs = AppRouteExtractVPNBoundIdentifiers(list)
                    var safariDomains: [String] = []
                    for domain in AppRouteExtractVPNSafariDomains(list) where !domain.isEmpty {
                        if !safariDomains.contains(domain) { safariDomains.append(domain) }
                    }
                    mdmBoundSafariDomains = safariDomains
                    if list.isEmpty {
                        managerStatusText = legacyAppProxyProfileDetected
                            ? "检测到旧版 App Proxy 配置（请改为 Packet Tunnel）"
                            : "权限正常 ✅（待安装 MDM 描述文件）"
                        mdmProviderId = "-"
                        vpnStatus = .disconnected
                        systemOnDemandEnabled = false
                    } else {
                        vpnStatus = list.first?.connection.status ?? .disconnected
                        systemOnDemandEnabled = list.first?.isOnDemandEnabled ?? false
                        updateManagerStatusSummary()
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
    }

    private func matchingRule(for bundleId: String) -> AppSplitRule? {
        config.rules.first { $0.bundleId.caseInsensitiveCompare(bundleId) == .orderedSame }
    }

    @ViewBuilder
    private var mdmBoundAppsCard: some View {
        let boundLower = Set(mdmBoundAppIDs.map { $0.lowercased() })
        let unboundRules = mdmBoundAppIDs.isEmpty ? [] : config.rules.filter {
            $0.enabled && !boundLower.contains($0.bundleId.lowercased())
        }

        GlassCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Label("MDM 绑定应用对照", systemImage: "square.stack.3d.up.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(GlassTheme.accent)
                    Spacer()
                    Text(mdmManagers.isEmpty ? "无 MDM 配置" : "\(mdmBoundAppIDs.count) 个已绑定")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                }

                Text("对比系统 VPN 里显示的已绑定应用与本 App 的分流规则，检查哪些 App 会被系统送进隧道。")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                if legacyAppProxyProfileDetected {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                            .padding(.top, 1)
                        Text(mdmManagers.isEmpty
                             ? "检测到旧版 App Proxy MDM 配置：当前版本已升级为 Packet Tunnel（50 MB 内存上限）。请到 ManageEngine MDM 将该 Per-App VPN 策略的 Provider Type 改为 Packet Tunnel 并重新下发（无需改 Bundle ID 或重新关联 App）。"
                             : "检测到残留的旧版 App Proxy MDM 配置：建议在 MDM 中移除旧 App Proxy 策略，仅保留 Packet Tunnel 策略以避免冲突。")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                }

                if mdmManagers.isEmpty {
                    Text("尚未检测到 MDM Per-App VPN 描述文件，安装并下发后会在这里列出已绑定 App。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if mdmBoundAppIDs.isEmpty {
                    Text("系统未在 appRules 中返回可读的绑定 App 列表（部分 MDM/iOS 版本将关联信息保存在非公开字段）。可结合下方「近期进入扩展的 App」判断绑定是否生效。")
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    VStack(spacing: 0) {
                        ForEach(Array(mdmBoundAppIDs.enumerated()), id: \.element) { idx, bid in
                            HStack(alignment: .top, spacing: 10) {
                                Image(systemName: matchingRule(for: bid)?.enabled == true ? "checkmark.circle.fill" : "info.circle.fill")
                                    .font(.subheadline)
                                    .foregroundStyle(matchingRule(for: bid)?.enabled == true ? GlassTheme.mint : Color.secondary)
                                    .padding(.top, 2)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(matchingRule(for: bid)?.displayName ?? bid)
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(.primary)
                                    Text(bid)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                Spacer(minLength: 8)
                                if let rule = matchingRule(for: bid) {
                                    VStack(alignment: .trailing, spacing: 2) {
                                        Text(rule.enabled ? ruleRouteSummary(rule) : "分流规则已停用")
                                            .font(.caption2.weight(.medium))
                                            .foregroundStyle(rule.enabled ? Color.primary : GlassTheme.coral)
                                        Text(rule.enabled ? "已绑定 · 已配策略" : "已绑定 · 规则停用")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                } else {
                                    VStack(alignment: .trailing, spacing: 2) {
                                        Text("默认回退策略")
                                            .font(.caption2.weight(.medium))
                                        Text("已绑定 · 未单独配置")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                            .padding(.vertical, 8)
                            if idx < mdmBoundAppIDs.count - 1 {
                                Divider().overlay(Color.primary.opacity(0.06))
                            }
                        }
                    }
                }

                if !unboundRules.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("App 已配规则、但未出现在上方 MDM 绑定列表（这些 App 可能不会进隧道）：")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(GlassTheme.coral)
                            .fixedSize(horizontal: false, vertical: true)
                        ForEach(unboundRules) { rule in
                            Text("• \(rule.displayName) (\(rule.bundleId))")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(GlassTheme.coral.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                }

                if !mdmBoundSafariDomains.isEmpty {
                    Divider().overlay(Color.primary.opacity(0.08))
                    diagnosticRow(
                        label: "Safari 域名规则 (\(mdmBoundSafariDomains.count))",
                        value: mdmBoundSafariDomains.joined(separator: ", ")
                    )
                }

                if !mdmManagerDebugInfo.isEmpty {
                    DisclosureGroup("原始管理器信息（排查用，长按可复制）") {
                        Text(mdmManagerDebugInfo)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.top, 6)
                    }
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func updateManagerStatusSummary() {
        guard !mdmManagers.isEmpty else { return }
        let states = mdmManagers.map { "\($0.localizedDescription ?? "Per-App"): \(statusName($0.connection.status))" }
        managerStatusText = states.joined(separator: " | ")
    }

    private func setMasterEnabled(_ enabled: Bool) {
        guard !isTogglingMaster else { return }
        isTogglingMaster = true
        config.isEnabled = enabled
        let masterSaved = AppRouteStore.shared.saveConfig(config)
        configWriteErrorText = AppRouteStore.shared.lastConfigWriteError() ?? "无"
        appGroupOK = AppRouteStore.shared.isAppGroupAccessible()

        guard let manager = mdmManagers.first else {
            isTogglingMaster = false
            showToast(enabled ? "总开关已开启（待安装 MDM 描述文件后生效）" : "总开关已关闭")
            return
        }

        if enabled {
            manager.loadFromPreferences { loadErr in
                DispatchQueue.main.async {
                    if loadErr == nil {
                        systemOnDemandEnabled = manager.isOnDemandEnabled
                    }
                    let startTunnel: () -> Void = {
                        if manager.connection.status == .connected {
                            notifyProvider(changedBundleId: "__master_on__", quiet: false)
                            isTogglingMaster = false
                            return
                        }
                        do {
                            try manager.connection.startVPNTunnel()
                            showToast("总开关已开启，正在启动分流引擎…")
                        } catch {
                            let ns = error as NSError
                            lastDisconnectErrorText = "[\(ns.domain):\(ns.code)] \(ns.localizedDescription)"
                            showToast("启动失败: \(error.localizedDescription)")
                        }
                        isTogglingMaster = false
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
                            refreshAll()
                        }
                    }

                    if !manager.isEnabled || !manager.isOnDemandEnabled {
                        manager.isEnabled = true
                        manager.isOnDemandEnabled = true
                        manager.saveToPreferences { saveErr in
                            manager.loadFromPreferences { _ in
                                DispatchQueue.main.async {
                                    systemOnDemandEnabled = (saveErr == nil) ? true : manager.isOnDemandEnabled
                                    startTunnel()
                                }
                            }
                        }
                    } else {
                        startTunnel()
                    }
                }
            }
        } else {
            // Standby direct mode: keep VPN tunnel & system On-Demand untouched so iOS never
            // strands matched apps between an MDM-locked VPN config and a stopped tunnel.
            manager.loadFromPreferences { _ in
                DispatchQueue.main.async {
                    systemOnDemandEnabled = manager.isOnDemandEnabled
                    if manager.connection.status == .connected,
                       let session = manager.connection as? NETunnelProviderSession {
                        try? session.sendProviderMessage(Data("__master_off__".utf8)) { _ in }
                    }
                    if masterSaved {
                        showToast("总开关已关闭，已进入待机直连（绑定 App 直接上网）")
                    } else {
                        showToast("已通知扩展进入直连待机，但共享存储写入失败，请检查 App Group")
                    }
                    isTogglingMaster = false
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
                        refreshAll()
                    }
                }
            }
        }
    }

    private func testStartTunnel() {
        guard config.isEnabled else {
            showToast("请先打开 AppRoute 总开关")
            return
        }
        guard let manager = mdmManagers.first else { return }
        if manager.connection.status == .connected {
            notifyProvider(changedBundleId: "__master_on__", quiet: false)
            return
        }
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

    private func persistAndNotify(changedBundleId: String?, quiet: Bool = false) {
        let saved = AppRouteStore.shared.saveConfig(config)
        configWriteErrorText = AppRouteStore.shared.lastConfigWriteError() ?? "无"
        guard saved else {
            if !quiet { showToast("配置保存失败：\(configWriteErrorText)") }
            return
        }
        if !config.isEnabled && vpnStatus != .connected {
            if !quiet { showToast("配置已保存（开启总开关后生效）") }
            return
        }
        notifyProvider(changedBundleId: changedBundleId ?? "", quiet: quiet)
    }

    private func notifyProvider(changedBundleId: String, quiet: Bool = false) {
        guard let manager = mdmManagers.first,
              let session = manager.connection as? NETunnelProviderSession else {
            if !quiet { showToast("配置已保存到本地") }
            return
        }
        let payload = Data(changedBundleId.utf8)
        do {
            try session.sendProviderMessage(payload) { reply in
                DispatchQueue.main.async {
                    if !quiet {
                        let text = reply.flatMap { String(data: $0, encoding: .utf8) } ?? "ok"
                        showToast("扩展已响应: \(text)")
                    }
                    logs = AppRouteStore.shared.loadLogs()
                }
            }
        } catch {
            showToast("发送通知失败: \(error.localizedDescription)")
        }
    }


    private func nodeTrafficBytes(_ nodeID: String) -> Int64 {
        trafficUsage.filter { $0.routeID == nodeID }.reduce(Int64(0)) { $0 + $1.totalBytes }
    }

    // MARK: - Exit Passport

    private func probeTargetKey(for rule: AppSplitRule) -> String {
        if rule.routeMode == .direct || rule.targetNodeId == AppRouteConstants.directNodeId { return AppRouteConstants.directNodeId }
        return rule.targetNodeId
    }

    private func probeExit(for rule: AppSplitRule) {
        Task { await performExitProbe(targetID: probeTargetKey(for: rule)) }
    }

    private func probeAllExits() {
        guard config.isEnabled else {
            showToast("请先开启总开关后再验证出口")
            return
        }
        guard mdmManagers.first?.connection != nil else {
            showToast("请先唤醒扩展后再验证出口")
            return
        }
        let targets = Array(Set(config.rules.filter(\.enabled).map { probeTargetKey(for: $0) })).sorted()
        Task {
            for target in targets {
                await performExitProbe(targetID: target)
            }
        }
    }

    @MainActor
    private func performExitProbe(targetID: String) async {
        guard config.isEnabled else {
            showToast("请先开启总开关后再验证出口")
            return
        }
        guard !probingTargets.contains(targetID) else { return }
        guard let manager = mdmManagers.first,
              let session = manager.connection as? NETunnelProviderSession else {
            showToast("请先唤醒扩展后再验证出口")
            return
        }
        probingTargets.insert(targetID)
        defer { probingTargets.remove(targetID) }

        let requestObject: [String: Any] = ["type": "probe", "nodeID": targetID]
        guard let requestData = try? JSONSerialization.data(withJSONObject: requestObject) else { return }
        let replyData: Data? = await withCheckedContinuation { continuation in
            let box = ExitProbeReplyBox(continuation)
            do {
                try session.sendProviderMessage(requestData) { data in
                    box.resume(data)
                }
            } catch {
                box.resume(nil)
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 16) {
                box.resume(nil)
            }
        }
        if let replyData {
            exitResults[targetID] = ExitProbeResult(jsonData: replyData)
        } else {
            let fallback: [String: Any] = ["ok": false, "tag": targetID, "error": "扩展未返回结果，请确认 VPN 已唤醒"]
            let data = (try? JSONSerialization.data(withJSONObject: fallback)) ?? Data()
            exitResults[targetID] = ExitProbeResult(jsonData: data)
        }
    }

    // MARK: - Subscription Management & Log File Export

    private func exportAndShareDiagnosticLogs(fromDiagnosticsSheet: Bool = false) {
        guard let url = AppRouteStore.shared.exportDiagnosticReportFile(
            vpnStatusSummary: statusName(vpnStatus),
            systemOnDemandEnabled: systemOnDemandEnabled,
            appexPresent: appexPresent,
            appexBundleId: appexBundleId,
            mdmProviderId: mdmProviderId,
            mdmBoundApps: mdmBoundAppIDs,
            lastDisconnectError: lastDisconnectErrorText
        ) else {
            showToast("生成诊断日志文件失败")
            return
        }
        exportedLogFileURL = url
        if fromDiagnosticsSheet {
            activeSheet = nil
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                activeSheet = .shareLogs
            }
        } else {
            activeSheet = .shareLogs
        }
    }

    private func applySubscriptionImport(_ result: SubscriptionImportResult, quiet: Bool = false) {
        if let sourceURL = result.sourceURL, !sourceURL.isEmpty {
            let existing = config.subscriptionSources.first(where: { $0.url == sourceURL })
            let sourceID = existing?.id ?? UUID().uuidString
            var taggedNodes = result.nodes
            for i in taggedNodes.indices { taggedNodes[i].subscriptionSourceId = sourceID }

            // Preserve rule/default references across node updates of the same subscription by matching name or endpoint.
            let previousSourceNodes = config.nodes.filter { $0.subscriptionSourceId == sourceID }
            config.nodes.removeAll { $0.subscriptionSourceId == sourceID }

            let otherIDs = Set(config.nodes.map(\.id))
            var usedIDs = otherIDs
            for i in taggedNodes.indices {
                var candidate = taggedNodes[i].id
                if usedIDs.contains(candidate) {
                    candidate = "\(sourceID.prefix(6))-\(candidate)"
                }
                usedIDs.insert(candidate)
                taggedNodes[i].id = candidate
            }

            if !previousSourceNodes.isEmpty {
                var newByName: [String: String] = [:]
                var newByEndpoint: [String: String] = [:]
                for n in taggedNodes {
                    let nk = n.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if !nk.isEmpty && newByName[nk] == nil { newByName[nk] = n.id }
                    let ek = "\(n.protocolType.uppercased())|\(n.host.lowercased())|\(n.port)"
                    if newByEndpoint[ek] == nil { newByEndpoint[ek] = n.id }
                }
                for old in previousSourceNodes where !taggedNodes.contains(where: { $0.id == old.id }) {
                    let nk = old.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    let ek = "\(old.protocolType.uppercased())|\(old.host.lowercased())|\(old.port)"
                    if let replacement = newByName[nk] ?? newByEndpoint[ek] {
                        if config.defaultNodeId == old.id { config.defaultNodeId = replacement }
                        for idx in config.rules.indices where config.rules[idx].targetNodeId == old.id {
                            config.rules[idx].targetNodeId = replacement
                        }
                    }
                }
            }

            config.nodes.append(contentsOf: taggedNodes)

            var source = existing ?? SubscriptionSource(name: result.sourceName, url: sourceURL)
            if !result.sourceName.isEmpty { source.name = result.sourceName }
            source.userInfo = result.userInfo ?? source.userInfo
            source.statusLine = result.statusLine ?? source.statusLine
            source.lastUpdatedAt = Date()
            source.lastNodeCount = taggedNodes.count
            source.lastFilteredCount = result.filteredInfoCount
            source.lastDuplicateCount = result.duplicateCount
            source.lastError = nil
            if let idx = config.subscriptionSources.firstIndex(where: { $0.id == sourceID }) {
                config.subscriptionSources[idx] = source
            } else {
                config.subscriptionSources.append(source)
            }
            config.subscriptionURL = sourceURL
            _ = config.cleanupLegacyAndDuplicateNodes()
            sanitizeNodeReferences()
        } else if result.replaceExisting {
            config.nodes = result.nodes
            config.subscriptionSources = []
            config.subscriptionURL = ""
            sanitizeNodeReferences()
        } else {
            var endpoints = Set(config.nodes.map { "\($0.protocolType.uppercased())|\($0.host.lowercased())|\($0.port)" })
            for node in result.nodes {
                if let idx = config.nodes.firstIndex(where: { $0.id == node.id }) {
                    var updated = node
                    updated.subscriptionSourceId = config.nodes[idx].subscriptionSourceId
                    config.nodes[idx] = updated
                    continue
                }
                let endpoint = "\(node.protocolType.uppercased())|\(node.host.lowercased())|\(node.port)"
                guard !endpoints.contains(endpoint) else { continue }
                endpoints.insert(endpoint)
                config.nodes.append(node)
            }
            _ = config.cleanupLegacyAndDuplicateNodes()
        }
        persistAndNotify(changedBundleId: nil, quiet: true)
        diagnosticEvents = AppRouteStore.shared.loadDiagnosticEvents()
        if !quiet {
            showToast("已导入「\(result.sourceName)」\(result.nodes.count) 个节点")
        }
    }

    private func updateSubscriptionSource(_ source: SubscriptionSource, newName: String, newURL: String, refreshNow: Bool) {
        guard let idx = config.subscriptionSources.firstIndex(where: { $0.id == source.id }) else { return }
        config.subscriptionSources[idx].name = newName
        config.subscriptionSources[idx].url = newURL
        config.subscriptionSources[idx].lastError = nil
        if config.subscriptionURL == source.url {
            config.subscriptionURL = newURL
        }
        AppRouteStore.shared.saveConfig(config)
        AppRouteStore.shared.appendDiagnosticEvent(
            level: "INFO",
            category: "SUBSCRIPTION",
            message: "已修改订阅来源「\(newName)」(\(AppRouteConstants.redactURL(newURL))), 立即刷新=\(refreshNow)"
        )
        let updated = config.subscriptionSources[idx]
        if refreshNow {
            refreshSubscription(updated, manual: true)
        } else {
            showToast("已保存订阅「\(newName)」")
        }
    }

    private func refreshSubscription(_ source: SubscriptionSource, manual: Bool) {
        guard !refreshingSubscriptionIDs.contains(source.id) else { return }
        refreshingSubscriptionIDs.insert(source.id)
        let session = connectedTunnelSession
        let proxyNodeID = preferredActiveProxyNodeID

        Task {
            let fetchOutcome = await SubscriptionFetcher.fetchAndAnalyze(
                urlString: source.url,
                customRemark: "",
                existingSourceName: source.name,
                tunnelSession: session,
                preferredProxyNodeID: proxyNodeID
            )
            await MainActor.run {
                refreshingSubscriptionIDs.remove(source.id)
                diagnosticEvents = AppRouteStore.shared.loadDiagnosticEvents()
                switch fetchOutcome {
                case .failure(let err):
                    recordSubscriptionError(source.id, err.message)
                    if manual { showToast("订阅刷新失败：\(err.message)") }
                case .success(var result):
                    let currentSource = config.subscriptionSources.first(where: { $0.id == source.id }) ?? source
                    result.sourceName = currentSource.name
                    if isSuspiciousSubscriptionDrop(old: currentSource.lastNodeCount, new: result.nodes.count) {
                        if manual {
                            pendingSubscriptionResult = result
                            showSubscriptionAnomalyAlert = true
                        } else {
                            recordSubscriptionError(source.id, "自动更新已保护性跳过：节点数从 \(currentSource.lastNodeCount) 降至 \(result.nodes.count)，请手动确认。")
                        }
                        return
                    }
                    applySubscriptionImport(result, quiet: !manual)
                }
            }
        }
    }

    private func recordSubscriptionError(_ sourceID: String, _ message: String) {
        guard let idx = config.subscriptionSources.firstIndex(where: { $0.id == sourceID }) else { return }
        config.subscriptionSources[idx].lastError = message
        AppRouteStore.shared.saveConfig(config)
    }

    private func isSuspiciousSubscriptionDrop(old: Int, new: Int) -> Bool {
        guard old >= 10, new < old else { return false }
        return new <= old / 2 || (old - new >= 20 && Double(new) / Double(old) < 0.7)
    }

    private func maybeAutoUpdateSubscriptions() {
        guard config.subscriptionAutoUpdate else { return }
        let now = Date()
        for source in config.subscriptionSources where source.autoUpdate && !autoRefreshAttemptedIDs.contains(source.id) {
            let stale = (source.lastUpdatedAt.map { now.timeIntervalSince($0) >= 86_400 }) ?? true
            if stale {
                autoRefreshAttemptedIDs.insert(source.id)
                refreshSubscription(source, manual: false)
            }
        }
    }

    private func removeSubscriptionSource(_ source: SubscriptionSource) {
        config.subscriptionSources.removeAll { $0.id == source.id }
        if config.subscriptionURL == source.url {
            config.subscriptionURL = config.subscriptionSources.last?.url ?? ""
        }
        config.nodes.removeAll { $0.subscriptionSourceId == source.id }
        _ = config.cleanupLegacyAndDuplicateNodes()
        sanitizeNodeReferences()
        if selectedNodeSourceFilter == source.id {
            selectedNodeSourceFilter = "__all__"
        }
        AppRouteStore.shared.appendDiagnosticEvent(
            level: "INFO",
            category: "SUBSCRIPTION",
            message: "已删除订阅来源「\(source.name)」及其所属节点"
        )
        persistAndNotify(changedBundleId: nil, quiet: true)
        showToast("已删除订阅「\(source.name)」及所属节点")
    }

    private func statusName(_ s: NEVPNStatus) -> String {
        switch s {
        case .invalid: return "无效"
        case .disconnected: return systemOnDemandEnabled ? "待机 (按需唤醒)" : "已断开"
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
