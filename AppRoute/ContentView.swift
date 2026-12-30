import SwiftUI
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

    var id: String { rawValue }
}

private enum ActiveSheet: String, Identifiable {
    case importSub
    case addNode
    case addRule
    case scanLocal
    case diagnostics
    case ruleConfig

    var id: String { rawValue }
}

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase

    @State private var config: AppRouteConfig = AppRouteStore.shared.loadConfig()
    @State private var logs: [FlowLogEntry] = []
    @State private var latencies: [String: Int] = [:]
    @State private var isTestingLatency = false

    // Navigation & local UI state
    @State private var selectedTab: MainTab = .overview
    @State private var nodeSearch = ""
    @State private var logFilter: LogFilter = .all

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

    // Single unified sheet coordinator (prevents multi-.sheet UIKit presentation crashes)
    @State private var activeSheet: ActiveSheet?

    private var enabledRulesCount: Int {
        config.rules.filter(\.enabled).count
    }

    private var filteredNodes: [ProxyNode] {
        let keyword = nodeSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !keyword.isEmpty else { return config.nodes }
        return config.nodes.filter {
            $0.name.lowercased().contains(keyword) ||
            $0.protocolType.lowercased().contains(keyword) ||
            $0.host.lowercased().contains(keyword)
        }
    }

    private var filteredLogs: [FlowLogEntry] {
        let filtered: [FlowLogEntry]
        switch logFilter {
        case .all:
            filtered = logs
        case .proxy:
            filtered = logs.filter { isProxyRoute($0.routedVia) }
        case .direct:
            filtered = logs.filter { !isProxyRoute($0.routedVia) }
        }
        return Array(filtered.prefix(80))
    }

    private var proxyLogCount: Int {
        logs.filter { isProxyRoute($0.routedVia) }.count
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color(uiColor: .systemGroupedBackground)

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
            .sheet(item: $activeSheet) { sheet in
                switch sheet {
                case .importSub:
                    ImportSubscriptionSheet(initialURL: config.subscriptionURL ?? "") { newNodes, subURL, replaceAll in
                        if replaceAll {
                            config.nodes = newNodes
                            sanitizeNodeReferences()
                        } else {
                            let existingIds = Set(config.nodes.map(\.id))
                            let toAdd = newNodes.filter { !existingIds.contains($0.id) }
                            config.nodes.append(contentsOf: toAdd)
                        }
                        if let subURL, !subURL.isEmpty {
                            config.subscriptionURL = subURL
                        }
                        persistAndNotify(changedBundleId: nil)
                        selectedTab = .nodes
                        showToast("已导入 \(newNodes.count) 个节点")
                    }
                case .addNode:
                    AddNodeSheet { newNode in
                        config.nodes.append(newNode)
                        persistAndNotify(changedBundleId: nil)
                        selectedTab = .nodes
                        showToast("已添加节点 \(newNode.name)")
                    }
                case .addRule:
                    AddRuleSheet(nodes: config.nodes) { newRule in
                        config.rules.removeAll { $0.bundleId.caseInsensitiveCompare(newRule.bundleId) == .orderedSame }
                        config.rules.append(newRule)
                        persistAndNotify(changedBundleId: newRule.bundleId)
                        selectedTab = .rules
                        showToast("已添加 \(newRule.displayName)")
                    }
                case .scanLocal:
                    ScanLocalVPNSheet { node, setAsDefault in
                        config.nodes.removeAll { $0.host == node.host && $0.port == node.port }
                        config.nodes.append(node)
                        if setAsDefault {
                            config.defaultNodeId = node.id
                            if config.defaultRouteMode == .direct {
                                config.defaultRouteMode = .global
                            }
                        }
                        persistAndNotify(changedBundleId: nil)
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
                    ) { name, sourceURL, compiledJSON, directCount, proxyCount, rejectCount, hasGeoIPCN in
                        AppRouteStore.shared.saveCompiledRulesJSON(compiledJSON)
                        config.ruleProfileName = name
                        config.ruleSourceURL = sourceURL
                        config.ruleUpdatedAt = Date()
                        config.ruleDirectCount = directCount
                        config.ruleProxyCount = proxyCount
                        config.ruleRejectCount = rejectCount
                        config.ruleHasGeoIPCN = hasGeoIPCN
                        persistAndNotify(changedBundleId: nil)
                        showToast("已更新分流规则：\(name)")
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
                Text("应用分流管理")
                    .font(.caption)
                    .foregroundStyle(.secondary)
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
                    quickActionTile("添加分流", "绑定 App 与节点", "arrow.triangle.branch", GlassTheme.accent) { activeSheet = .addRule }
                }
            }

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
                    subtitle: "\(enabledRulesCount) 个启用 / 共 \(config.rules.count) 条规则",
                    icon: "square.stack.3d.up.fill",
                    iconColor: .secondary
                ) {
                    Button("管理") { withAnimation { selectedTab = .rules } }
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(GlassTheme.accent)
                }

                if config.rules.isEmpty {
                    GlassEmptyState(icon: "arrow.triangle.branch", title: "还没有分流规则", message: "添加目标 App 并绑定独立节点即可开始。", color: .orange)
                } else {
                    VStack(spacing: 10) {
                        ForEach(Array(config.rules.prefix(3))) { rule in
                            Button { withAnimation { selectedTab = .rules } } label: {
                                compactRuleRow(rule)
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
            GlassCard(cornerRadius: 20, padding: 18) {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    GlassPill(text: statusBadgeText, color: statusColor, icon: "circle.fill")
                    Spacer()
                    Text("NEAppProxyProvider")
                        .font(.caption2.monospaced().weight(.medium))
                        .foregroundStyle(.secondary)
                }

                HStack(alignment: .center, spacing: 16) {
                    Image(systemName: statusIcon)
                        .font(.system(size: 30, weight: .regular))
                        .foregroundStyle(statusColor)
                        .frame(width: 48, height: 48)
                        .background(statusColor.opacity(0.10), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                    VStack(alignment: .leading, spacing: 4) {
                        Text("应用分流引擎")
                            .font(.headline)
                        Text(managerStatusText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(3)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                HStack(spacing: 10) {
                    metricTile("分流应用", "\(enabledRulesCount)/\(config.rules.count)", "app.fill", GlassTheme.accent)
                    metricTile("可用节点", "\(config.nodes.count)", "server.rack", GlassTheme.accent)
                    metricTile("拦截日志", "\(logs.count)", "waveform", GlassTheme.accent)
                }

                if !mdmManagers.isEmpty {
                    HStack(spacing: 10) {
                        Button { testStartTunnel() } label: {
                            Label("唤醒扩展", systemImage: "bolt.fill")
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
                    Button { activeSheet = .diagnostics } label: {
                        Label("查看环境自检与接入指引", systemImage: "checkmark.shield.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .glassButton(prominent: true, tint: GlassTheme.accent)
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
            pageTitle("应用分流", subtitle: "每个 App 独立选择出站路径") {
                Button { activeSheet = .addRule } label: {
                    Label("添加", systemImage: "plus")
                        .labelStyle(.titleAndIcon)
                }
                .glassButton(prominent: true, tint: GlassTheme.accent)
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

            HStack {
                Text("分流规则")
                    .font(.headline)
                Spacer()
                Text("\(enabledRulesCount) 个开启")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 2)

            if config.rules.isEmpty {
                GlassCard {
                    GlassEmptyState(icon: "arrow.triangle.branch", title: "暂无应用规则", message: "从常用 App 预设快速添加，或手动填写 Bundle ID。", color: .orange)
                    Button { activeSheet = .addRule } label: {
                        Label("添加第一条规则", systemImage: "plus.circle.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .glassButton(prominent: true)
                }
            } else {
                ForEach(config.rules) { rule in
                    ruleCard(rule)
                }
            }
        }
    }

    private func ruleCard(_ item: AppSplitRule) -> some View {
        let enabledBinding = Binding<Bool>(
            get: {
                config.rules.first(where: { $0.id == item.id })?.enabled ?? item.enabled
            },
            set: { newValue in
                guard let idx = config.rules.firstIndex(where: { $0.id == item.id }) else { return }
                config.rules[idx].enabled = newValue
                persistAndNotify(changedBundleId: item.bundleId)
            }
        )
        let modeBinding = Binding<RouteMode>(
            get: {
                config.rules.first(where: { $0.id == item.id })?.routeMode ?? item.routeMode
            },
            set: { newMode in
                guard let idx = config.rules.firstIndex(where: { $0.id == item.id }) else { return }
                config.rules[idx].routeMode = newMode
                if newMode == .direct {
                    config.rules[idx].targetNodeId = AppRouteConstants.directNodeId
                } else if config.rules[idx].targetNodeId == AppRouteConstants.directNodeId, let first = config.nodes.first {
                    config.rules[idx].targetNodeId = first.id
                }
                persistAndNotify(changedBundleId: item.bundleId)
            }
        )
        let targetNodeBinding = Binding<String>(
            get: {
                config.rules.first(where: { $0.id == item.id })?.targetNodeId ?? item.targetNodeId
            },
            set: { newValue in
                guard let idx = config.rules.firstIndex(where: { $0.id == item.id }) else { return }
                config.rules[idx].targetNodeId = newValue
                if newValue == AppRouteConstants.directNodeId {
                    config.rules[idx].routeMode = .direct
                } else if config.rules[idx].routeMode == .direct {
                    config.rules[idx].routeMode = .rule
                }
                persistAndNotify(changedBundleId: item.bundleId)
            }
        )

        return GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    appBadgeIcon(for: item.bundleId)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(item.displayName)
                            .font(.body.weight(.semibold))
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

                GlassSegmentedControl(
                    options: [
                        .init(value: RouteMode.direct, title: "直连"),
                        .init(value: RouteMode.rule, title: "规则分流"),
                        .init(value: RouteMode.global, title: "全部代理")
                    ],
                    selection: modeBinding,
                    tint: GlassTheme.accent
                )
                .disabled(!item.enabled)
                .opacity(item.enabled ? 1 : 0.45)

                Divider().overlay(Color.primary.opacity(0.08))

                HStack(spacing: 10) {
                    Text(item.routeMode == .rule ? "代理节点" : "出站节点")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if item.routeMode == .direct {
                        Text("直连 (DIRECT)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                    } else {
                        nodeMenu(selection: targetNodeBinding, showsProtocol: false, compact: true)
                            .disabled(!item.enabled)
                            .opacity(item.enabled ? 1 : 0.45)
                    }
                    Button(role: .destructive) { deleteRule(item) } label: {
                        Image(systemName: "trash")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(GlassTheme.coral)
                            .frame(width: 32, height: 32)
                            .background(GlassTheme.coral.opacity(0.11), in: Circle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("删除 \(item.displayName) 规则")
                }
            }
        }
    }

    private var defaultRouteControls: some View {
        let modeBinding = Binding<RouteMode>(
            get: { config.defaultRouteMode },
            set: { newMode in
                config.defaultRouteMode = newMode
                if newMode == .direct {
                    config.defaultNodeId = AppRouteConstants.directNodeId
                } else if config.defaultNodeId == AppRouteConstants.directNodeId, let first = config.nodes.first {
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
                nodeMenu(selection: nodeBinding, showsProtocol: true)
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
            pageTitle("代理节点", subtitle: "统一节点池 · TCP 握手延迟测试") {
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

            if config.nodes.isEmpty {
                GlassCard {
                    GlassEmptyState(icon: "server.rack", title: "节点池为空", message: "导入订阅链接或粘贴批量节点，也可以添加局域网 SOCKS5 / HTTP 代理。", color: GlassTheme.violet)
                }
            } else if filteredNodes.isEmpty {
                GlassCard {
                    GlassEmptyState(icon: "magnifyingglass", title: "没有匹配的节点", message: "换个关键词试试，或清空搜索条件。")
                }
            } else {
                ForEach(filteredNodes) { node in
                    nodeCard(node)
                }
            }
        }
    }

    private func nodeCard(_ node: ProxyNode) -> some View {
        let isDefault = config.defaultNodeId == node.id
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
                    Text("\(node.host):\(node.port)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Text(node.protocolType)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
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

    // MARK: - Logs

    private var logsPage: some View {
        scrollPage {
            pageTitle("实时日志", subtitle: "追踪 Bundle ID、目标地址与实际出站") {
                if !logs.isEmpty {
                    Button(role: .destructive) {
                        AppRouteStore.shared.clearLogs()
                        logs = []
                        showToast("已清空拦截日志")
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

            HStack(spacing: 10) {
                metricTile("全部记录", "\(logs.count)", "list.bullet", GlassTheme.accent)
                metricTile("代理转发", "\(proxyLogCount)", "arrow.up.forward.app", GlassTheme.accent)
                metricTile("直连 / 系统", "\(max(0, logs.count - proxyLogCount))", "network", GlassTheme.accent)
            }

            GlassSegmentedControl(
                options: [
                    .init(value: LogFilter.all, title: "全部", icon: "line.3.horizontal"),
                    .init(value: LogFilter.proxy, title: "代理", icon: "network"),
                    .init(value: LogFilter.direct, title: "直连/系统", icon: "arrow.right")
                ],
                selection: $logFilter,
                tint: GlassTheme.cyan
            )

            Button {
                logs = AppRouteStore.shared.loadLogs()
                runSelfCheck()
                showToast("已同步最新拦截日志")
            } label: {
                Label("同步扩展最新日志", systemImage: "arrow.triangle.2.circlepath")
                    .font(.caption.weight(.semibold))
                    .frame(maxWidth: .infinity)
            }
            .glassButton(prominent: false, tint: GlassTheme.cyan)

            if filteredLogs.isEmpty {
                GlassCard {
                    GlassEmptyState(
                        icon: "waveform.path.ecg.rectangle",
                        title: logs.isEmpty ? "暂无拦截记录" : "当前筛选下暂无记录",
                        message: logs.isEmpty ? "确认 MDM 与 Per-App VPN 配置后，打开被分流的 App 再切回前台。" : "切换到「全部」查看其他路由记录。",
                        color: GlassTheme.cyan
                    )
                }
            } else {
                ForEach(filteredLogs) { log in
                    GlassCard(cornerRadius: 22, padding: 15) {
                        logRow(log)
                    }
                }
            }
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
            HStack(spacing: 8) {
                Text(log.destination)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Spacer()
                if !compact {
                    Text(log.status)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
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
                                diagnosticRow(label: "内嵌扩展 (.appex)", value: appexPresent ? "已保留 ✅" : "缺失 ❌", isAlert: !appexPresent)
                                diagnosticRow(label: "App Group 共享", value: appGroupOK ? "正常 ✅" : "失败 ❌", isAlert: !appGroupOK)
                                diagnosticRow(label: "当前 App Group", value: AppRouteConstants.appGroupId, isMono: true)
                                diagnosticRow(label: "主 Bundle ID", value: Bundle.main.bundleIdentifier ?? "-", isMono: true)
                                diagnosticRow(label: "扩展 Bundle ID", value: appexBundleId, isMono: true)
                                diagnosticRow(label: "MDM Provider ID", value: mdmProviderId, isMono: true)
                                diagnosticRow(label: "签名 App ID", value: appexProvisionAppId, isMono: true)
                                diagnosticRow(label: "最近断开 / 报错", value: lastDisconnectErrorText, isAlert: lastDisconnectErrorText != "无")
                            }
                        }

                        GlassCard(tint: GlassTheme.accent) {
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
                                    refreshAll()
                                    showToast("诊断状态已重新检测")
                                } label: {
                                    Label("重新运行自检", systemImage: "arrow.clockwise")
                                        .frame(maxWidth: .infinity)
                                }
                                .glassButton(prominent: true, tint: GlassTheme.accent)
                            }
                        }
                    }
                    .padding(20)
                    .padding(.bottom, 28)
                }
            }
            .navigationTitle("诊断与高级设置")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    GlassCloseButton { activeSheet = nil }
                }
            }
        }
        .presentationDragIndicator(.visible)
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

    private func nodeMenu(selection: Binding<String>, showsProtocol: Bool, compact: Bool = false) -> some View {
        Menu {
            Button { selection.wrappedValue = AppRouteConstants.directNodeId } label: {
                HStack {
                    Label("直连 (DIRECT)", systemImage: "network")
                    if selection.wrappedValue == AppRouteConstants.directNodeId {
                        Image(systemName: "checkmark")
                    }
                }
            }
            ForEach(config.nodes) { node in
                Button { selection.wrappedValue = node.id } label: {
                    HStack {
                        Text(showsProtocol ? "\(node.name) [\(node.protocolType)]" : node.name)
                        if selection.wrappedValue == node.id {
                            Image(systemName: "checkmark")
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
        let upper = route.uppercased()
        return upper != "DIRECT" && upper != "PING" && upper != "RELOAD" && upper != "SING-BOX"
    }

    private func latencyColor(_ ms: Int) -> Color {
        if ms <= 0 { return GlassTheme.coral }
        if ms < 180 { return GlassTheme.mint }
        if ms < 400 { return .orange }
        return GlassTheme.coral
    }

    private var hasDiagnosticAlert: Bool {
        !appexPresent || !appGroupOK || lastDisconnectErrorText != "无"
    }

    private var statusBadgeText: String {
        switch vpnStatus {
        case .connected: return "运行中"
        case .connecting, .reasserting: return "连接中"
        case .disconnected: return mdmManagers.isEmpty ? "待配置 MDM" : "按需待机"
        default: return "未就绪"
        }
    }

    private var statusColor: Color {
        switch vpnStatus {
        case .connected: return GlassTheme.mint
        case .connecting, .reasserting: return .orange
        case .disconnected: return mdmManagers.isEmpty ? .orange : GlassTheme.accent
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
        let upper = route.uppercased()
        if upper.contains("ERROR") { return GlassTheme.coral }
        if upper == "DIRECT" { return .secondary }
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
        config = AppRouteStore.shared.loadConfig()
        logs = AppRouteStore.shared.loadLogs()
        ensureDefaultRulesInitialized()
        runSelfCheck()
    }

    private func ensureDefaultRulesInitialized() {
        let total = config.ruleDirectCount + config.ruleProxyCount + config.ruleRejectCount
        guard total == 0 else { return }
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
            DispatchQueue.main.async {
                config.ruleDirectCount = direct
                config.ruleProxyCount = proxy
                config.ruleRejectCount = reject
                config.ruleHasGeoIPCN = geoCN
                AppRouteStore.shared.saveConfig(config)
            }
        }
    }

    private func deleteRule(_ rule: AppSplitRule) {
        config.rules.removeAll { $0.id == rule.id }
        persistAndNotify(changedBundleId: rule.bundleId)
        showToast("已移除 \(rule.displayName)")
    }

    private func deleteNode(_ node: ProxyNode) {
        config.nodes.removeAll { $0.id == node.id }
        sanitizeNodeReferences()
        persistAndNotify(changedBundleId: nil)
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
        persistAndNotify(changedBundleId: nil)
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
