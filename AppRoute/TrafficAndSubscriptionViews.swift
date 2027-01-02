import SwiftUI

struct ExitProbeResult: Hashable {
    let ok: Bool
    let tag: String
    let latencyMs: Int
    let ip: String
    let countryCode: String
    let country: String
    let city: String
    let error: String?

    init(jsonData: Data) {
        let obj = (try? JSONSerialization.jsonObject(with: jsonData)) as? [String: Any] ?? [:]
        ok = obj["ok"] as? Bool ?? false
        tag = obj["tag"] as? String ?? ""
        latencyMs = obj["latencyMs"] as? Int ?? 0
        ip = obj["ip"] as? String ?? ""
        countryCode = obj["countryCode"] as? String ?? ""
        country = obj["country"] as? String ?? ""
        city = obj["city"] as? String ?? ""
        error = obj["error"] as? String
    }
}

struct ExitPassportSection: View {
    let rules: [AppSplitRule]
    let nodes: [ProxyNode]
    let results: [String: ExitProbeResult]
    let probingTargets: Set<String>
    let trafficUsage: [TrafficUsageRecord]
    let onProbe: (AppSplitRule) -> Void
    let onProbeAll: () -> Void
    let onClearTraffic: () -> Void

    @State private var showClearConfirm = false

    private var activeRules: [AppSplitRule] {
        rules.filter(\.enabled)
    }

    private var totalTraffic: Int64 {
        trafficUsage.reduce(0) { $0 + $1.totalBytes }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(
                "出口分身",
                subtitle: "各 App 当前出站、实测地区与累计转发流量",
                icon: "person.crop.rectangle.stack"
            ) {
                Menu {
                    Button { onProbeAll() } label: {
                        Label("验证全部出口", systemImage: "checkmark.shield")
                    }
                    .disabled(activeRules.isEmpty || !probingTargets.isEmpty)
                    Button(role: .destructive) { showClearConfirm = true } label: {
                        Label("清空流量统计", systemImage: "trash")
                    }
                    .disabled(trafficUsage.isEmpty)
                } label: {
                    Image(systemName: "ellipsis.circle")
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .frame(width: 28, height: 28)
                }
            }

            HStack(spacing: 12) {
                Label("累计统计 \(Self.formatBytes(totalTraffic))", systemImage: "arrow.up.arrow.down")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("按 App 出站策略统计")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }

            if activeRules.isEmpty {
                GlassCard {
                    GlassEmptyState(
                        icon: "person.crop.rectangle.stack",
                        title: "还没有启用的 App 规则",
                        message: "添加并开启一条分流规则后，这里会显示它的出口与流量。",
                        color: GlassTheme.accent
                    )
                }
            } else {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 12) {
                        ForEach(activeRules) { rule in
                            passportCard(rule)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
            Text("点击「验证出口」才会经对应出站请求 ipwho.is 查询 IP 与地区；流量计数仅保存在本机 App Group。")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .confirmationDialog("清空所有流量统计？", isPresented: $showClearConfirm, titleVisibility: .visible) {
            Button("清空统计", role: .destructive) { onClearTraffic() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("仅重置本机流量累计数据，不影响拦截日志和分流配置。扩展下一轮刷新后会从零继续统计。")
        }
    }

    private func targetKey(_ rule: AppSplitRule) -> String {
        if rule.routeMode == .direct || rule.targetNodeId == AppRouteConstants.directNodeId { return AppRouteConstants.directNodeId }
        return rule.targetNodeId
    }

    private func passportCard(_ rule: AppSplitRule) -> some View {
        let key = targetKey(rule)
        let result = results[key]
        let probing = probingTargets.contains(key)
        let appTraffic = trafficUsage.filter { $0.bundleId.caseInsensitiveCompare(rule.bundleId) == .orderedSame }
        let upload = appTraffic.reduce(Int64(0)) { $0 + $1.uploadBytes }
        let download = appTraffic.reduce(Int64(0)) { $0 + $1.downloadBytes }

        return VStack(alignment: .leading, spacing: 11) {
            HStack(spacing: 10) {
                Image(systemName: passportIcon(for: rule.bundleId))
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(GlassTheme.accent)
                    .frame(width: 32, height: 32)
                    .background(GlassTheme.accent.opacity(0.09), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                VStack(alignment: .leading, spacing: 2) {
                    Text(rule.displayName)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                    Text(modeLabel(rule.routeMode))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 4)
                Circle()
                    .fill(result?.ok == true ? GlassTheme.mint : Color.secondary.opacity(0.35))
                    .frame(width: 7, height: 7)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text(routeSummary(rule))
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if let result {
                    if result.ok {
                        Text([result.country, result.city].filter { !$0.isEmpty }.joined(separator: " · ").ifEmpty("出口已验证"))
                            .font(.caption)
                            .foregroundStyle(GlassTheme.mint)
                            .lineLimit(1)
                        Text(result.ip)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } else {
                        Text(result.error ?? "出口验证失败")
                            .font(.caption2)
                            .foregroundStyle(GlassTheme.coral)
                            .lineLimit(2)
                            .frame(minHeight: 28, alignment: .top)
                    }
                } else {
                    Text("尚未实测真实出口")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(minHeight: 28, alignment: .top)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text("流量")
                        .font(.caption2).foregroundStyle(.secondary)
                    Spacer()
                    Text(Self.formatBytes(upload + download))
                        .font(.caption2.weight(.medium).monospacedDigit())
                }
                Text("↑ \(Self.formatBytes(upload))   ↓ \(Self.formatBytes(download))")
                    .font(.system(size: 10).monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            Divider().overlay(Color.primary.opacity(0.08))

            HStack {
                if let result, result.ok {
                    Text("\(result.latencyMs) ms")
                        .font(.caption2.weight(.medium).monospacedDigit())
                        .foregroundStyle(result.latencyMs < 400 ? GlassTheme.mint : .orange)
                } else {
                    Text("需扩展运行")
                        .font(.caption2).foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    onProbe(rule)
                } label: {
                    if probing {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("验证出口")
                            .font(.caption.weight(.medium))
                    }
                }
                .disabled(probing)
                .buttonStyle(.borderless)
                .foregroundStyle(GlassTheme.accent)
            }
        }
        .padding(14)
        .frame(width: 248, alignment: .leading)
        .frame(maxHeight: .infinity, alignment: .top)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: GlassTheme.cardRadius, style: .continuous))
    }

    private func routeSummary(_ rule: AppSplitRule) -> String {
        if rule.routeMode == .direct || rule.targetNodeId == AppRouteConstants.directNodeId { return "直连 (DIRECT)" }
        let nodeName = nodes.first(where: { $0.id == rule.targetNodeId })?.name ?? "节点已失效"
        return "\(rule.routeMode == .rule ? "规则" : "全局") · \(nodeName)"
    }

    private func modeLabel(_ mode: RouteMode) -> String {
        switch mode {
        case .direct: return "直连模式"
        case .rule: return "规则分流"
        case .global: return "全部代理"
        }
    }

    private func passportIcon(for bundleId: String) -> String {
        let lower = bundleId.lowercased()
        if lower.contains("safari") { return "safari" }
        if lower.contains("telegraph") { return "paperplane" }
        if lower.contains("youtube") { return "play.rectangle" }
        if lower.contains("openai") || lower.contains("claude") || lower.contains("gemini") { return "sparkles" }
        if lower.contains("chrome") || lower.contains("msedge") { return "globe" }
        return "app"
    }

    static func formatBytes(_ bytes: Int64) -> String {
        let value = Double(max(0, bytes))
        if value >= 1_099_511_627_776 { return String(format: "%.2f TB", value / 1_099_511_627_776) }
        if value >= 1_073_741_824 { return String(format: "%.2f GB", value / 1_073_741_824) }
        if value >= 1_048_576 { return String(format: "%.1f MB", value / 1_048_576) }
        if value >= 1024 { return String(format: "%.1f KB", value / 1024) }
        return "\(Int64(value)) B"
    }
}

private extension String {
    func ifEmpty(_ fallback: String) -> String { isEmpty ? fallback : self }
}

struct SubscriptionHealthSection: View {
    let sources: [SubscriptionSource]
    let globalAutoUpdate: Bool
    let refreshingIDs: Set<String>
    let onToggleGlobalAuto: (Bool) -> Void
    let onToggleSourceAuto: (SubscriptionSource, Bool) -> Void
    let onRefresh: (SubscriptionSource) -> Void
    let onRefreshAll: () -> Void
    let onEdit: (SubscriptionSource) -> Void
    let onDelete: (SubscriptionSource) -> Void
    let onAdd: () -> Void

    @State private var pendingRemoval: SubscriptionSource?
    @State private var showRemoveAlert = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(
                "多订阅管理",
                subtitle: sources.isEmpty ? "支持添加多个机场订阅并存，独立刷新互不覆盖" : "已添加 \(sources.count) 个订阅来源 · 独立更新互不影响",
                icon: "link.badge.plus"
            ) {
                HStack(spacing: 10) {
                    Button { onAdd() } label: {
                        Label("添加订阅", systemImage: "plus.circle.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(GlassTheme.accent)
                    }
                    .buttonStyle(.plain)

                    if !sources.isEmpty {
                        Menu {
                            Button { onRefreshAll() } label: {
                                Label("立即更新全部订阅", systemImage: "arrow.clockwise")
                            }
                            .disabled(!refreshingIDs.isEmpty)
                            Button { onAdd() } label: {
                                Label("新增另一个订阅", systemImage: "plus")
                            }
                        } label: {
                            Image(systemName: "ellipsis.circle")
                                .font(.body)
                                .foregroundStyle(.secondary)
                                .frame(width: 28, height: 28)
                        }
                    }
                }
            }

            GlassCard {
                Toggle(isOn: Binding(
                    get: { globalAutoUpdate },
                    set: { onToggleGlobalAuto($0) }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("自动更新订阅").font(.subheadline.weight(.medium))
                        Text("App 回到前台时，自动刷新超过 24 小时未更新的订阅来源")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
                .tint(GlassTheme.accent)
            }

            if sources.isEmpty {
                GlassCard {
                    VStack(spacing: 10) {
                        Text("还没有添加订阅来源")
                            .font(.subheadline.weight(.medium))
                        Text("支持同时添加多个 http(s) 订阅链接（兼容 Shadowrocket / Clash YAML / Base64），自动识别套餐流量、到期时间与重复节点。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                        Button("添加第一个订阅", action: onAdd)
                            .glassButton(prominent: true)
                    }
                    .frame(maxWidth: .infinity)
                }
            } else {
                ForEach(sources) { source in
                    sourceCard(source)
                }
            }
        }
        .alert("删除该订阅来源？", isPresented: $showRemoveAlert) {
            Button("取消", role: .cancel) { pendingRemoval = nil }
            Button("删除订阅及所属节点", role: .destructive) {
                if let source = pendingRemoval { onDelete(source) }
                pendingRemoval = nil
            }
        } message: {
            if let source = pendingRemoval {
                Text("将删除订阅「\(source.name)」及其所属的 \(source.lastNodeCount) 个节点，不影响其他订阅和手动添加的节点。引用这些节点的规则会回退为直连。")
            }
        }
    }

    private func sourceHostLabel(_ urlString: String) -> String {
        guard let url = URL(string: urlString), let host = url.host, !host.isEmpty else {
            return ""
        }
        return host
    }

    private func sourceCard(_ source: SubscriptionSource) -> some View {
        let hostText = sourceHostLabel(source.url)
        return GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(source.name).font(.subheadline.weight(.semibold))
                        Text([
                            "\(source.lastNodeCount) 个节点",
                            hostText,
                            lastUpdateLabel(source.lastUpdatedAt)
                        ].filter { !$0.isEmpty }.joined(separator: " · "))
                            .font(.caption2).foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    if refreshingIDs.contains(source.id) {
                        ProgressView().controlSize(.small)
                    } else {
                        GlassPill(text: sourceStatusText(source), color: sourceStatusColor(source))
                            .accessibilityLabel(source.lastError ?? sourceStatusText(source))
                    }
                    Menu {
                        Button { onRefresh(source) } label: {
                            Label("立即刷新节点", systemImage: "arrow.clockwise")
                        }
                        Button { onEdit(source) } label: {
                            Label("编辑名称 / 订阅地址", systemImage: "pencil")
                        }
                        Button(role: .destructive) {
                            pendingRemoval = source
                            showRemoveAlert = true
                        } label: {
                            Label("删除该订阅及所属节点", systemImage: "trash")
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .frame(width: 26, height: 26)
                    }
                }

                if let info = source.userInfo {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("已用 \(ExitPassportSection.formatBytes(info.used))")
                                .font(.caption.weight(.medium))
                            Spacer()
                            Text(info.total > 0 ? "共 \(ExitPassportSection.formatBytes(info.total))" : "总量未提供")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        if info.total > 0 {
                            ProgressView(value: info.usedFraction)
                                .tint(info.usedFraction > 0.9 ? GlassTheme.coral : GlassTheme.accent)
                        }
                        HStack {
                            Text("剩余 \(ExitPassportSection.formatBytes(info.remaining))")
                                .font(.caption2).foregroundStyle(info.remaining < 1_073_741_824 ? GlassTheme.coral : Color.secondary)
                            Spacer()
                            expireLabel(info)
                        }
                    }
                } else if let statusLine = source.statusLine, !statusLine.isEmpty {
                    Text(statusLine)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("该订阅未返回流量统计头，节点分流与更新不受影响。")
                        .font(.caption2).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if source.lastFilteredCount > 0 || source.lastDuplicateCount > 0 {
                    Text("上次清理：过滤提示条目 \(source.lastFilteredCount) 个 · 合并重复 \(source.lastDuplicateCount) 个")
                        .font(.caption2).foregroundStyle(.secondary)
                }

                if let error = source.lastError {
                    Text(error)
                        .font(.caption2).foregroundStyle(GlassTheme.coral)
                        .fixedSize(horizontal: false, vertical: true)
                }

                HStack(spacing: 14) {
                    Button { onRefresh(source) } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                            .font(.caption.weight(.medium))
                    }
                    .disabled(refreshingIDs.contains(source.id))

                    Button { onEdit(source) } label: {
                        Label("编辑", systemImage: "pencil")
                            .font(.caption.weight(.medium))
                    }

                    Spacer()
                    Text("自动更新")
                        .font(.caption).foregroundStyle(.secondary)
                    Toggle("自动更新", isOn: Binding(
                        get: { source.autoUpdate },
                        set: { onToggleSourceAuto(source, $0) }
                    ))
                    .labelsHidden()
                    .tint(GlassTheme.accent)
                }
            }
        }
    }

    @ViewBuilder
    private func expireLabel(_ info: SubscriptionUserInfo) -> some View {
        if let date = info.expireDate {
            let days = Int(ceil(date.timeIntervalSinceNow / 86_400))
            Text(days < 0 ? "已过期 \(-days) 天" : (days <= 7 ? "\(days) 天后到期 · 请注意" : "\(days) 天后到期"))
                .font(.caption2.weight(days <= 7 ? .semibold : .regular))
                .foregroundStyle(days < 0 ? GlassTheme.coral : (days <= 7 ? Color.orange : Color.secondary))
        } else {
            Text("到期时间未提供")
                .font(.caption2).foregroundStyle(.secondary)
        }
    }

    private func sourceStatusText(_ source: SubscriptionSource) -> String {
        if source.lastError != nil { return "异常" }
        if let expire = source.userInfo?.expireDate {
            let days = Int(ceil(expire.timeIntervalSinceNow / 86_400))
            if days < 0 { return "已过期" }
        }
        if let info = source.userInfo, info.total > 0, info.remaining < 1_073_741_824 { return "流量不足" }
        if let expire = source.userInfo?.expireDate, Int(ceil(expire.timeIntervalSinceNow / 86_400)) <= 7 {
            return "即将到期"
        }
        return "正常"
    }

    private func sourceStatusColor(_ source: SubscriptionSource) -> Color {
        switch sourceStatusText(source) {
        case "正常": return GlassTheme.mint
        case "异常", "已过期": return GlassTheme.coral
        default: return .orange
        }
    }

    private static let updateTimeFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm"
        return formatter
    }()

    private func lastUpdateLabel(_ date: Date?) -> String {
        guard let date else { return "尚未成功更新" }
        return "更新于 " + Self.updateTimeFormatter.string(from: date)
    }
}

struct NodeGroupSection: Identifiable {
    let id: String
    let title: String
    let nodes: [ProxyNode]
}

struct SubscriptionNodePayload: Codable {
    let id: String
    let name: String
    let protocolType: String
    let host: String
    let port: Int
    let udpDisabled: Bool?
    let outboundJSON: String
}

struct SubscriptionAnalysisPayload: Codable {
    let nodes: [SubscriptionNodePayload]
    let rawCount: Int
    let filteredInfoCount: Int
    let duplicateCount: Int
    let suggestedName: String?
    let statusLine: String?
}

extension Array where Element == ProxyNode {
    func groupedForDisplay(sources: [SubscriptionSource], searchText: String) -> [NodeGroupSection] {
        let keyword = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !keyword.isEmpty { return [NodeGroupSection(id: "all", title: "搜索结果", nodes: self)] }
        let validSourceMap = Dictionary(uniqueKeysWithValues: sources.map { ($0.id, $0.name) })
        var order: [String] = []
        var buckets: [String: [ProxyNode]] = [:]
        for node in self {
            let key: String
            if let sid = node.subscriptionSourceId, validSourceMap[sid] != nil {
                key = sid
            } else if node.subscriptionSourceId == nil {
                key = "__manual__"
            } else {
                // Orphaned legacy nodes are purged automatically; skip displaying a separate "历史导入节点" group
                continue
            }
            if buckets[key] == nil { order.append(key) }
            buckets[key, default: []].append(node)
        }
        order.sort { a, b in
            if a == "__manual__" { return false }
            if b == "__manual__" { return true }
            let ia = sources.firstIndex(where: { $0.id == a }) ?? Int.max
            let ib = sources.firstIndex(where: { $0.id == b }) ?? Int.max
            return ia < ib
        }
        return order.map { key in
            let title = key == "__manual__" ? "手动添加 / 本机节点" : (validSourceMap[key] ?? "订阅节点")
            return NodeGroupSection(id: key, title: title, nodes: buckets[key] ?? [])
        }
    }
}
