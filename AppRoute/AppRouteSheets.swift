import SwiftUI
import AppRouteCore

private enum SubscriptionInputMode: String, CaseIterable {
    case url
    case text
}

private extension View {
    func glassSheetNavigation(_ title: String, onClose: @escaping () -> Void) -> some View {
        navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    GlassCloseButton(action: onClose)
                }
            }
            .presentationDragIndicator(.visible)
    }

    func sheetScroll<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        ScrollView(showsIndicators: false) {
            VStack(spacing: 18) { content() }
                .padding(.horizontal, 20)
                .padding(.top, 8)
                .padding(.bottom, 32)
        }
        .scrollDismissesKeyboard(.interactively)
    }
}

private func fieldLabel(_ text: String) -> Text {
    Text(text)
        .font(.caption.weight(.medium))
        .foregroundStyle(.secondary)
}

// MARK: - Import Subscription / Share Links Sheet

struct ImportSubscriptionSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var subURL: String
    @State private var rawContent = ""
    @State private var replaceExisting = true
    @State private var isLoading = false
    @State private var errorMsg: String?
    @State private var inputMode: SubscriptionInputMode = .url
    let onImport: ([ProxyNode], String?, Bool) -> Void

    init(initialURL: String, onImport: @escaping ([ProxyNode], String?, Bool) -> Void) {
        _subURL = State(initialValue: initialURL)
        self.onImport = onImport
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color(uiColor: .systemGroupedBackground)
                sheetScroll {
                    GlassSheetHeader(
                        icon: "square.and.arrow.down.fill",
                        title: "扩充你的节点池",
                        message: "支持 Clash YAML、Base64 订阅及 VLESS / Trojan / VMess / SS / Hysteria2 等分享链接。",
                        tint: GlassTheme.accent
                    )

                    GlassSegmentedControl(
                        options: [
                            .init(value: SubscriptionInputMode.url, title: "订阅 / 单条链接", icon: "link"),
                            .init(value: SubscriptionInputMode.text, title: "批量粘贴内容", icon: "doc.on.clipboard")
                        ],
                        selection: $inputMode,
                        tint: GlassTheme.accent
                    )

                    if inputMode == .url {
                        GlassCard(tint: GlassTheme.accent) {
                            VStack(alignment: .leading, spacing: 12) {
                                fieldLabel("订阅地址或分享链接")
                                TextField("https://... 或 vmess:// / vless:// / trojan://", text: $subURL)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .keyboardType(.URL)
                                    .font(.callout.monospaced())
                                    .glassField()

                                Button { fetchAndParseURL() } label: {
                                    HStack(spacing: 8) {
                                        if isLoading { ProgressView().controlSize(.small).tint(.white) }
                                        Label(isLoading ? "正在拉取并解析…" : "拉取并导入", systemImage: "arrow.down.circle.fill")
                                            .frame(maxWidth: .infinity)
                                    }
                                }
                                .glassButton(prominent: true, tint: GlassTheme.accent)
                                .disabled(subURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isLoading)

                                Text("非 http(s) 开头的链接会直接按分享链接或节点文本解析，不发起网络请求。")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    } else {
                        GlassCard(tint: GlassTheme.accent) {
                            VStack(alignment: .leading, spacing: 12) {
                                HStack {
                                    fieldLabel("多行分享链接或 Clash YAML")
                                    Spacer()
                                    Button("清空") { rawContent = "" }
                                        .font(.caption2.weight(.medium))
                                        .foregroundStyle(GlassTheme.accent)
                                        .disabled(rawContent.isEmpty)
                                }
                                TextEditor(text: $rawContent)
                                    .scrollContentBackground(.hidden)
                                    .frame(minHeight: 160)
                                    .font(.caption.monospaced())
                                    .padding(6)
                                    .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))

                                Button { parseText(rawContent, sourceURL: nil) } label: {
                                    Label("解析并导入内容", systemImage: "wand.and.stars")
                                        .frame(maxWidth: .infinity)
                                }
                                .glassButton(prominent: true, tint: GlassTheme.accent)
                                .disabled(rawContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isLoading)
                            }
                        }
                    }

                    GlassCard(cornerRadius: 22, padding: 16) {
                        Toggle(isOn: $replaceExisting) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text("覆盖现有节点列表")
                                    .font(.subheadline.weight(.medium))
                                Text(replaceExisting ? "导入后替换当前全部节点" : "合并导入并自动跳过相同节点 ID")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .tint(GlassTheme.accent)
                    }

                    if let errorMsg {
                        GlassCard(cornerRadius: 22, padding: 16, tint: GlassTheme.coral) {
                            Label(errorMsg, systemImage: "exclamationmark.triangle.fill")
                                .font(.caption)
                                .foregroundStyle(GlassTheme.coral)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
            .glassSheetNavigation("导入订阅 / 节点") { dismiss() }
        }
    }

    private func fetchAndParseURL() {
        let trimmed = subURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if !lower.hasPrefix("http://") && !lower.hasPrefix("https://") {
            parseText(trimmed, sourceURL: nil)
            return
        }
        guard let url = URL(string: trimmed) else {
            errorMsg = "订阅链接格式无效"
            return
        }
        isLoading = true
        errorMsg = nil
        var req = URLRequest(url: url, timeoutInterval: 20)
        req.setValue("clash.meta", forHTTPHeaderField: "User-Agent")
        URLSession.shared.dataTask(with: req) { data, _, err in
            DispatchQueue.main.async {
                isLoading = false
                if let err {
                    errorMsg = "网络请求失败: \(err.localizedDescription)"
                    return
                }
                guard let data, let text = String(data: data, encoding: .utf8), !text.isEmpty else {
                    errorMsg = "订阅返回内容为空"
                    return
                }
                parseText(text, sourceURL: trimmed)
            }
        }.resume()
    }

    private func parseText(_ text: String, sourceURL: String?) {
        var parseErr: NSError?
        let jsonStr = ApproutecoreParseSubscription(text, &parseErr)
        if let parseErr {
            errorMsg = parseErr.localizedDescription
            return
        }
        guard let data = jsonStr.data(using: .utf8),
              let parsed = try? JSONDecoder().decode([ParsedGoNode].self, from: data),
              !parsed.isEmpty else {
            errorMsg = "未解析出任何有效节点"
            return
        }
        let nodes = parsed.map {
            ProxyNode(
                id: $0.id,
                name: $0.name,
                protocolType: $0.protocolType,
                host: $0.host,
                port: UInt16(clamping: $0.port),
                outboundJSON: $0.outboundJSON
            )
        }
        onImport(nodes, sourceURL, replaceExisting)
        dismiss()
    }
}

private struct ParsedGoNode: Codable {
    let id: String
    let name: String
    let protocolType: String
    let host: String
    let port: Int
    let outboundJSON: String
}

// MARK: - Full-Port Local VPN Scanner Sheet

private struct ScannedLocalPort: Codable, Identifiable {
    let port: Int
    let protocolType: String
    let recommendedProto: String
    let googleOK: Bool
    let authRequired: Bool
    let latencyMs: Int
    let detail: String

    var id: Int { port }

    enum CodingKeys: String, CodingKey {
        case port
        case protocolType = "protocol"
        case recommendedProto
        case googleOK
        case authRequired
        case latencyMs
        case detail
    }
}

struct ScanLocalVPNSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var isScanning = false
    @State private var scannedOnce = false
    @State private var allResults: [ScannedLocalPort] = []
    @State private var showOtherOpenPorts = false
    @State private var errorMsg: String?
    let onSelect: (ProxyNode, Bool) -> Void

    private var verifiedVPNPorts: [ScannedLocalPort] {
        allResults.filter(\.googleOK)
    }

    private var otherOpenPorts: [ScannedLocalPort] {
        allResults.filter { !$0.googleOK }
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color(uiColor: .systemGroupedBackground)
                sheetScroll {
                    GlassSheetHeader(
                        icon: "antenna.radiowaves.left.and.right",
                        title: "发现本机 VPN 端口",
                        message: "扫描 127.0.0.1 的 1~65535 端口，并实测 Google 204 连通性。",
                        tint: GlassTheme.accent
                    )

                    GlassCard(tint: GlassTheme.accent) {
                        VStack(spacing: 14) {
                            if isScanning {
                                HStack(spacing: 12) {
                                    ProgressView()
                                        .tint(GlassTheme.accent)
                                    Text("正在深度扫描并验证连通性…")
                                        .font(.subheadline.weight(.medium))
                                    Spacer()
                                    Button("取消", role: .destructive) { ApproutecoreCancelLocalScan() }
                                        .font(.caption.weight(.semibold))
                                }
                            } else {
                                Button { startScan() } label: {
                                    Label(scannedOnce ? "重新全端口扫描" : "开始全端口扫描 (1~65535)", systemImage: "dot.radiowaves.left.and.right")
                                        .frame(maxWidth: .infinity)
                                }
                                .glassButton(prominent: true, tint: GlassTheme.accent)
                            }

                            Text("自动跳过 AppRoute 内嵌端口 10808；仅 SOCKS5/HTTP 且实测可访问 Google generate_204 的端口才会列入「可用 VPN 端口」。")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    if let errorMsg {
                        GlassCard(cornerRadius: 22, padding: 16, tint: .orange) {
                            Label(errorMsg, systemImage: "info.circle.fill")
                                .font(.caption)
                                .foregroundStyle(.orange)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    VStack(alignment: .leading, spacing: 12) {
                        GlassSectionHeader(
                            "可用 VPN 端口",
                            subtitle: "已验证可连通 Google",
                            icon: "checkmark.shield.fill",
                            iconColor: GlassTheme.mint
                        ) {
                            GlassPill(text: "\(verifiedVPNPorts.count)", color: GlassTheme.mint)
                        }

                        if isScanning {
                            GlassCard {
                                GlassEmptyState(icon: "waveform", title: "正在寻找可用端口", message: "结果会在验证通过后立即出现在这里。", color: GlassTheme.accent)
                            }
                        } else if verifiedVPNPorts.isEmpty {
                            GlassCard {
                                GlassEmptyState(
                                    icon: "network.slash",
                                    title: scannedOnce ? "未发现可用本地代理端口" : "准备开始扫描",
                                    message: scannedOnce
                                        ? "当前 VPN 可能是纯 TUN 虚拟网卡模式（未开放本地端口），或当前节点无法访问 Google。"
                                        : "请先开启需要协同使用的 VPN 客户端，再点击上方扫描。",
                                    color: GlassTheme.accent
                                )
                            }
                        } else {
                            ForEach(verifiedVPNPorts) { item in
                                verifiedPortCard(item)
                            }
                        }
                    }

                    if !otherOpenPorts.isEmpty {
                        GlassCard(cornerRadius: 24, padding: 16) {
                            Button {
                                withAnimation(.easeInOut(duration: 0.2)) { showOtherOpenPorts.toggle() }
                            } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text("其他开放端口")
                                            .font(.subheadline.weight(.medium))
                                            .foregroundStyle(.primary)
                                        Text("\(otherOpenPorts.count) 个未通 Google / 需认证")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Image(systemName: "chevron.down")
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(.secondary)
                                        .rotationEffect(.degrees(showOtherOpenPorts ? 180 : 0))
                                }
                            }
                            .buttonStyle(.plain)

                            if showOtherOpenPorts {
                                Divider().overlay(Color.primary.opacity(0.08)).padding(.vertical, 8)
                                ForEach(otherOpenPorts) { item in
                                    HStack {
                                        VStack(alignment: .leading, spacing: 3) {
                                            Text("127.0.0.1:\(item.port)")
                                                .font(.caption.bold().monospaced())
                                            Text(item.detail)
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        GlassPill(text: item.authRequired ? "\(item.protocolType) 需认证" : item.protocolType, color: item.authRequired ? Color.orange : Color.secondary)
                                    }
                                    .padding(.vertical, 4)
                                }
                            }
                        }
                    }
                }
            }
            .glassSheetNavigation("扫描本机 VPN") {
                ApproutecoreCancelLocalScan()
                dismiss()
            }
            .onAppear {
                if !scannedOnce && !isScanning { startScan() }
            }
            .onDisappear {
                ApproutecoreCancelLocalScan()
            }
        }
    }

    private func verifiedPortCard(_ item: ScannedLocalPort) -> some View {
        GlassCard(cornerRadius: 26, padding: 18, tint: GlassTheme.mint) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    Text("127.0.0.1:\(item.port)")
                        .font(.headline.monospaced())
                    GlassPill(text: item.protocolType, color: GlassTheme.mint)
                    Spacer()
                    if item.latencyMs > 0 {
                        Text("\(item.latencyMs) ms")
                            .font(.caption.monospacedDigit().weight(.bold))
                            .foregroundStyle(item.latencyMs < 400 ? GlassTheme.mint : .orange)
                    }
                }
                Text(item.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack(spacing: 10) {
                    Button("添加并设为默认") { save(item, setAsDefault: true) }
                        .frame(maxWidth: .infinity)
                        .glassButton(prominent: true, tint: GlassTheme.mint)
                    Button("仅添加节点") { save(item, setAsDefault: false) }
                        .frame(maxWidth: .infinity)
                        .glassButton(prominent: false, tint: GlassTheme.accent)
                }
            }
        }
    }

    private func save(_ item: ScannedLocalPort, setAsDefault: Bool) {
        let proto = item.recommendedProto == "HTTP" ? "HTTP" : "SOCKS5"
        let node = ProxyNode(
            id: "local-\(item.port)",
            name: "本机VPN (\(item.port))",
            protocolType: proto,
            host: "127.0.0.1",
            port: UInt16(item.port)
        )
        onSelect(node, setAsDefault)
        dismiss()
    }

    private func startScan() {
        isScanning = true
        errorMsg = nil
        allResults = []
        DispatchQueue.global(qos: .userInitiated).async {
            var scanErr: NSError?
            let jsonStr = ApproutecoreScanLocalVPNPorts(10808, 3500, &scanErr)
            DispatchQueue.main.async {
                isScanning = false
                scannedOnce = true
                if let scanErr {
                    errorMsg = scanErr.localizedDescription
                    return
                }
                if let data = jsonStr.data(using: .utf8),
                   let decoded = try? JSONDecoder().decode([ScannedLocalPort].self, from: data) {
                    allResults = decoded
                }
            }
        }
    }
}

// MARK: - Add Manual Node Sheet

struct AddNodeSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var proto: ProxyProtocolType = .socks5
    @State private var host = ""
    @State private var port = "1080"
    @State private var username = ""
    @State private var password = ""
    let onAdd: (ProxyNode) -> Void

    private var canSave: Bool {
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        !host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        UInt16(port) != nil
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color(uiColor: .systemGroupedBackground)
                sheetScroll {
                    GlassSheetHeader(
                        icon: "server.rack",
                        title: "手动接入代理",
                        message: "适合添加局域网 Clash、软路由或本机监听的 SOCKS5 / HTTP 端口。",
                        tint: GlassTheme.accent
                    )

                    GlassCard(tint: GlassTheme.accent) {
                        VStack(alignment: .leading, spacing: 14) {
                            VStack(alignment: .leading, spacing: 7) {
                                fieldLabel("节点名称")
                                TextField("例如：客厅软路由", text: $name)
                                    .glassField()
                            }

                            VStack(alignment: .leading, spacing: 8) {
                                fieldLabel("代理协议")
                                GlassSegmentedControl(
                                    options: ProxyProtocolType.allCases.map {
                                        GlassSegmentedControl<ProxyProtocolType>.Option(value: $0, title: $0.rawValue, icon: $0 == .socks5 ? "network" : "globe")
                                    },
                                    selection: $proto
                                )
                            }

                            VStack(alignment: .leading, spacing: 7) {
                                fieldLabel("服务器地址 (IP / 域名)")
                                TextField("192.168.1.1 或 example.com", text: $host)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .keyboardType(.URL)
                                    .glassField()
                            }

                            VStack(alignment: .leading, spacing: 7) {
                                fieldLabel("端口")
                                TextField("1080", text: $port)
                                    .keyboardType(.numberPad)
                                    .font(.body.monospacedDigit())
                                    .glassField()
                            }
                        }
                    }

                    GlassCard {
                        VStack(alignment: .leading, spacing: 14) {
                            GlassSectionHeader("访问认证", subtitle: "无密码的局域网代理可留空", icon: "key.fill", iconColor: GlassTheme.accent)
                            TextField("用户名（可选）", text: $username)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .glassField()
                            SecureField("密码（可选）", text: $password)
                                .glassField()
                        }
                    }

                    if UInt16(port) == nil {
                        Text("端口需为 0~65535 之间的整数")
                            .font(.caption)
                            .foregroundStyle(GlassTheme.coral)
                    }

                    Button { save() } label: {
                        Label("保存到节点池", systemImage: "checkmark.circle.fill")
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 2)
                    }
                    .glassButton(prominent: true, tint: GlassTheme.accent)
                    .disabled(!canSave)
                }
            }
            .glassSheetNavigation("手动添加节点") { dismiss() }
        }
    }

    private func save() {
        guard let portNum = UInt16(port), !name.isEmpty, !host.isEmpty else { return }
        onAdd(ProxyNode(
            name: name,
            protocolType: proto.rawValue,
            host: host,
            port: portNum,
            username: username,
            password: password
        ))
        dismiss()
    }
}

// MARK: - Add Rule Sheet

private struct PresetAppItem: Identifiable {
    let name: String
    let bundleId: String
    var id: String { bundleId }
}

private struct PresetAppCategory: Identifiable {
    let title: String
    let icon: String
    let items: [PresetAppItem]
    var id: String { title }
}

struct AddRuleSheet: View {
    @Environment(\.dismiss) private var dismiss
    let nodes: [ProxyNode]
    @State private var displayName = ""
    @State private var bundleId = ""
    @State private var selectedMode: RouteMode = .rule
    @State private var selectedNodeId = AppRouteConstants.directNodeId
    @State private var searchText = ""
    let onAdd: (AppSplitRule) -> Void

    private let presetCategories: [PresetAppCategory] = [
        PresetAppCategory(title: "AI 工具", icon: "sparkles", items: [
            PresetAppItem(name: "ChatGPT", bundleId: "com.openai.chat"),
            PresetAppItem(name: "Claude", bundleId: "com.anthropic.claude"),
            PresetAppItem(name: "Gemini", bundleId: "com.google.gemini"),
            PresetAppItem(name: "Grok", bundleId: "ai.x.GrokApp"),
            PresetAppItem(name: "Muse", bundleId: "com.facebook.hatch"),
            PresetAppItem(name: "Antigravity", bundleId: "com.google.Antigravity")
        ]),
        PresetAppCategory(title: "社交与通讯", icon: "bubble.left.and.bubble.right.fill", items: [
            PresetAppItem(name: "Telegram", bundleId: "ph.telegra.Telegraph"),
            PresetAppItem(name: "X (Twitter)", bundleId: "com.atebits.Tweetie2"),
            PresetAppItem(name: "Discord", bundleId: "com.hammerandchisel.discord"),
            PresetAppItem(name: "WhatsApp", bundleId: "net.whatsapp.WhatsApp"),
            PresetAppItem(name: "Instagram", bundleId: "com.burbn.instagram"),
            PresetAppItem(name: "Threads", bundleId: "com.burbn.barcelona"),
            PresetAppItem(name: "Reddit", bundleId: "com.reddit.Reddit")
        ]),
        PresetAppCategory(title: "影音与娱乐", icon: "play.tv.fill", items: [
            PresetAppItem(name: "YouTube", bundleId: "com.google.ios.youtube"),
            PresetAppItem(name: "TikTok", bundleId: "com.zhiliaoapp.musically")
        ]),
        PresetAppCategory(title: "浏览器", icon: "safari.fill", items: [
            PresetAppItem(name: "Safari", bundleId: "com.apple.mobilesafari"),
            PresetAppItem(name: "Chrome", bundleId: "com.google.chrome.ios"),
            PresetAppItem(name: "Edge", bundleId: "com.microsoft.msedge")
        ])
    ]

    private var filteredCategories: [PresetAppCategory] {
        let kw = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !kw.isEmpty else { return presetCategories }
        return presetCategories.compactMap { category in
            let matched = category.items.filter {
                $0.name.lowercased().contains(kw) || $0.bundleId.lowercased().contains(kw)
            }
            return matched.isEmpty ? nil : PresetAppCategory(title: category.title, icon: category.icon, items: matched)
        }
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color(uiColor: .systemGroupedBackground)
                sheetScroll {
                    GlassSheetHeader(
                        icon: "arrow.triangle.branch",
                        title: "创建独立分流",
                        message: "从下方预设快速选择，或直接填写任意目标 App 的 Bundle ID。",
                        tint: GlassTheme.accent
                    )

                    GlassCard {
                        VStack(alignment: .leading, spacing: 13) {
                            GlassSectionHeader("路由绑定", icon: "link", iconColor: .orange)
                            TextField("显示名称（留空则用 Bundle ID）", text: $displayName)
                                .glassField()
                            TextField("Bundle ID，例如 com.example.app", text: $bundleId)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .font(.callout.monospaced())
                                .glassField()

                            VStack(alignment: .leading, spacing: 7) {
                                fieldLabel("分流模式")
                                GlassSegmentedControl(
                                    options: [
                                        .init(value: RouteMode.direct, title: "直连", icon: "network"),
                                        .init(value: RouteMode.rule, title: "规则分流", icon: "list.bullet.rectangle"),
                                        .init(value: RouteMode.global, title: "全部代理", icon: "bolt.shield")
                                    ],
                                    selection: $selectedMode,
                                    tint: GlassTheme.accent
                                )
                                .onChange(of: selectedMode) { _, newMode in
                                    if newMode == .direct {
                                        selectedNodeId = AppRouteConstants.directNodeId
                                    } else if selectedNodeId == AppRouteConstants.directNodeId, let first = nodes.first {
                                        selectedNodeId = first.id
                                    }
                                }
                            }

                            if selectedMode != .direct {
                                VStack(alignment: .leading, spacing: 7) {
                                    fieldLabel(selectedMode == .rule ? "命中代理规则时的出站节点" : "全部流量出站节点")
                                    targetNodeMenu
                                }
                            }
                        }
                    }

                    HStack {
                        Label("常用应用预设", systemImage: "square.grid.2x2.fill")
                            .font(.headline)
                        Spacer()
                        Text("\(filteredCategories.reduce(0) { $0 + $1.items.count }) 个")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 2)

                    HStack(spacing: 10) {
                        Image(systemName: "magnifyingglass")
                            .foregroundStyle(.secondary)
                        TextField("搜索预设应用或 Bundle ID", text: $searchText)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        if !searchText.isEmpty {
                            Button { searchText = "" } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .glassField()

                    if filteredCategories.isEmpty {
                        GlassCard {
                            GlassEmptyState(icon: "magnifyingglass", title: "没有匹配的预设", message: "你可以在上方直接输入 Bundle ID 保存。", color: .orange)
                        }
                    } else {
                        ForEach(filteredCategories) { category in
                            VStack(alignment: .leading, spacing: 10) {
                                Label(category.title, systemImage: category.icon)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 3)

                                LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                                    ForEach(category.items) { item in
                                        presetTile(item)
                                    }
                                }
                            }
                        }
                    }

                    Button { save() } label: {
                        Label("保存分流规则", systemImage: "checkmark.circle.fill")
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 2)
                    }
                    .glassButton(prominent: true)
                    .disabled(bundleId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .glassSheetNavigation("添加应用规则") { dismiss() }
            .onAppear {
                if let first = nodes.first {
                    selectedNodeId = first.id
                } else {
                    selectedMode = .direct
                    selectedNodeId = AppRouteConstants.directNodeId
                }
            }
        }
    }

    private var targetNodeMenu: some View {
        Menu {
            Button { selectedNodeId = AppRouteConstants.directNodeId } label: {
                Label("直连 (DIRECT)", systemImage: selectedNodeId == AppRouteConstants.directNodeId ? "checkmark.circle.fill" : "network")
            }
            ForEach(nodes) { node in
                Button { selectedNodeId = node.id } label: {
                    HStack {
                        Text("\(node.name) [\(node.protocolType)]")
                        if selectedNodeId == node.id { Image(systemName: "checkmark") }
                    }
                }
            }
        } label: {
            HStack(spacing: 8) {
                Circle()
                    .fill(selectedNodeId == AppRouteConstants.directNodeId ? Color.secondary : GlassTheme.accent)
                    .frame(width: 8, height: 8)
                Text(selectedNodeLabel)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Spacer()
                Image(systemName: "chevron.up.chevron.down")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(.secondary)
            }
            .padding(13)
            .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private var selectedNodeLabel: String {
        if selectedNodeId == AppRouteConstants.directNodeId { return "直连 (DIRECT)" }
        guard let node = nodes.first(where: { $0.id == selectedNodeId }) else { return selectedNodeId }
        return "\(node.name) [\(node.protocolType)]"
    }

    private func presetTile(_ item: PresetAppItem) -> some View {
        let selected = bundleId.caseInsensitiveCompare(item.bundleId) == .orderedSame
        return Button {
            displayName = item.name
            bundleId = item.bundleId
        } label: {
            HStack(spacing: 10) {
                Image(systemName: presetIcon(for: item.bundleId))
                    .font(.subheadline)
                    .foregroundStyle(selected ? GlassTheme.accent : Color.secondary)
                    .frame(width: 30, height: 30)
                    .background(Color(uiColor: .tertiarySystemFill), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                VStack(alignment: .leading, spacing: 3) {
                    Text(item.name)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(item.bundleId)
                        .font(.system(size: 9).monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(11)
            .frame(maxWidth: .infinity)
            .background(selected ? GlassTheme.accent.opacity(0.10) : Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(selected ? GlassTheme.accent.opacity(0.55) : Color.clear, lineWidth: 1)
            }
        }
        .buttonStyle(.plain)
    }

    private func save() {
        let trimmedBundle = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedBundle.isEmpty else { return }
        let trimmedName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        let title = trimmedName.isEmpty ? trimmedBundle : trimmedName
        let finalNodeId = selectedMode == .direct ? AppRouteConstants.directNodeId : selectedNodeId
        let finalMode: RouteMode = finalNodeId == AppRouteConstants.directNodeId ? .direct : selectedMode
        onAdd(AppSplitRule(displayName: title, bundleId: trimmedBundle, targetNodeId: finalNodeId, routeMode: finalMode, enabled: true))
        dismiss()
    }

    private func presetIcon(for bundleId: String) -> String {
        let lower = bundleId.lowercased()
        if lower.contains("safari") || lower.contains("chrome") || lower.contains("msedge") { return "globe" }
        if lower.contains("telegraph") { return "paperplane.fill" }
        if lower.contains("youtube") { return "play.fill" }
        if lower.contains("musically") { return "music.note" }
        if lower.contains("openai") || lower.contains("claude") || lower.contains("gemini") || lower.contains("grok") || lower.contains("hatch") || lower.contains("antigravity") { return "sparkles" }
        if lower.contains("discord") { return "headphones" }
        if lower.contains("whatsapp") { return "phone.fill" }
        if lower.contains("instagram") { return "camera.fill" }
        if lower.contains("reddit") { return "flame.fill" }
        return "bubble.left.fill"
    }

    private func presetColor(for bundleId: String) -> Color {
        let lower = bundleId.lowercased()
        if lower.contains("safari") || lower.contains("chrome") { return .blue }
        if lower.contains("telegraph") { return .cyan }
        if lower.contains("youtube") { return .red }
        if lower.contains("musically") || lower.contains("instagram") { return .pink }
        if lower.contains("openai") || lower.contains("claude") || lower.contains("gemini") || lower.contains("grok") { return .purple }
        return GlassTheme.accent
    }
}
