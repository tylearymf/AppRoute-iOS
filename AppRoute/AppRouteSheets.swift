import SwiftUI
import AppRouteCore

// MARK: - Import Subscription / Share Links Sheet
struct ImportSubscriptionSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var subURL: String
    @State private var rawContent = ""
    @State private var replaceExisting = true
    @State private var isLoading = false
    @State private var errorMsg: String?
    let onImport: ([ProxyNode], String?, Bool) -> Void

    init(initialURL: String, onImport: @escaping ([ProxyNode], String?, Bool) -> Void) {
        _subURL = State(initialValue: initialURL)
        self.onImport = onImport
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("方式 1：粘贴 Clash 订阅或单条分享链接") {
                    TextField("https://... 或 vmess:// / vless:// / trojan://", text: $subURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    Button {
                        fetchAndParseURL()
                    } label: {
                        HStack {
                            Text(isLoading ? "正在拉取并解析..." : "导入节点")
                            Spacer()
                            if isLoading { ProgressView() }
                        }
                    }
                    .disabled(subURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isLoading)
                }

                Section("方式 2：批量粘贴多行节点链接或 Clash YAML") {
                    TextEditor(text: $rawContent)
                        .frame(minHeight: 120)
                        .font(.caption.monospaced())
                    Button("解析并导入上方内容") {
                        parseText(rawContent, sourceURL: nil)
                    }
                    .disabled(rawContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isLoading)
                }

                Section {
                    Toggle("覆盖现有节点列表", isOn: $replaceExisting)
                }

                if let errorMsg {
                    Section("错误信息") {
                        Text(errorMsg)
                            .font(.caption)
                            .foregroundStyle(Color.red)
                    }
                }
            }
            .navigationTitle("导入订阅 / 节点")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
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
            Form {
                Section {
                    HStack {
                        if isScanning {
                            ProgressView()
                            Text("正在扫描 127.0.0.1:1~65535 并测试 Google 连通性…")
                                .font(.caption)
                                .foregroundStyle(Color.secondary)
                        } else {
                            Button {
                                startScan()
                            } label: {
                                Label(scannedOnce ? "重新全端口扫描" : "开始全端口扫描 (1~65535)", systemImage: "antenna.radiowaves.left.and.right")
                                    .font(.subheadline.weight(.medium))
                            }
                        }
                        Spacer()
                        if isScanning {
                            Button("取消", role: .destructive) {
                                ApproutecoreCancelLocalScan()
                            }
                            .font(.caption.weight(.semibold))
                        }
                    }
                } footer: {
                    Text("自动跳过本应用内嵌端口 10808；仅当端口支持 SOCKS5/HTTP 且实测可访问 https://www.google.com/generate_204 时才判定为可用 VPN 端口。")
                }

                if let errorMsg {
                    Section("提示") {
                        Text(errorMsg)
                            .font(.caption)
                            .foregroundStyle(Color.orange)
                    }
                }

                Section("可用 VPN 端口（已测通 Google）") {
                    if isScanning {
                        Text("扫描完成后将在此显示已测通的代理端口…")
                            .font(.caption)
                            .foregroundStyle(Color.secondary)
                    } else if verifiedVPNPorts.isEmpty {
                        Text(scannedOnce
                             ? "未检测到可访问 Google 的本机代理端口。说明当前 VPN 可能是纯 TUN 虚拟网卡模式（未开放本地端口），或当前节点无法连通 Google。"
                             : "请先开启需要协同使用的 VPN 客户端，再开始扫描。")
                            .font(.caption)
                            .foregroundStyle(Color.secondary)
                    } else {
                        ForEach(verifiedVPNPorts) { item in
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Text("127.0.0.1:\(item.port)")
                                        .font(.subheadline.bold().monospaced())
                                    Text(item.protocolType)
                                        .font(.caption2.bold())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.green.opacity(0.18), in: Capsule())
                                        .foregroundStyle(Color.green)
                                    Spacer()
                                    if item.latencyMs > 0 {
                                        Text("\(item.latencyMs) ms")
                                            .font(.caption.monospacedDigit().weight(.semibold))
                                            .foregroundStyle(item.latencyMs < 400 ? Color.green : Color.orange)
                                    }
                                }
                                Text(item.detail)
                                    .font(.caption2)
                                    .foregroundStyle(Color.secondary)
                                HStack {
                                    Button("添加并设为默认回退") {
                                        let proto = item.recommendedProto == "HTTP" ? "HTTP" : "SOCKS5"
                                        let node = ProxyNode(
                                            id: "local-\(item.port)",
                                            name: "本机VPN (\(item.port))",
                                            protocolType: proto,
                                            host: "127.0.0.1",
                                            port: UInt16(item.port)
                                        )
                                        onSelect(node, true)
                                        dismiss()
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.small)

                                    Button("仅添加节点") {
                                        let proto = item.recommendedProto == "HTTP" ? "HTTP" : "SOCKS5"
                                        let node = ProxyNode(
                                            id: "local-\(item.port)",
                                            name: "本机VPN (\(item.port))",
                                            protocolType: proto,
                                            host: "127.0.0.1",
                                            port: UInt16(item.port)
                                        )
                                        onSelect(node, false)
                                        dismiss()
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }

                if !otherOpenPorts.isEmpty {
                    Section {
                        DisclosureGroup(isExpanded: $showOtherOpenPorts) {
                            ForEach(otherOpenPorts) { item in
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("127.0.0.1:\(item.port)")
                                            .font(.caption.bold().monospaced())
                                        Text(item.detail)
                                            .font(.caption2)
                                            .foregroundStyle(Color.secondary)
                                    }
                                    Spacer()
                                    Text(item.authRequired ? "\(item.protocolType) 需认证" : item.protocolType)
                                        .font(.caption2.weight(.semibold))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.secondary.opacity(0.15), in: Capsule())
                                        .foregroundStyle(item.authRequired ? Color.orange : Color.secondary)
                                }
                            }
                        } label: {
                            Text("显示其他开放端口（\(otherOpenPorts.count) 个未通 Google / 需认证）")
                                .font(.caption)
                                .foregroundStyle(Color.secondary)
                        }
                    }
                }
            }
            .navigationTitle("扫描本机 VPN 端口")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") {
                        ApproutecoreCancelLocalScan()
                        dismiss()
                    }
                }
            }
            .onAppear {
                if !scannedOnce && !isScanning {
                    startScan()
                }
            }
            .onDisappear {
                ApproutecoreCancelLocalScan()
            }
        }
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

    var body: some View {
        NavigationStack {
            Form {
                TextField("节点名称（如：局域网 Clash）", text: $name)
                Picker("协议", selection: $proto) {
                    ForEach(ProxyProtocolType.allCases) { p in
                        Text(p.rawValue).tag(p)
                    }
                }
                TextField("服务器地址 (IP / 域名)", text: $host)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("端口", text: $port)
                    .keyboardType(.numberPad)
                TextField("用户名（可选）", text: $username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                SecureField("密码（可选）", text: $password)
            }
            .navigationTitle("手动添加节点")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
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
                    .disabled(name.isEmpty || host.isEmpty || UInt16(port) == nil)
                }
            }
        }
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
    let items: [PresetAppItem]
    var id: String { title }
}

struct AddRuleSheet: View {
    @Environment(\.dismiss) private var dismiss
    let nodes: [ProxyNode]
    @State private var displayName = ""
    @State private var bundleId = ""
    @State private var selectedNodeId = AppRouteConstants.directNodeId
    @State private var searchText = ""
    let onAdd: (AppSplitRule) -> Void

    private let presetCategories: [PresetAppCategory] = [
        PresetAppCategory(title: "AI 工具", items: [
            PresetAppItem(name: "ChatGPT", bundleId: "com.openai.chat"),
            PresetAppItem(name: "Claude", bundleId: "com.anthropic.claude"),
            PresetAppItem(name: "Gemini", bundleId: "com.google.gemini"),
            PresetAppItem(name: "Grok", bundleId: "ai.x.GrokApp"),
            PresetAppItem(name: "Muse", bundleId: "com.facebook.hatch"),
            PresetAppItem(name: "Antigravity", bundleId: "com.google.Antigravity")
        ]),
        PresetAppCategory(title: "社交与通讯", items: [
            PresetAppItem(name: "Telegram", bundleId: "ph.telegra.Telegraph"),
            PresetAppItem(name: "X (Twitter)", bundleId: "com.atebits.Tweetie2"),
            PresetAppItem(name: "Discord", bundleId: "com.hammerandchisel.discord"),
            PresetAppItem(name: "WhatsApp", bundleId: "net.whatsapp.WhatsApp"),
            PresetAppItem(name: "Instagram", bundleId: "com.burbn.instagram"),
            PresetAppItem(name: "Threads", bundleId: "com.burbn.barcelona"),
            PresetAppItem(name: "Reddit", bundleId: "com.reddit.Reddit")
        ]),
        PresetAppCategory(title: "影音与娱乐", items: [
            PresetAppItem(name: "YouTube", bundleId: "com.google.ios.youtube"),
            PresetAppItem(name: "TikTok", bundleId: "com.zhiliaoapp.musically")
        ]),
        PresetAppCategory(title: "浏览器", items: [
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
            return matched.isEmpty ? nil : PresetAppCategory(title: category.title, items: matched)
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("应用信息") {
                    TextField("显示名称", text: $displayName)
                    TextField("Bundle ID", text: $bundleId)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Picker("目标节点", selection: $selectedNodeId) {
                        Text("直连 (DIRECT)").tag(AppRouteConstants.directNodeId)
                        ForEach(nodes) { node in
                            Text("\(node.name) [\(node.protocolType)]").tag(node.id)
                        }
                    }
                }

                ForEach(filteredCategories) { category in
                    Section("快速预设 · \(category.title)") {
                        ForEach(category.items) { item in
                            Button {
                                displayName = item.name
                                bundleId = item.bundleId
                            } label: {
                                HStack {
                                    Text(item.name)
                                    Spacer()
                                    Text(item.bundleId)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(Color.secondary)
                                }
                            }
                        }
                    }
                }
            }
            .searchable(text: $searchText, prompt: "搜索预设应用或 Bundle ID")
            .navigationTitle("添加应用规则")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        guard !bundleId.isEmpty else { return }
                        let title = displayName.isEmpty ? bundleId : displayName
                        onAdd(AppSplitRule(displayName: title, bundleId: bundleId, targetNodeId: selectedNodeId, enabled: true))
                        dismiss()
                    }
                    .disabled(bundleId.isEmpty)
                }
            }
        }
    }
}
