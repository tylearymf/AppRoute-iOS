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
struct AddRuleSheet: View {
    @Environment(\.dismiss) private var dismiss
    let nodes: [ProxyNode]
    @State private var displayName = ""
    @State private var bundleId = ""
    @State private var selectedNodeId = AppRouteConstants.directNodeId
    let onAdd: (AppSplitRule) -> Void

    private let presets: [(String, String)] = [
        ("Safari", "com.apple.mobilesafari"),
        ("Chrome", "com.google.chrome.ios"),
        ("Edge", "com.microsoft.msedge"),
        ("Telegram", "ph.telegra.Telegraph"),
        ("TikTok", "com.zhiliaoapp.musically"),
        ("X (Twitter)", "com.atebits.Tweetie2"),
        ("YouTube", "com.google.ios.youtube"),
        ("ChatGPT", "com.openai.chat"),
        ("Claude", "com.anthropic.claude")
    ]

    var body: some View {
        NavigationStack {
            Form {
                Section("快速预设") {
                    ForEach(presets, id: \.1) { item in
                        Button {
                            displayName = item.0
                            bundleId = item.1
                        } label: {
                            HStack {
                                Text(item.0)
                                Spacer()
                                Text(item.1).font(.caption2.monospaced()).foregroundStyle(Color.secondary)
                            }
                        }
                    }
                }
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
            }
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
