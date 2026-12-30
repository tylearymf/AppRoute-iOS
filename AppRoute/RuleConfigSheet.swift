import SwiftUI
import UniformTypeIdentifiers
import AppRouteCore

private enum RuleInputMode: String, CaseIterable {
    case presets
    case url
    case text
}

private struct ParsedRuleStatsPayload: Codable {
    let stats: RuleStatsBody
    struct RuleStatsBody: Codable {
        let directCount: Int
        let proxyCount: Int
        let rejectCount: Int
        let ruleSetCount: Int
        let ruleSetSuccessCount: Int?
        let ruleSetFailedCount: Int?
        let hasGeoIPCN: Bool
    }
}

private struct RecommendedRuleSource: Identifiable {
    let id: String
    let title: String
    let subtitle: String
    let url: String?
    let badge: String
}

struct RuleConfigSheet: View {
    @Environment(\.dismiss) private var dismiss

    let currentProfileName: String
    let currentSourceURL: String
    let currentDirectCount: Int
    let currentProxyCount: Int
    let currentRejectCount: Int
    let currentHasGeoIPCN: Bool
    let onApply: (_ name: String, _ sourceURL: String?, _ compiledJSON: String, _ directCount: Int, _ proxyCount: Int, _ rejectCount: Int, _ hasGeoIPCN: Bool, _ failedRuleSets: Int) -> Void

    @State private var inputMode: RuleInputMode = .presets
    @State private var confURL: String
    @State private var rawConfText = ""
    @State private var isLoading = false
    @State private var loadingLabel = ""
    @State private var errorMsg: String?
    @State private var showFileImporter = false

    private let recommendedSources: [RecommendedRuleSource] = [
        RecommendedRuleSource(
            id: "builtin",
            title: "内置白名单 (sr_top500_whitelist)",
            subtitle: "离线内置 · Top 500 国内直连 + GEOIP,CN + 海外代理",
            url: nil,
            badge: "默认"
        ),
        RecommendedRuleSource(
            id: "whitelist-online",
            title: "在线同步白名单最新版",
            subtitle: "Johnshall 每日构建 sr_top500_whitelist.conf (~30 KB)",
            url: "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/sr_top500_whitelist.conf",
            badge: "推荐"
        ),
        RecommendedRuleSource(
            id: "lazy",
            title: "懒人规则集 (lazy.conf)",
            subtitle: "自动拉取并展开远程 RULE-SET（含常用流媒体/AI 分流）",
            url: "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/lazy.conf",
            badge: "全能"
        ),
        RecommendedRuleSource(
            id: "cnip",
            title: "极简国内 IP 直连 (sr_cnip.conf)",
            subtitle: "仅国内 IP 直连，其余全部代理，体积最小",
            url: "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/sr_cnip.conf",
            badge: "极简"
        ),
        RecommendedRuleSource(
            id: "whitelist-ad",
            title: "白名单 + 去广告 (sr_top500_whitelist_ad.conf)",
            subtitle: "白名单分流 + 广告拦截（约 2.4 MB，解析需数秒）",
            url: "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/sr_top500_whitelist_ad.conf",
            badge: "去广告"
        )
    ]

    init(
        currentProfileName: String,
        currentSourceURL: String,
        currentDirectCount: Int,
        currentProxyCount: Int,
        currentRejectCount: Int,
        currentHasGeoIPCN: Bool,
        onApply: @escaping (_ name: String, _ sourceURL: String?, _ compiledJSON: String, _ directCount: Int, _ proxyCount: Int, _ rejectCount: Int, _ hasGeoIPCN: Bool, _ failedRuleSets: Int) -> Void
    ) {
        self.currentProfileName = currentProfileName
        self.currentSourceURL = currentSourceURL
        self.currentDirectCount = currentDirectCount
        self.currentProxyCount = currentProxyCount
        self.currentRejectCount = currentRejectCount
        self.currentHasGeoIPCN = currentHasGeoIPCN
        self.onApply = onApply
        _confURL = State(initialValue: currentSourceURL)
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color(uiColor: .systemGroupedBackground)
                    .ignoresSafeArea()
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 18) {
                        GlassSheetHeader(
                            icon: "doc.text.magnifyingglass",
                            title: "小火箭分流规则集",
                            message: "兼容 Shadowrocket / Surge .conf 格式；设为「规则分流」的 App 共享此规则并走各自绑定的节点。",
                            tint: GlassTheme.accent
                        )

                        currentStatusCard

                        GlassSegmentedControl(
                            options: [
                                .init(value: RuleInputMode.presets, title: "内置/推荐", icon: "sparkles"),
                                .init(value: RuleInputMode.url, title: "链接导入", icon: "link"),
                                .init(value: RuleInputMode.text, title: "文本/文件", icon: "doc.badge.plus")
                            ],
                            selection: $inputMode,
                            tint: GlassTheme.accent
                        )

                        if isLoading {
                            GlassCard(tint: GlassTheme.cyan) {
                                HStack(spacing: 12) {
                                    ProgressView()
                                    Text(loadingLabel.isEmpty ? "正在拉取并编译规则…" : loadingLabel)
                                        .font(.subheadline.weight(.medium))
                                    Spacer()
                                }
                            }
                        }

                        switch inputMode {
                        case .presets:
                            presetsSection
                        case .url:
                            urlImportSection
                        case .text:
                            textAndFileSection
                        }

                        if let errorMsg {
                            GlassCard(padding: 14, tint: GlassTheme.coral) {
                                Label(errorMsg, systemImage: "exclamationmark.triangle.fill")
                                    .font(.caption)
                                    .foregroundStyle(GlassTheme.coral)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    .padding(.horizontal, 20)
                    .padding(.top, 8)
                    .padding(.bottom, 32)
                }
                .scrollDismissesKeyboard(.interactively)
            }
            .navigationTitle("分流规则配置")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.hidden, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    GlassCloseButton { dismiss() }
                }
            }
            .presentationDragIndicator(.visible)
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.plainText, .data],
                allowsMultipleSelection: false
            ) { result in
                handleFileImport(result)
            }
        }
    }

    private var currentStatusCard: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("当前生效规则")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if currentHasGeoIPCN {
                        GlassPill(text: "GEOIP,CN 已内置", color: GlassTheme.mint)
                    }
                }
                Text(currentProfileName)
                    .font(.subheadline.weight(.semibold))
                HStack(spacing: 12) {
                    statChip("直连", currentDirectCount, GlassTheme.mint)
                    statChip("代理", currentProxyCount, GlassTheme.accent)
                    statChip("拦截", currentRejectCount, GlassTheme.coral)
                }
            }
        }
    }

    private func statChip(_ label: String, _ count: Int, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text("\(count)")
                .font(.subheadline.bold().monospacedDigit())
                .foregroundStyle(color)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(color.opacity(0.08), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private var presetsSection: some View {
        VStack(spacing: 12) {
            ForEach(recommendedSources) { source in
                GlassCard(padding: 15) {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Text(source.title)
                                    .font(.subheadline.weight(.semibold))
                                GlassPill(text: source.badge, color: GlassTheme.accent)
                            }
                            Text(source.subtitle)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 8)
                        Button(source.url == nil ? "恢复" : "应用") {
                            if let url = source.url {
                                fetchAndCompile(urlString: url, profileName: source.title)
                            } else {
                                compileConfText("", profileName: source.title, sourceURL: nil, fetchRuleSets: false)
                            }
                        }
                        .glassButton(prominent: source.url == nil, tint: GlassTheme.accent)
                        .disabled(isLoading)
                    }
                }
            }
        }
    }

    private var urlImportSection: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                Text("小火箭 .conf 配置链接")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                TextField("https://.../Shadowrocket.conf", text: $confURL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .font(.callout.monospaced())
                    .glassField()

                Button {
                    let trimmed = confURL.trimmingCharacters(in: .whitespacesAndNewlines)
                    let name = URL(string: trimmed)?.lastPathComponent ?? "自定义规则"
                    fetchAndCompile(urlString: trimmed, profileName: name.isEmpty ? "自定义规则" : name)
                } label: {
                    Label("拉取并编译 .conf 配置", systemImage: "arrow.down.circle.fill")
                        .frame(maxWidth: .infinity)
                }
                .glassButton(prominent: true, tint: GlassTheme.accent)
                .disabled(confURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isLoading)

                Text("支持标准 [Rule] 段落（DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / GEOIP,CN / RULE-SET / FINAL）。")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var textAndFileSection: some View {
        VStack(spacing: 14) {
            GlassCard {
                VStack(alignment: .leading, spacing: 12) {
                    Button { showFileImporter = true } label: {
                        Label("从「文件」App 导入 .conf 文件", systemImage: "folder.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .glassButton(prominent: false, tint: GlassTheme.accent)
                    .disabled(isLoading)

                    Divider().overlay(Color.primary.opacity(0.08))

                    HStack {
                        Text("或直接粘贴 .conf / 规则文本")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("清空") { rawConfText = "" }
                            .font(.caption2.weight(.medium))
                            .disabled(rawConfText.isEmpty)
                    }

                    TextEditor(text: $rawConfText)
                        .scrollContentBackground(.hidden)
                        .frame(minHeight: 160)
                        .font(.caption.monospaced())
                        .padding(6)
                        .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                    Button {
                        compileConfText(rawConfText, profileName: "自定义粘贴规则", sourceURL: nil, fetchRuleSets: true)
                    } label: {
                        Label("解析并启用上方规则", systemImage: "wand.and.stars")
                            .frame(maxWidth: .infinity)
                    }
                    .glassButton(prominent: true, tint: GlassTheme.accent)
                    .disabled(rawConfText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isLoading)
                }
            }
        }
    }

    // MARK: - Actions

    private func fetchAndCompile(urlString: String, profileName: String) {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else {
            errorMsg = "配置链接格式无效，仅支持 http:// 或 https://"
            return
        }
        isLoading = true
        loadingLabel = "正在下载 \(profileName)…"
        errorMsg = nil
        var req = URLRequest(url: url, timeoutInterval: 25)
        req.setValue("Shadowrocket/2000", forHTTPHeaderField: "User-Agent")
        URLSession.shared.dataTask(with: req) { data, response, err in
            let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
            DispatchQueue.main.async {
                if let err {
                    isLoading = false
                    errorMsg = "下载失败: \(err.localizedDescription)"
                    return
                }
                if statusCode != 0 && !(200...299).contains(statusCode) {
                    isLoading = false
                    errorMsg = "规则服务器返回 HTTP \(statusCode)，未覆盖当前配置"
                    return
                }
                guard let data, let text = String(data: data, encoding: .utf8), !text.isEmpty else {
                    isLoading = false
                    errorMsg = "配置文件内容为空"
                    return
                }
                compileConfText(text, profileName: profileName, sourceURL: trimmed, fetchRuleSets: true)
            }
        }.resume()
    }

    private func handleFileImport(_ result: Result<[URL], Error>) {
        switch result {
        case .failure(let err):
            errorMsg = "读取文件失败: \(err.localizedDescription)"
        case .success(let urls):
            guard let fileURL = urls.first else { return }
            let accessed = fileURL.startAccessingSecurityScopedResource()
            defer { if accessed { fileURL.stopAccessingSecurityScopedResource() } }
            do {
                let text = try String(contentsOf: fileURL, encoding: .utf8)
                compileConfText(text, profileName: fileURL.lastPathComponent, sourceURL: nil, fetchRuleSets: true)
            } catch {
                errorMsg = "文件编码读取失败: \(error.localizedDescription)"
            }
        }
    }

    private func compileConfText(_ text: String, profileName: String, sourceURL: String?, fetchRuleSets: Bool) {
        isLoading = true
        loadingLabel = fetchRuleSets ? "正在编译规则并展开 RULE-SET…" : "正在编译内置规则…"
        errorMsg = nil
        DispatchQueue.global(qos: .userInitiated).async {
            var parseErr: NSError?
            let compiledJSON = ApproutecoreParseShadowrocketConf(text, fetchRuleSets, &parseErr)
            DispatchQueue.main.async {
                isLoading = false
                if let parseErr {
                    errorMsg = "规则解析失败: \(parseErr.localizedDescription)"
                    return
                }
                guard let data = compiledJSON.data(using: .utf8),
                      let parsed = try? JSONDecoder().decode(ParsedRuleStatsPayload.self, from: data) else {
                    errorMsg = "编译结果格式异常"
                    return
                }
                onApply(
                    profileName,
                    sourceURL,
                    compiledJSON,
                    parsed.stats.directCount,
                    parsed.stats.proxyCount,
                    parsed.stats.rejectCount,
                    parsed.stats.hasGeoIPCN,
                    parsed.stats.ruleSetFailedCount ?? 0
                )
                dismiss()
            }
        }
    }
}
