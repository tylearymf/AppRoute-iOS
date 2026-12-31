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
    @State private var sourceName = ""
    @State private var rawContent = ""
    @State private var replaceExisting = true
    @State private var isLoading = false
    @State private var errorMsg: String?
    @State private var inputMode: SubscriptionInputMode = .url
    @State private var previewResult: SubscriptionImportResult?
    @State private var pendingResult: SubscriptionImportResult?
    @State private var showAnomalyAlert = false
    let initialSources: [SubscriptionSource]
    let onImport: (SubscriptionImportResult) -> Void

    init(
        initialURL: String,
        initialSources: [SubscriptionSource] = [],
        onImport: @escaping (SubscriptionImportResult) -> Void
    ) {
        _subURL = State(initialValue: initialURL)
        self.initialSources = initialSources
        self.onImport = onImport
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color(uiColor: .systemGroupedBackground)
                    .ignoresSafeArea()
                sheetScroll {
                    GlassSheetHeader(
                        icon: "square.and.arrow.down",
                        title: "导入订阅或节点",
                        message: "支持多订阅来源、Clash YAML、Base64 与常见分享链接；自动识别套餐提示伪节点并合并重复节点。",
                        tint: GlassTheme.accent
                    )

                    GlassSegmentedControl(
                        options: [
                            .init(value: SubscriptionInputMode.url, title: "订阅链接", icon: "link"),
                            .init(value: SubscriptionInputMode.text, title: "批量文本", icon: "doc.on.clipboard")
                        ],
                        selection: $inputMode,
                        tint: GlassTheme.accent
                    )
                    .onChange(of: inputMode) { _, _ in previewResult = nil }

                    if inputMode == .url {
                        urlImportCard
                    } else {
                        textImportCard
                    }

                    if let previewResult {
                        analysisPreviewCard(previewResult)
                    }

                    if let errorMsg {
                        GlassCard(padding: 16, tint: GlassTheme.coral) {
                            Label(errorMsg, systemImage: "exclamationmark.triangle")
                                .font(.caption)
                                .foregroundStyle(GlassTheme.coral)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
            .glassSheetNavigation("导入订阅 / 节点") { dismiss() }
            .alert("本次节点数大幅减少", isPresented: $showAnomalyAlert) {
                Button("取消", role: .cancel) { pendingResult = nil }
                Button("仍然更新", role: .destructive) {
                    if let pendingResult { onImport(pendingResult) }
                    pendingResult = nil
                    dismiss()
                }
            } message: {
                if let result = pendingResult, let oldCount = previousNodeCount(for: result.sourceURL) {
                    Text("上次该订阅有 \(oldCount) 个节点，本次只有 \(result.nodes.count) 个。这可能是订阅临时异常，确定继续替换该来源的节点吗？")
                } else {
                    Text("确定继续导入吗？")
                }
            }
        }
    }

    private var urlImportCard: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                fieldLabel("订阅备注名（可选）")
                TextField("例如：机场 A · 主力订阅", text: $sourceName)
                    .glassField()

                fieldLabel("订阅地址或分享链接")
                TextField("https://... 或 vmess:// / vless:// / trojan://", text: $subURL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .font(.callout.monospaced())
                    .glassField()
                    .onChange(of: subURL) { _, _ in previewResult = nil }

                Button { fetchAndParseURL() } label: {
                    HStack(spacing: 8) {
                        if isLoading { ProgressView().controlSize(.small) }
                        Label(isLoading ? "正在拉取并分析…" : "拉取并分析", systemImage: "arrow.down.circle")
                            .frame(maxWidth: .infinity)
                    }
                }
                .glassButton(prominent: true)
                .disabled(subURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isLoading)

                Text("http(s) 订阅作为独立来源管理：更新时只替换该来源的节点，不影响其他订阅和手动添加的节点。非 http(s) 链接按普通文本解析。")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var textImportCard: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    fieldLabel("多行分享链接或 Clash YAML")
                    Spacer()
                    Button("清空") { rawContent = ""; previewResult = nil }
                        .font(.caption)
                        .foregroundStyle(GlassTheme.accent)
                        .disabled(rawContent.isEmpty)
                }
                TextEditor(text: $rawContent)
                    .scrollContentBackground(.hidden)
                    .frame(minHeight: 150)
                    .font(.caption.monospaced())
                    .padding(6)
                    .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .onChange(of: rawContent) { _, _ in previewResult = nil }

                Button { analyzeText(rawContent, sourceURL: nil, userInfo: nil) } label: {
                    Label(isLoading ? "正在分析…" : "分析内容", systemImage: "doc.text.magnifyingglass")
                        .frame(maxWidth: .infinity)
                }
                .glassButton(prominent: true)
                .disabled(rawContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isLoading)

                Toggle(isOn: $replaceExisting) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("覆盖现有全部节点").font(.subheadline.weight(.medium))
                        Text(replaceExisting ? "确认后替换当前节点池（含所有来源）" : "合并导入并刷新同 ID 节点配置")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
                .tint(GlassTheme.accent)
            }
        }
    }

    private func analysisPreviewCard(_ result: SubscriptionImportResult) -> some View {
        GlassCard {
            GlassSectionHeader("解析体检报告", subtitle: "确认无误后才会写入节点池", icon: "checklist") {
                Button("重新分析") { previewResult = nil }
                    .font(.caption).foregroundStyle(.secondary)
            }
            HStack(spacing: 8) {
                reportStat("原始", result.rawCount)
                reportStat("有效", result.nodes.count)
                reportStat("过滤提示", result.filteredInfoCount)
                reportStat("合并重复", result.duplicateCount)
            }
            if let info = result.userInfo {
                Text("套餐用量：已用 \(formatGB(info.used))，共 \(formatGB(info.total))")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if result.filteredInfoCount > 0 || result.duplicateCount > 0 {
                Text("已自动隐藏流量/到期/官网提示条目，并合并同协议、同地址、同端口的重复节点。")
                    .font(.caption2).foregroundStyle(.secondary)
            }
            if let sourceURL = result.sourceURL, let oldCount = previousNodeCount(for: sourceURL), isSuspiciousDrop(from: oldCount, to: result.nodes.count) {
                Label("节点数较上次的 \(oldCount) 个明显减少，确认前请核对订阅是否正常。", systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Button {
                attemptImport(result)
            } label: {
                Text(result.sourceURL != nil ? "确认导入并加入订阅来源" : "确认导入")
                    .frame(maxWidth: .infinity)
            }
            .glassButton(prominent: true)
        }
    }

    private func reportStat(_ title: String, _ value: Int) -> some View {
        VStack(spacing: 4) {
            Text("\(value)").font(.headline.monospacedDigit())
            Text(title).font(.caption2).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 9)
        .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private func fetchAndParseURL() {
        let trimmed = subURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if !lower.hasPrefix("http://") && !lower.hasPrefix("https://") {
            analyzeText(trimmed, sourceURL: nil, userInfo: nil)
            return
        }
        guard let url = URL(string: trimmed), let scheme = url.scheme, !scheme.isEmpty else {
            errorMsg = "订阅链接格式无效"
            return
        }
        isLoading = true
        errorMsg = nil
        previewResult = nil
        var req = URLRequest(url: url, timeoutInterval: 20)
        req.setValue("clash.meta", forHTTPHeaderField: "User-Agent")
        URLSession.shared.dataTask(with: req) { data, response, err in
            let headerInfo: SubscriptionUserInfo?
            let httpError: String?
            if let http = response as? HTTPURLResponse {
                httpError = (http.statusCode >= 200 && http.statusCode < 300) ? nil : "订阅服务器返回 HTTP \(http.statusCode)"
                let header = http.value(forHTTPHeaderField: "subscription-userinfo") ?? ""
                headerInfo = header.isEmpty ? nil : SubscriptionUserInfo(header: header)
            } else {
                httpError = nil
                headerInfo = nil
            }
            DispatchQueue.main.async {
                self.isLoading = false
                if let err {
                    self.errorMsg = "网络请求失败: \(err.localizedDescription)"
                    return
                }
                if let httpError {
                    self.errorMsg = httpError
                    return
                }
                guard let data, let text = String(data: data, encoding: .utf8), !text.isEmpty else {
                    self.errorMsg = "订阅返回内容为空"
                    return
                }
                self.analyzeText(text, sourceURL: trimmed, userInfo: headerInfo)
            }
        }.resume()
    }

    private func analyzeText(_ text: String, sourceURL: String?, userInfo: SubscriptionUserInfo?) {
        isLoading = true
        errorMsg = nil
        previewResult = nil
        let fallbackName = defaultSourceName(for: sourceURL)
        let customName = sourceName.trimmingCharacters(in: .whitespacesAndNewlines)
        let shouldReplace = sourceURL != nil ? true : (inputMode == .text ? replaceExisting : false)
        DispatchQueue.global(qos: .userInitiated).async {
            var parseErr: NSError?
            let jsonStr = ApproutecoreAnalyzeSubscription(text, &parseErr)
            DispatchQueue.main.async {
                isLoading = false
                if let parseErr {
                    errorMsg = parseErr.localizedDescription
                    return
                }
                guard let data = jsonStr.data(using: .utf8),
                      let report = try? JSONDecoder().decode(SubscriptionAnalysisPayload.self, from: data),
                      !report.nodes.isEmpty else {
                    errorMsg = "解析结果为空"
                    return
                }
                let nodes = report.nodes.map {
                    ProxyNode(
                        id: $0.id, name: $0.name, protocolType: $0.protocolType,
                        host: $0.host, port: UInt16(clamping: $0.port), outboundJSON: $0.outboundJSON
                    )
                }
                previewResult = SubscriptionImportResult(
                    nodes: nodes,
                    sourceURL: sourceURL,
                    sourceName: customName.isEmpty ? fallbackName : customName,
                    replaceExisting: shouldReplace,
                    userInfo: userInfo,
                    rawCount: report.rawCount,
                    filteredInfoCount: report.filteredInfoCount,
                    duplicateCount: report.duplicateCount
                )
            }
        }
    }

    private func attemptImport(_ result: SubscriptionImportResult) {
        if let oldCount = previousNodeCount(for: result.sourceURL), isSuspiciousDrop(from: oldCount, to: result.nodes.count) {
            pendingResult = result
            showAnomalyAlert = true
        } else {
            onImport(result)
            dismiss()
        }
    }

    private func previousNodeCount(for sourceURL: String?) -> Int? {
        guard let sourceURL else { return nil }
        if let source = initialSources.first(where: { $0.url == sourceURL }) {
            return source.lastNodeCount > 0 ? source.lastNodeCount : nil
        }
        return nil
    }

    private func isSuspiciousDrop(from old: Int, to new: Int) -> Bool {
        guard old >= 10, new < old else { return false }
        return new <= old / 2 || (old - new >= 20 && Double(new) / Double(old) < 0.7)
    }

    private func defaultSourceName(for urlString: String?) -> String {
        if let urlString, let existing = initialSources.first(where: { $0.url == urlString }) {
            return existing.name
        }
        guard let urlString, let url = URL(string: urlString), let host = url.host else { return "分享链接导入" }
        return host
    }

    private func formatGB(_ bytes: Int64) -> String {
        String(format: "%.2f GB", Double(bytes) / 1_073_741_824)
    }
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
                    .ignoresSafeArea()
                sheetScroll {
                    GlassSheetHeader(
                        icon: "antenna.radiowaves.left.and.right",
                        title: "发现本机 VPN 端口",
                        message: "扫描 127.0.0.1 的 1~65535 端口，并实测 Google 204 连通性。",
                        tint: GlassTheme.accent
                    )

                    GlassCard {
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
                        GlassCard(padding: 16, tint: .orange) {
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
                        GlassCard(padding: 16) {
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
        GlassCard(padding: 18, tint: GlassTheme.mint) {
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

    private var parsedPort: UInt16? {
        let trimmed = port.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let value = UInt16(trimmed), value > 0 else { return nil }
        return value
    }

    private var canSave: Bool {
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        !host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        parsedPort != nil
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color(uiColor: .systemGroupedBackground)
                    .ignoresSafeArea()
                sheetScroll {
                    GlassSheetHeader(
                        icon: "server.rack",
                        title: "手动接入代理",
                        message: "适合添加局域网 Clash、软路由或本机监听的 SOCKS5 / HTTP 端口。",
                        tint: GlassTheme.accent
                    )

                    GlassCard {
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

                    if !port.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && parsedPort == nil {
                        Text("端口需为 1~65535 之间的整数")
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
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let portNum = parsedPort, !trimmedName.isEmpty, !trimmedHost.isEmpty else { return }
        onAdd(ProxyNode(
            name: trimmedName,
            protocolType: proto.rawValue,
            host: trimmedHost,
            port: portNum,
            username: trimmedUser,
            password: password
        ))
        dismiss()
    }
}

// MARK: - Add Rule Sheet
