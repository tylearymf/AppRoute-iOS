import SwiftUI

struct ManageEngineSettingsSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL

    let initialSource: MDMAppSourceConfig
    let onSaveSource: (MDMAppSourceConfig) -> Void
    let onAppsSynced: ([ManageEngineAppItem], Int) -> Void

    @State private var source: MDMAppSourceConfig
    @State private var clientSecret: String = ""
    @State private var apiKey: String = ""
    @State private var authCodeInput: String = ""

    @State private var isWorking = false
    @State private var statusMessage: String = ""
    @State private var statusIsError = false
    @State private var devices: [MDMDeviceSummary] = []
    @State private var deviceSearch = ""
    @State private var syncedApps: [ManageEngineAppItem] = []

    init(
        initialSource: MDMAppSourceConfig,
        onSaveSource: @escaping (MDMAppSourceConfig) -> Void,
        onAppsSynced: @escaping ([ManageEngineAppItem], Int) -> Void
    ) {
        self.initialSource = initialSource
        self.onSaveSource = onSaveSource
        self.onAppsSynced = onAppsSynced
        _source = State(initialValue: initialSource)
    }

    private var hasSavedRefreshToken: Bool {
        !ManageEngineKeychain.read(key: "refreshToken").isEmpty
    }

    private var filteredDevices: [MDMDeviceSummary] {
        let currentName = UIDevice.current.name.lowercased()
        let base = devices.filter {
            deviceSearch.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
            $0.name.lowercased().contains(deviceSearch.lowercased()) ||
            $0.model.lowercased().contains(deviceSearch.lowercased())
        }
        return base.sorted { lhs, rhs in
            if (lhs.deviceId == source.deviceId) != (rhs.deviceId == source.deviceId) {
                return lhs.deviceId == source.deviceId
            }
            let lMatch = !currentName.isEmpty && lhs.name.lowercased() == currentName
            let rMatch = !currentName.isEmpty && rhs.name.lowercased() == currentName
            if lMatch != rMatch { return lMatch }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    GlassCard {
                        VStack(alignment: .leading, spacing: 12) {
                            GlassSectionHeader("认证方式", subtitle: "密钥仅保存在本机 Keychain，不会上传", icon: "lock.shield.fill")
                            GlassSegmentedControl(
                                options: [
                                    .init(value: "cloud", title: "云端版 OAuth"),
                                    .init(value: "onprem", title: "本地部署 API Key")
                                ],
                                selection: $source.authType
                            )
                            Text("当前手机型号：\(UIDevice.current.model)，设备名：\(UIDevice.current.name)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if source.authType == "cloud" {
                        cloudCard
                    } else {
                        onPremCard
                    }

                    devicePickerCard
                    statusCard
                }
                .padding(16)
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationTitle("MDM 数据源设置")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") {
                        saveSecretsAndSource()
                        dismiss()
                    }
                }
            }
            .onAppear {
                clientSecret = ManageEngineKeychain.read(key: "clientSecret")
                apiKey = ManageEngineKeychain.read(key: "apiKey")
            }
        }
    }

    private var cloudCard: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                Label("ManageEngine 云端 OAuth", systemImage: "cloud.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(GlassTheme.accent)

                VStack(alignment: .leading, spacing: 4) {
                    Text("① 准备 Zoho Self Client 凭据")
                        .font(.caption.weight(.semibold))
                    Text("前往 api-console.zoho.com → Add Client → Self Client，拿到 Client ID / Client Secret。权限范围只需只读 MDMOnDemand.MDMInventory.READ。")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Link("打开 Zoho API 控制台", destination: URL(string: "https://api-console.zoho.com/")!)
                        .font(.caption)
                }

                fieldRow("Client ID") {
                    TextField("1000.xxxxxxxxxxxx", text: $source.clientId)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                fieldRow("Client Secret") {
                    SecureField("Client Secret", text: $clientSecret)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                fieldRow("Redirect URI（须与 Self Client 里一致）") {
                    TextField("https://www.manageengine.com", text: $source.redirectUri)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                }
                fieldRow("Cloud API 根地址") {
                    TextField("https://www.manageengine.com", text: $source.cloudBaseURL)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                }

                Button {
                    saveSecretsAndSource()
                    if let url = ManageEngineAPIClient.shared.makeAuthorizationURL(config: source) {
                        openURL(url)
                        statusIsError = false
                        statusMessage = "已在 Safari 打开授权页。登录同意后复制浏览器地址栏完整链接回来粘贴（授权码 60 秒内有效）。"
                    } else {
                        statusIsError = true
                        statusMessage = "请先填写有效的 Client ID"
                    }
                } label: {
                    Label("1. 保存并打开 Zoho 授权页", systemImage: "safari")
                        .frame(maxWidth: .infinity)
                }
                .glassButton(prominent: true, tint: GlassTheme.accent)
                .disabled(isWorking)

                VStack(alignment: .leading, spacing: 6) {
                    Text("② 粘贴跳转后的完整链接（或 code 参数）")
                        .font(.caption.weight(.semibold))
                    TextField("粘贴 https://...?code=1000.xxx 或直接粘贴 code", text: $authCodeInput, axis: .vertical)
                        .textFieldStyle(.roundedBorder)
                        .lineLimit(2...4)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button {
                        exchangeCode()
                    } label: {
                        Label("2. 兑换访问令牌", systemImage: "key.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .glassButton(tint: GlassTheme.accent)
                    .disabled(isWorking || authCodeInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                HStack {
                    Image(systemName: hasSavedRefreshToken ? "checkmark.circle.fill" : "circle.dashed")
                        .foregroundStyle(hasSavedRefreshToken ? GlassTheme.mint : Color.secondary)
                    Text(hasSavedRefreshToken ? "已保存长期 refresh_token，后续自动刷新令牌" : "尚未兑换长期令牌（或仅存于本机）")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var onPremCard: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                Label("本地部署服务器", systemImage: "server.rack")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(GlassTheme.accent)
                Text("在 MDM 控制台「管理 → API Key 生成」中生成 Third-party App Key，勾选 Devices / Inventory 的只读权限。")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                fieldRow("服务器地址") {
                    TextField("https://mdm.example.com:8443", text: $source.onPremServerURL)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                }
                fieldRow("API Key") {
                    SecureField("API Key", text: $apiKey)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
            }
        }
    }

    private var devicePickerCard: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 10) {
                GlassSectionHeader(
                    "选择要同步的 iPhone",
                    subtitle: source.deviceId.isEmpty ? "尚未选择设备" : "当前已选：\(source.deviceName.isEmpty ? source.deviceId : source.deviceName)",
                    icon: "iphone"
                ) {
                    if !source.deviceId.isEmpty {
                        Text("ID \(source.deviceId)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }

                Button {
                    saveSecretsAndSource()
                    loadDevices()
                } label: {
                    Label(devices.isEmpty ? "保存设置并拉取设备列表" : "重新拉取设备列表", systemImage: "arrow.clockwise")
                        .frame(maxWidth: .infinity)
                }
                .glassButton(prominent: true, tint: GlassTheme.accent)
                .disabled(isWorking)

                if !devices.isEmpty {
                    TextField("按设备名或型号筛选…", text: $deviceSearch)
                        .textFieldStyle(.roundedBorder)
                        .font(.caption)

                    VStack(spacing: 0) {
                        ForEach(Array(filteredDevices.prefix(80).enumerated()), id: \.element.id) { idx, dev in
                            Button {
                                selectDevice(dev)
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: source.deviceId == dev.deviceId ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(source.deviceId == dev.deviceId ? GlassTheme.mint : Color.secondary)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(dev.name)
                                            .font(.caption.weight(.medium))
                                            .foregroundStyle(.primary)
                                        Text(dev.subtitle.isEmpty ? dev.deviceId : dev.subtitle)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                }
                                .padding(.vertical, 8)
                            }
                            .buttonStyle(.plain)
                            if idx < min(filteredDevices.count, 80) - 1 {
                                Divider().overlay(Color.primary.opacity(0.06))
                            }
                        }
                    }
                }

                if !source.deviceId.isEmpty {
                    Button {
                        saveSecretsAndSource()
                        syncApps()
                    } label: {
                        Label("从 ManageEngine 同步该设备应用列表", systemImage: "square.and.arrow.down")
                            .frame(maxWidth: .infinity)
                    }
                    .glassButton(tint: GlassTheme.accent)
                    .disabled(isWorking)
                }
            }
        }
    }

    private var statusCard: some View {
        Group {
            if isWorking || !statusMessage.isEmpty {
                GlassCard {
                    HStack(alignment: .top, spacing: 10) {
                        if isWorking {
                            ProgressView()
                                .padding(.top, 2)
                        } else {
                            Image(systemName: statusIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                                .foregroundStyle(statusIsError ? .orange : GlassTheme.mint)
                        }
                        Text(statusMessage)
                            .font(.caption)
                            .foregroundStyle(.primary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
    }

    private func fieldRow<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            content()
        }
    }

    private func saveSecretsAndSource() {
        ManageEngineKeychain.save(clientSecret, key: "clientSecret")
        ManageEngineKeychain.save(apiKey, key: "apiKey")
        onSaveSource(source)
    }

    private func loadDevices() {
        isWorking = true
        statusMessage = ""
        statusIsError = false
        let snapshot = source
        Task { @MainActor in
            do {
                let list = try await ManageEngineAPIClient.shared.fetchDevices(config: snapshot)
                devices = list
                isWorking = false
                statusIsError = false
                statusMessage = "成功拉取到 \(list.count) 台设备，请在下方点选本机对应的 iPhone。"
            } catch {
                isWorking = false
                statusIsError = true
                statusMessage = error.localizedDescription
            }
        }
    }

    private func selectDevice(_ dev: MDMDeviceSummary) {
        source.deviceId = dev.deviceId
        source.deviceName = dev.name
        saveSecretsAndSource()
        syncApps()
    }

    private func syncApps() {
        isWorking = true
        statusIsError = false
        statusMessage = "正在从 ManageEngine 同步应用列表…"
        let snapshot = source
        Task { @MainActor in
            do {
                let result = try await ManageEngineAPIClient.shared.fetchDeviceApps(config: snapshot)
                syncedApps = result.apps
                source.lastSyncAt = Date()
                onSaveSource(source)
                onAppsSynced(result.apps, result.skippedMissingIdentifier)
                isWorking = false
                statusIsError = false
                statusMessage = "同步完成：获取 \(result.apps.count) 个可用应用（跳过 \(result.skippedMissingIdentifier) 条无 Bundle ID 的条目）。"
            } catch {
                isWorking = false
                statusIsError = true
                statusMessage = error.localizedDescription
            }
        }
    }

    private func exchangeCode() {
        saveSecretsAndSource()
        isWorking = true
        statusIsError = false
        statusMessage = "正在兑换授权令牌…"
        let snapshot = source
        let codeText = authCodeInput
        Task { @MainActor in
            do {
                let resolvedAccounts = try await ManageEngineAPIClient.shared.exchangeAuthorizationCode(codeText, config: snapshot)
                source.oauthAccountsBaseURL = resolvedAccounts
                saveSecretsAndSource()
                authCodeInput = ""
                isWorking = false
                statusIsError = false
                statusMessage = "令牌兑换成功！现在点下方「保存设置并拉取设备列表」选择你的手机。"
            } catch {
                isWorking = false
                statusIsError = true
                statusMessage = error.localizedDescription
            }
        }
    }
}
