import Foundation

/// Performs a real create/write/read/remove probe inside an App Group container.
/// `containerURL` alone can return a non-nil path for groups the sandbox later denies.
private func approuteProbeGroupWritable(_ group: String) -> Bool {
    let trimmed = group.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty,
          let dir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: trimmed) else {
        return false
    }
    let fm = FileManager.default
    do {
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: nil)
        let probeURL = dir.appendingPathComponent(".approute_rw_probe_\(UUID().uuidString)")
        let payload = Data("ok".utf8)
        try payload.write(to: probeURL, options: .atomic)
        defer { try? fm.removeItem(at: probeURL) }
        let readBack = try Data(contentsOf: probeURL)
        return readBack == payload
    } catch {
        return false
    }
}

public enum AppRouteConstants {
    private static func infoString(_ key: String, fallback: String) -> String {
        if let value = Bundle.main.object(forInfoDictionaryKey: key) as? String,
           !value.isEmpty,
           !value.hasPrefix("$(") {
            return value
        }
        return fallback
    }

    private static func readProvisionAppGroups() -> [String] {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url),
              let raw = String(data: data, encoding: .isoLatin1),
              let startRange = raw.range(of: "<?xml"),
              let endRange = raw.range(of: "</plist>") else {
            return []
        }
        let xml = String(raw[startRange.lowerBound..<endRange.upperBound])
        guard let xmlData = xml.data(using: .utf8),
              let plist = try? PropertyListSerialization.propertyList(from: xmlData, format: nil) as? [String: Any],
              let entitlements = plist["Entitlements"] as? [String: Any],
              let groups = entitlements["com.apple.security.application-groups"] as? [String] else {
            return []
        }
        return groups.filter { !$0.isEmpty }
    }

    private static func candidateAppGroups() -> [String] {
        var candidates: [String] = []
        let infoGroup = infoString("AppRouteAppGroupId", fallback: "")
        if !infoGroup.isEmpty && !infoGroup.hasPrefix("$(") {
            candidates.append(infoGroup)
        }
        for group in readProvisionAppGroups() where !candidates.contains(group) {
            candidates.append(group)
        }
        if !candidates.contains("group.com.approute.ios") {
            candidates.append("group.com.approute.ios")
        }
        return candidates
    }

    /// Resolves an App Group that passes an actual write probe, not just a non-nil containerURL.
    /// Keeps the Info.plist group first when it is genuinely writable so existing data stays reachable.
    public static let appGroupId: String = {
        let candidates = candidateAppGroups()
        for group in candidates where approuteProbeGroupWritable(group) {
            return group
        }
        return candidates.first ?? "group.com.approute.ios"
    }()

    /// Candidate App Group IDs for diagnostics display.
    public static func appGroupCandidatesForDiagnostics() -> [String] {
        candidateAppGroups()
    }

    public static let mainBundleId: String = {
        let currentId = Bundle.main.bundleIdentifier ?? ""
        if !currentId.isEmpty {
            if Bundle.main.bundleURL.pathExtension == "appex",
               let dot = currentId.lastIndex(of: ".") {
                return String(currentId[..<dot])
            }
            return currentId
        }
        return infoString("AppRouteMainBundleId", fallback: "com.approute.ios")
    }()

    public static let proxyExtensionBundleId: String = {
        if Bundle.main.bundleURL.pathExtension == "appex",
           let currentId = Bundle.main.bundleIdentifier,
           !currentId.isEmpty {
            return currentId
        }
        if let plugInsURL = Bundle.main.builtInPlugInsURL {
            let infoURL = plugInsURL
                .appendingPathComponent("AppRouteProxy.appex")
                .appendingPathComponent("Info.plist")
            if let plist = NSDictionary(contentsOf: infoURL),
               let bid = plist["CFBundleIdentifier"] as? String,
               !bid.isEmpty {
                return bid
            }
        }
        return infoString("AppRouteProxyBundleId", fallback: "com.approute.ios.proxy")
    }()

    public static let configFileName = "approute_config.json"
    public static let runtimeConfigFileName = "approute_runtime.json"
    public static let runtimeSingBoxFileName = "approute_singbox.json"
    public static let logFileName = "approute_logs.json"
    public static let diagnosticEventFileName = "approute_events.json"
    public static let extensionHeartbeatFileName = "approute_ext_heartbeat.json"
    public static let trafficUsageFileName = "approute_traffic_usage.json"
    public static let compiledRulesFileName = "approute_rules.json"
    public static let directNodeId = "DIRECT"
    public static let singBoxSecretPlaceholder = "__APPROUTE_SESSION_SECRET__"
    public static let defaultLocalSocksPort: UInt16 = 10808
    public static let maxFlowLogCount = 160
    public static let maxDiagnosticEventCount = 200

    public static var currentProcessSource: String {
        Bundle.main.bundleURL.pathExtension == "appex" ? "EXT" : "APP"
    }

    public static let marketingVersion: String = {
        infoString("CFBundleShortVersionString", fallback: "0.1")
    }()

    public static let buildNumber: String = {
        infoString("CFBundleVersion", fallback: "1")
    }()

    public static let buildRevision: String = {
        infoString("AppRouteBuildRevision", fallback: "")
    }()

    public static let buildTime: String = {
        infoString("AppRouteBuildTime", fallback: "")
    }()

    public static let versionDisplayString: String = {
        if !buildRevision.isEmpty {
            return "v\(marketingVersion) (\(buildNumber)) · \(buildRevision)"
        }
        return "v\(marketingVersion) (\(buildNumber))"
    }()

    public static let embeddedExtensionVersionDisplayString: String = {
        if Bundle.main.bundleURL.pathExtension == "appex" {
            return versionDisplayString
        }
        guard let plugInsURL = Bundle.main.builtInPlugInsURL else { return "-" }
        let infoURL = plugInsURL
            .appendingPathComponent("AppRouteProxy.appex")
            .appendingPathComponent("Info.plist")
        guard let plist = NSDictionary(contentsOf: infoURL) else { return "-" }
        let ver = (plist["CFBundleShortVersionString"] as? String) ?? marketingVersion
        let bld = (plist["CFBundleVersion"] as? String) ?? buildNumber
        let rev = ((plist["AppRouteBuildRevision"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !rev.isEmpty && !rev.hasPrefix("$(") {
            return "v\(ver) (\(bld)) · \(rev)"
        }
        return "v\(ver) (\(bld))"
    }()

    /// Masks private tokens/paths in subscription URLs for safe diagnostic logging and file export.
    public static func redactURL(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "-" }
        guard let comps = URLComponents(string: trimmed),
              let scheme = comps.scheme,
              let host = comps.host else {
            return trimmed.count > 18 ? String(trimmed.prefix(18)) + "***" : "***"
        }
        let portPart = comps.port.map { ":\($0)" } ?? ""
        let cleanPath = comps.path
        let maskedPath: String
        if cleanPath.isEmpty || cleanPath == "/" {
            maskedPath = cleanPath
        } else if cleanPath.count <= 10 {
            maskedPath = String(cleanPath.prefix(4)) + "***"
        } else {
            maskedPath = String(cleanPath.prefix(9)) + "***"
        }
        let queryHint = (comps.query?.isEmpty == false) ? "?***" : ""
        return "\(scheme)://\(host)\(portPart)\(maskedPath)\(queryHint)"
    }

    public static func formatMegabytes(_ bytes: UInt64) -> String {
        String(format: "%.1f MB", Double(bytes) / 1_048_576.0)
    }
}

public enum RouteMode: String, Codable, CaseIterable, Identifiable {
    case direct = "DIRECT"
    case global = "GLOBAL"
    case rule = "RULE"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .direct: return "直连"
        case .global: return "全部代理"
        case .rule: return "规则分流"
        }
    }
}

public enum ProxyProtocolType: String, Codable, CaseIterable, Identifiable {
    case socks5 = "SOCKS5"
    case httpConnect = "HTTP"

    public var id: String { rawValue }
}

public struct ProxyNode: Codable, Identifiable, Hashable {
    public var id: String
    public var name: String
    public var protocolType: String // "VLESS", "TROJAN", "SS", "VMESS", "HY2", "SOCKS5", "HTTP"
    public var host: String
    public var port: UInt16
    public var username: String
    public var password: String
    public var udpDisabled: Bool
    public var outboundJSON: String?
    public var subscriptionSourceId: String?

    private enum CodingKeys: String, CodingKey {
        case id, name, protocolType, host, port, username, password, udpDisabled, outboundJSON, subscriptionSourceId
    }

    /// Picks a sensible default proxy node, skipping leftover announcement/notice entries.
    public static func preferredDefault(from nodes: [ProxyNode]) -> ProxyNode? {
        let noticeKeywords = [
            "过滤", "条线路", "剩余流量", "流量剩余", "套餐到期", "到期时间", "有效期至",
            "官网", "官方网址", "订阅地址", "刷新订阅", "购买套餐", "续费", "expire", "remaining"
        ]
        return nodes.first(where: { node in
            let lower = node.name.lowercased()
            return !noticeKeywords.contains(where: { lower.contains($0) })
        }) ?? nodes.first
    }

    public init(
        id: String = UUID().uuidString,
        name: String,
        protocolType: String = "SOCKS5",
        host: String,
        port: UInt16,
        username: String = "",
        password: String = "",
        udpDisabled: Bool = false,
        outboundJSON: String? = nil,
        subscriptionSourceId: String? = nil
    ) {
        self.id = id
        self.name = name
        self.protocolType = protocolType
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.udpDisabled = udpDisabled
        self.outboundJSON = outboundJSON
        self.subscriptionSourceId = subscriptionSourceId
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        protocolType = try c.decodeIfPresent(String.self, forKey: .protocolType) ?? "SOCKS5"
        host = try c.decode(String.self, forKey: .host)
        port = try c.decode(UInt16.self, forKey: .port)
        username = try c.decodeIfPresent(String.self, forKey: .username) ?? ""
        password = try c.decodeIfPresent(String.self, forKey: .password) ?? ""
        udpDisabled = try c.decodeIfPresent(Bool.self, forKey: .udpDisabled) ?? false
        outboundJSON = try c.decodeIfPresent(String.self, forKey: .outboundJSON)
        subscriptionSourceId = try c.decodeIfPresent(String.self, forKey: .subscriptionSourceId)
    }

    public func resolvedSingBoxOutboundDict() -> [String: Any] {
        if let raw = outboundJSON,
           let data = raw.data(using: .utf8),
           var dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            dict["tag"] = id
            return dict
        }
        let upper = protocolType.uppercased()
        var dict: [String: Any] = [
            "tag": id,
            "type": upper == "HTTP" ? "http" : "socks",
            "server": host,
            "server_port": Int(port)
        ]
        if upper != "HTTP" {
            dict["version"] = "5"
        }
        if !username.isEmpty {
            dict["username"] = username
            dict["password"] = password
        }
        return dict
    }
}

public struct AppSplitRule: Codable, Identifiable, Hashable {
    public var id: String { bundleId }
    public var displayName: String
    public var bundleId: String
    public var targetNodeId: String // ProxyNode.id or AppRouteConstants.directNodeId
    public var routeMode: RouteMode
    public var enabled: Bool

    private enum CodingKeys: String, CodingKey {
        case displayName
        case bundleId
        case targetNodeId
        case routeMode
        case enabled
    }

    public init(
        displayName: String,
        bundleId: String,
        targetNodeId: String = AppRouteConstants.directNodeId,
        routeMode: RouteMode? = nil,
        enabled: Bool = true
    ) {
        self.displayName = displayName
        self.bundleId = bundleId
        self.targetNodeId = targetNodeId
        if let routeMode {
            self.routeMode = routeMode
        } else {
            self.routeMode = (targetNodeId == AppRouteConstants.directNodeId) ? .direct : .global
        }
        self.enabled = enabled
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.displayName = try c.decode(String.self, forKey: .displayName)
        self.bundleId = try c.decode(String.self, forKey: .bundleId)
        let tid = try c.decodeIfPresent(String.self, forKey: .targetNodeId) ?? AppRouteConstants.directNodeId
        self.targetNodeId = tid
        self.routeMode = try c.decodeIfPresent(RouteMode.self, forKey: .routeMode)
            ?? (tid == AppRouteConstants.directNodeId ? .direct : .global)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
    }
}

public struct SubscriptionUserInfo: Codable, Hashable {
    public var upload: Int64
    public var download: Int64
    public var total: Int64
    public var expire: Int64?

    public init(upload: Int64, download: Int64, total: Int64, expire: Int64? = nil) {
        self.upload = upload
        self.download = download
        self.total = total
        self.expire = expire
    }

    public var used: Int64 { upload + download }
    public var remaining: Int64 { max(0, total - used) }
    public var usedFraction: Double {
        guard total > 0 else { return 0 }
        return min(1, max(0, Double(used) / Double(total)))
    }

    public var expireDate: Date? {
        guard let expire, expire > 0 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(expire))
    }

    public init?(header raw: String) {
        var values: [String: Int64] = [:]
        let normalized = raw.replacingOccurrences(of: ";", with: ",")
        for part in normalized.split(separator: ",") {
            let pair = part.split(separator: "=", maxSplits: 1).map { String($0).trimmingCharacters(in: .whitespaces) }
            if pair.count == 2, let value = Int64(pair[1]) {
                values[pair[0].lowercased()] = value
            }
        }
        guard let upload = values["upload"], let download = values["download"] else { return nil }
        self.init(upload: upload, download: download, total: values["total"] ?? 0, expire: values["expire"])
    }
}

public struct SubscriptionSource: Codable, Identifiable, Hashable {
    public var id: String
    public var name: String
    public var url: String
    public var autoUpdate: Bool
    public var userInfo: SubscriptionUserInfo?
    public var statusLine: String?
    public var lastUpdatedAt: Date?
    public var lastNodeCount: Int
    public var lastFilteredCount: Int
    public var lastDuplicateCount: Int
    public var lastError: String?

    public init(
        id: String = UUID().uuidString,
        name: String,
        url: String,
        autoUpdate: Bool = true,
        userInfo: SubscriptionUserInfo? = nil,
        statusLine: String? = nil,
        lastUpdatedAt: Date? = nil,
        lastNodeCount: Int = 0,
        lastFilteredCount: Int = 0,
        lastDuplicateCount: Int = 0,
        lastError: String? = nil
    ) {
        self.id = id
        self.name = name
        self.url = url
        self.autoUpdate = autoUpdate
        self.userInfo = userInfo
        self.statusLine = statusLine
        self.lastUpdatedAt = lastUpdatedAt
        self.lastNodeCount = lastNodeCount
        self.lastFilteredCount = lastFilteredCount
        self.lastDuplicateCount = lastDuplicateCount
        self.lastError = lastError
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, url, autoUpdate, userInfo, statusLine, lastUpdatedAt, lastNodeCount
        case lastFilteredCount, lastDuplicateCount, lastError
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "订阅来源"
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        autoUpdate = try c.decodeIfPresent(Bool.self, forKey: .autoUpdate) ?? true
        userInfo = try c.decodeIfPresent(SubscriptionUserInfo.self, forKey: .userInfo)
        statusLine = try c.decodeIfPresent(String.self, forKey: .statusLine)
        lastUpdatedAt = try c.decodeIfPresent(Date.self, forKey: .lastUpdatedAt)
        lastNodeCount = try c.decodeIfPresent(Int.self, forKey: .lastNodeCount) ?? 0
        lastFilteredCount = try c.decodeIfPresent(Int.self, forKey: .lastFilteredCount) ?? 0
        lastDuplicateCount = try c.decodeIfPresent(Int.self, forKey: .lastDuplicateCount) ?? 0
        lastError = try c.decodeIfPresent(String.self, forKey: .lastError)
    }
}

public struct SubscriptionImportResult {
    public var nodes: [ProxyNode]
    public var sourceURL: String?
    public var sourceName: String
    public var replaceExisting: Bool
    public var userInfo: SubscriptionUserInfo?
    public var statusLine: String?
    public var rawCount: Int
    public var filteredInfoCount: Int
    public var duplicateCount: Int
    public var fetchMethodSummary: String?

    public init(
        nodes: [ProxyNode], sourceURL: String?, sourceName: String, replaceExisting: Bool,
        userInfo: SubscriptionUserInfo?, statusLine: String? = nil,
        rawCount: Int, filteredInfoCount: Int, duplicateCount: Int,
        fetchMethodSummary: String? = nil
    ) {
        self.nodes = nodes
        self.sourceURL = sourceURL
        self.sourceName = sourceName
        self.replaceExisting = replaceExisting
        self.userInfo = userInfo
        self.statusLine = statusLine
        self.rawCount = rawCount
        self.filteredInfoCount = filteredInfoCount
        self.duplicateCount = duplicateCount
        self.fetchMethodSummary = fetchMethodSummary
    }
}

/// App row model for the routing list, sourced from profile-bound VPN rules and tunnel observations.
public struct ManageEngineAppItem: Codable, Identifiable, Hashable {
    public var id: String { bundleId.lowercased() }
    public var bundleId: String
    public var name: String
    public var version: String?
    public var iconURL: String?
    public var appIdString: String?
    /// "apps" (repository/associated apps array) or "installed_apps" (installed inventory array)
    public var sourceGroup: String

    public init(bundleId: String, name: String, version: String? = nil, iconURL: String? = nil, appIdString: String? = nil, sourceGroup: String = "installed_apps") {
        self.bundleId = bundleId
        self.name = name
        self.version = version
        self.iconURL = iconURL
        self.appIdString = appIdString
        self.sourceGroup = sourceGroup
    }
}

public struct AppRouteConfig: Codable {
    public var isEnabled: Bool
    public var nodes: [ProxyNode]
    public var rules: [AppSplitRule]
    public var defaultNodeId: String
    public var defaultRouteMode: RouteMode
    public var rejectQUIC443: Bool
    public var subscriptionURL: String?
    public var subscriptionSources: [SubscriptionSource]
    public var subscriptionAutoUpdate: Bool
    public var ruleProfileName: String
    public var ruleSourceURL: String?
    public var ruleUpdatedAt: Date?
    public var ruleDirectCount: Int
    public var ruleProxyCount: Int
    public var ruleRejectCount: Int
    public var ruleHasGeoIPCN: Bool

    private enum CodingKeys: String, CodingKey {
        case isEnabled
        case nodes
        case rules
        case defaultNodeId
        case defaultRouteMode
        case rejectQUIC443
        case subscriptionURL
        case subscriptionSources
        case subscriptionAutoUpdate
        case ruleProfileName
        case ruleSourceURL
        case ruleUpdatedAt
        case ruleDirectCount
        case ruleProxyCount
        case ruleRejectCount
        case ruleHasGeoIPCN
    }

    public init(
        isEnabled: Bool = false,
        nodes: [ProxyNode],
        rules: [AppSplitRule],
        defaultNodeId: String = AppRouteConstants.directNodeId,
        defaultRouteMode: RouteMode = .direct,
        rejectQUIC443: Bool = true,
        subscriptionURL: String? = "",
        subscriptionSources: [SubscriptionSource] = [],
        subscriptionAutoUpdate: Bool = true,
        ruleProfileName: String = "内置白名单 (sr_top500_whitelist)",
        ruleSourceURL: String? = nil,
        ruleUpdatedAt: Date? = nil,
        ruleDirectCount: Int = 0,
        ruleProxyCount: Int = 0,
        ruleRejectCount: Int = 0,
        ruleHasGeoIPCN: Bool = true
    ) {
        self.isEnabled = isEnabled
        self.nodes = nodes
        self.rules = rules
        self.defaultNodeId = defaultNodeId
        self.defaultRouteMode = defaultRouteMode
        self.rejectQUIC443 = rejectQUIC443
        self.subscriptionURL = subscriptionURL
        self.subscriptionSources = subscriptionSources
        self.subscriptionAutoUpdate = subscriptionAutoUpdate
        self.ruleProfileName = ruleProfileName
        self.ruleSourceURL = ruleSourceURL
        self.ruleUpdatedAt = ruleUpdatedAt
        self.ruleDirectCount = ruleDirectCount
        self.ruleProxyCount = ruleProxyCount
        self.ruleRejectCount = ruleRejectCount
        self.ruleHasGeoIPCN = ruleHasGeoIPCN
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.isEnabled = try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? false
        self.nodes = try c.decodeIfPresent([ProxyNode].self, forKey: .nodes) ?? []
        self.rules = try c.decodeIfPresent([AppSplitRule].self, forKey: .rules) ?? []
        let defId = try c.decodeIfPresent(String.self, forKey: .defaultNodeId) ?? AppRouteConstants.directNodeId
        self.defaultNodeId = defId
        self.defaultRouteMode = try c.decodeIfPresent(RouteMode.self, forKey: .defaultRouteMode)
            ?? (defId == AppRouteConstants.directNodeId ? .direct : .global)
        self.rejectQUIC443 = try c.decodeIfPresent(Bool.self, forKey: .rejectQUIC443) ?? true
        self.subscriptionURL = try c.decodeIfPresent(String.self, forKey: .subscriptionURL)
        self.subscriptionSources = try c.decodeIfPresent([SubscriptionSource].self, forKey: .subscriptionSources) ?? []
        self.subscriptionAutoUpdate = try c.decodeIfPresent(Bool.self, forKey: .subscriptionAutoUpdate) ?? true
        self.ruleProfileName = try c.decodeIfPresent(String.self, forKey: .ruleProfileName) ?? "内置白名单 (sr_top500_whitelist)"
        self.ruleSourceURL = try c.decodeIfPresent(String.self, forKey: .ruleSourceURL)
        self.ruleUpdatedAt = try c.decodeIfPresent(Date.self, forKey: .ruleUpdatedAt)
        self.ruleDirectCount = try c.decodeIfPresent(Int.self, forKey: .ruleDirectCount) ?? 0
        self.ruleProxyCount = try c.decodeIfPresent(Int.self, forKey: .ruleProxyCount) ?? 0
        self.ruleRejectCount = try c.decodeIfPresent(Int.self, forKey: .ruleRejectCount) ?? 0
        self.ruleHasGeoIPCN = try c.decodeIfPresent(Bool.self, forKey: .ruleHasGeoIPCN) ?? true
    }

    public static func defaultConfig() -> AppRouteConfig {
        AppRouteConfig(
            isEnabled: false,
            nodes: [],
            rules: [
                AppSplitRule(displayName: "Safari", bundleId: "com.apple.mobilesafari", targetNodeId: AppRouteConstants.directNodeId, routeMode: .direct, enabled: true),
                AppSplitRule(displayName: "Chrome", bundleId: "com.google.chrome.ios", targetNodeId: AppRouteConstants.directNodeId, routeMode: .direct, enabled: true),
                AppSplitRule(displayName: "Edge", bundleId: "com.microsoft.msedge", targetNodeId: AppRouteConstants.directNodeId, routeMode: .direct, enabled: true),
                AppSplitRule(displayName: "Telegram", bundleId: "ph.telegra.Telegraph", targetNodeId: AppRouteConstants.directNodeId, routeMode: .direct, enabled: false)
            ],
            defaultNodeId: AppRouteConstants.directNodeId,
            defaultRouteMode: .direct,
            rejectQUIC443: true,
            subscriptionURL: ""
        )
    }

    /// Generates a base sing-box JSON config with dual SOCKS5 auth users per node:
    /// - "global:<node.id>" for full-proxy apps
    /// - "rule:<node.id>" for Shadowrocket rule-based split apps
    public func buildSingBoxConfigJSON(listenPort: UInt16, secret: String) -> String? {
        var users: [[String: String]] = []
        var outbounds: [[String: Any]] = [
            ["type": "direct", "tag": "direct"],
            ["type": "block", "tag": "block"]
        ]
        var routeRules: [[String: Any]] = []

        for node in nodes {
            users.append(["username": "global:\(node.id)", "password": secret])
            users.append(["username": "rule:\(node.id)", "password": secret])
            outbounds.append(node.resolvedSingBoxOutboundDict())
            routeRules.append([
                "auth_user": ["global:\(node.id)", "rule:\(node.id)"],
                "outbound": node.id
            ])
        }

        if users.isEmpty {
            users.append(["username": "__direct__", "password": secret])
        }

        let root: [String: Any] = [
            "log": [
                "disabled": true,
                "level": "error"
            ],
            "inbounds": [
                [
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": Int(listenPort),
                    "users": users
                ]
            ],
            "outbounds": outbounds,
            "route": [
                "rules": routeRules,
                "final": "direct"
            ]
        ]

        guard let data = try? JSONSerialization.data(withJSONObject: root, options: []),
              let str = String(data: data, encoding: .utf8) else {
            return nil
        }
        return str
    }

    /// Builds a minimal runtime snapshot for the 50MB-capped NetworkExtension:
    /// - `runtime`: only enabled rules + metadata for the 1–5 actually referenced nodes (no `outboundJSON`).
    /// - `singBoxJSON`: minimal sing-box config with ONLY those active outbounds + domestic IPv4 DNS.
    public func makeRuntimeSnapshot(
        rulesSignature: String,
        listenPort: UInt16 = AppRouteConstants.defaultLocalSocksPort,
        secretPlaceholder: String = AppRouteConstants.singBoxSecretPlaceholder
    ) -> (runtime: ExtensionRuntimeConfig, singBoxJSON: String) {
        let enabledRules = rules.filter(\.enabled)
        var activeNodeIDs = Set<String>()
        for r in enabledRules where r.routeMode != .direct && r.targetNodeId != AppRouteConstants.directNodeId {
            activeNodeIDs.insert(r.targetNodeId)
        }
        if defaultRouteMode != .direct && defaultNodeId != AppRouteConstants.directNodeId {
            activeNodeIDs.insert(defaultNodeId)
        }

        let activeProxyNodes = nodes.filter { activeNodeIDs.contains($0.id) }
        let runtimeNodes = activeProxyNodes.map {
            RuntimeProxyNode(
                id: $0.id,
                name: $0.name,
                protocolType: $0.protocolType,
                host: $0.host,
                port: $0.port,
                username: $0.username,
                password: $0.password,
                udpDisabled: $0.udpDisabled
            )
        }
        let runtimeRules = enabledRules.map {
            RuntimeAppRule(bundleId: $0.bundleId, targetNodeId: $0.targetNodeId, routeMode: $0.routeMode)
        }

        var users: [[String: String]] = []
        var outbounds: [[String: Any]] = [
            ["type": "direct", "tag": "direct"],
            ["type": "block", "tag": "block"]
        ]
        var routeRules: [[String: Any]] = []

        for node in activeProxyNodes {
            users.append(["username": "global:\(node.id)", "password": secretPlaceholder])
            users.append(["username": "rule:\(node.id)", "password": secretPlaceholder])
            outbounds.append(node.resolvedSingBoxOutboundDict())
            routeRules.append([
                "auth_user": ["global:\(node.id)", "rule:\(node.id)"],
                "outbound": node.id
            ])
        }

        if users.isEmpty {
            users.append(["username": "__direct__", "password": secretPlaceholder])
        }

        let singBoxRoot: [String: Any] = [
            "log": [
                "disabled": true,
                "level": "error"
            ],
            "dns": [
                "servers": [
                    [
                        "tag": "dns-cn",
                        "address": "223.5.5.5",
                        "detour": "direct"
                    ],
                    [
                        "tag": "dns-cn-backup",
                        "address": "119.29.29.29",
                        "detour": "direct"
                    ]
                ],
                "final": "dns-cn",
                "strategy": "ipv4_only"
            ],
            "inbounds": [
                [
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": Int(listenPort),
                    "users": users
                ]
            ],
            "outbounds": outbounds,
            "route": [
                "rules": routeRules,
                "final": "direct"
            ]
        ]

        let singBoxJSON: String
        if let data = try? JSONSerialization.data(withJSONObject: singBoxRoot, options: [.sortedKeys]),
           let str = String(data: data, encoding: .utf8) {
            singBoxJSON = str
        } else {
            singBoxJSON = "{}"
        }

        let runtime = ExtensionRuntimeConfig(
            isEnabled: isEnabled,
            rejectQUIC443: rejectQUIC443,
            defaultNodeId: defaultNodeId,
            defaultRouteMode: defaultRouteMode,
            totalNodeCount: nodes.count,
            activeNodes: runtimeNodes,
            activeRules: runtimeRules,
            rulesSignature: rulesSignature
        )
        return (runtime, singBoxJSON)
    }

    /// Removes orphaned `"历史导入节点"` (whose `subscriptionSourceId` no longer exists in `subscriptionSources`)
    /// and pre-multi-subscription untagged duplicate nodes (`subscriptionSourceId == nil && outboundJSON != nil`
    /// that duplicate an active subscription node), remapping any existing rule or default references seamlessly.
    public mutating func cleanupLegacyAndDuplicateNodes() -> (removedCount: Int, remappedCount: Int) {
        let validSourceIDs = Set(subscriptionSources.map(\.id))
        let activeSubNodes = nodes.filter { node in
            guard let sid = node.subscriptionSourceId else { return false }
            return validSourceIDs.contains(sid)
        }

        func endpointKey(_ node: ProxyNode) -> String {
            "\(node.protocolType.uppercased())|\(node.host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())|\(node.port)"
        }
        func nameKey(_ node: ProxyNode) -> String {
            node.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        }

        var activeByEndpoint: [String: String] = [:]
        var activeByName: [String: String] = [:]
        for node in activeSubNodes {
            let ep = endpointKey(node)
            if activeByEndpoint[ep] == nil { activeByEndpoint[ep] = node.id }
            let nm = nameKey(node)
            if !nm.isEmpty && activeByName[nm] == nil { activeByName[nm] = node.id }
        }

        var kept: [ProxyNode] = []
        var seenIDs = Set<String>()
        var seenStandaloneKeys = Set<String>()
        var remap: [String: String] = [:]
        var removedCount = 0

        for node in nodes {
            if let sid = node.subscriptionSourceId {
                if validSourceIDs.contains(sid) {
                    if !seenIDs.contains(node.id) {
                        seenIDs.insert(node.id)
                        kept.append(node)
                    } else {
                        removedCount += 1
                    }
                } else {
                    // Orphaned subscriptionSourceId ("历史导入节点") -> purge and remap if matching active node exists
                    removedCount += 1
                    if let replacement = activeByEndpoint[endpointKey(node)] ?? activeByName[nameKey(node)] {
                        remap[node.id] = replacement
                    }
                }
            } else if node.outboundJSON != nil {
                // Untagged URI/legacy imported node: remove if it duplicates an active subscription node
                if let replacement = activeByEndpoint[endpointKey(node)] ?? activeByName[nameKey(node)] {
                    removedCount += 1
                    remap[node.id] = replacement
                } else {
                    let standaloneKey = "\(endpointKey(node))|\(nameKey(node))"
                    if !seenIDs.contains(node.id) && !seenStandaloneKeys.contains(standaloneKey) {
                        seenIDs.insert(node.id)
                        seenStandaloneKeys.insert(standaloneKey)
                        kept.append(node)
                    } else {
                        removedCount += 1
                    }
                }
            } else {
                // Manual SOCKS5/HTTP or scanned local VPN port node -> always keep
                if !seenIDs.contains(node.id) {
                    seenIDs.insert(node.id)
                    kept.append(node)
                } else {
                    removedCount += 1
                }
            }
        }

        guard removedCount > 0 else { return (0, 0) }
        nodes = kept

        var remappedCount = 0
        if let mappedDefault = remap[defaultNodeId], seenIDs.contains(mappedDefault) {
            defaultNodeId = mappedDefault
            remappedCount += 1
        } else if defaultNodeId != AppRouteConstants.directNodeId && !seenIDs.contains(defaultNodeId) {
            defaultNodeId = AppRouteConstants.directNodeId
            defaultRouteMode = .direct
        }

        for idx in rules.indices {
            let tid = rules[idx].targetNodeId
            if let mapped = remap[tid], seenIDs.contains(mapped) {
                rules[idx].targetNodeId = mapped
                remappedCount += 1
            } else if tid != AppRouteConstants.directNodeId && !seenIDs.contains(tid) {
                rules[idx].targetNodeId = AppRouteConstants.directNodeId
                rules[idx].routeMode = .direct
            }
        }

        return (removedCount, remappedCount)
    }
}

public struct RuntimeProxyNode: Codable, Identifiable, Hashable {
    public var id: String
    public var name: String
    public var protocolType: String
    public var host: String
    public var port: UInt16
    public var username: String
    public var password: String
    public var udpDisabled: Bool

    public init(
        id: String,
        name: String,
        protocolType: String,
        host: String,
        port: UInt16,
        username: String = "",
        password: String = "",
        udpDisabled: Bool = false
    ) {
        self.id = id
        self.name = name
        self.protocolType = protocolType
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.udpDisabled = udpDisabled
    }
}

public struct RuntimeAppRule: Codable, Hashable {
    public var bundleId: String
    public var targetNodeId: String
    public var routeMode: RouteMode

    public init(bundleId: String, targetNodeId: String, routeMode: RouteMode) {
        self.bundleId = bundleId
        self.targetNodeId = targetNodeId
        self.routeMode = routeMode
    }
}

public struct ExtensionRuntimeConfig: Codable, Equatable {
    public var isEnabled: Bool
    public var rejectQUIC443: Bool
    public var defaultNodeId: String
    public var defaultRouteMode: RouteMode
    public var totalNodeCount: Int
    public var activeNodes: [RuntimeProxyNode]
    public var activeRules: [RuntimeAppRule]
    public var rulesSignature: String

    public init(
        isEnabled: Bool = false,
        rejectQUIC443: Bool = true,
        defaultNodeId: String = AppRouteConstants.directNodeId,
        defaultRouteMode: RouteMode = .direct,
        totalNodeCount: Int = 0,
        activeNodes: [RuntimeProxyNode] = [],
        activeRules: [RuntimeAppRule] = [],
        rulesSignature: String = "builtin"
    ) {
        self.isEnabled = isEnabled
        self.rejectQUIC443 = rejectQUIC443
        self.defaultNodeId = defaultNodeId
        self.defaultRouteMode = defaultRouteMode
        self.totalNodeCount = totalNodeCount
        self.activeNodes = activeNodes
        self.activeRules = activeRules
        self.rulesSignature = rulesSignature
    }
}

public struct TrafficUsageRecord: Codable, Identifiable {
    public var id: String
    public var bundleId: String
    public var routeID: String
    public var routeName: String
    public var uploadBytes: Int64
    public var downloadBytes: Int64
    public var updatedAt: Date

    public init(bundleId: String, routeID: String, routeName: String, uploadBytes: Int64, downloadBytes: Int64, updatedAt: Date = Date()) {
        self.id = "\(bundleId)|\(routeID)"
        self.bundleId = bundleId
        self.routeID = routeID
        self.routeName = routeName
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.updatedAt = updatedAt
    }

    public var totalBytes: Int64 { uploadBytes + downloadBytes }
}

public struct TrafficUsageDelta {
    public let bundleId: String
    public let routeID: String
    public var routeName: String
    public var uploadBytes: Int64
    public var downloadBytes: Int64

    public init(bundleId: String, routeID: String, routeName: String, uploadBytes: Int64, downloadBytes: Int64) {
        self.bundleId = bundleId
        self.routeID = routeID
        self.routeName = routeName
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
    }

    public var key: String { "\(bundleId)|\(routeID)" }
}

public struct FlowLogEntry: Codable, Identifiable {
    public var id: String
    public var timestamp: Date
    public var bundleId: String
    public var destination: String
    public var routedVia: String
    public var status: String

    public init(bundleId: String, destination: String, routedVia: String, status: String) {
        self.id = UUID().uuidString
        self.timestamp = Date()
        self.bundleId = bundleId
        self.destination = destination
        self.routedVia = routedVia
        self.status = status
    }
}

public struct DiagnosticEvent: Codable, Identifiable {
    public var id: String
    public var timestamp: Date
    public var source: String   // "APP" or "EXT"
    public var level: String    // "INFO", "WARN", "ERROR"
    public var category: String // "LIFECYCLE", "CORE", "MEMORY", "SUBSCRIPTION", "RULES", "DNS", "NETWORK", "CONFIG"
    public var message: String

    public init(
        source: String = AppRouteConstants.currentProcessSource,
        level: String = "INFO",
        category: String,
        message: String,
        timestamp: Date = Date()
    ) {
        self.id = UUID().uuidString
        self.timestamp = timestamp
        self.source = source
        self.level = level
        self.category = category
        self.message = message
    }
}

public struct ExtensionHeartbeat: Codable, Equatable {
    public var pid: Int32
    public var version: String
    public var bootAt: Date
    public var updatedAt: Date
    public var cleanExit: Bool
    public var stopReasonCode: Int?
    public var stopReasonText: String?
    public var footprintBytes: UInt64
    public var peakFootprintBytes: UInt64
    public var availableBytes: UInt64
    public var activeTCPCount: Int
    public var activeUDPCount: Int
    public var coreStartCount: Int
    public var lastReloadReason: String

    public init(
        pid: Int32,
        version: String,
        bootAt: Date,
        updatedAt: Date = Date(),
        cleanExit: Bool = false,
        stopReasonCode: Int? = nil,
        stopReasonText: String? = nil,
        footprintBytes: UInt64 = 0,
        peakFootprintBytes: UInt64 = 0,
        availableBytes: UInt64 = 0,
        activeTCPCount: Int = 0,
        activeUDPCount: Int = 0,
        coreStartCount: Int = 0,
        lastReloadReason: String = "init"
    ) {
        self.pid = pid
        self.version = version
        self.bootAt = bootAt
        self.updatedAt = updatedAt
        self.cleanExit = cleanExit
        self.stopReasonCode = stopReasonCode
        self.stopReasonText = stopReasonText
        self.footprintBytes = footprintBytes
        self.peakFootprintBytes = peakFootprintBytes
        self.availableBytes = availableBytes
        self.activeTCPCount = activeTCPCount
        self.activeUDPCount = activeUDPCount
        self.coreStartCount = coreStartCount
        self.lastReloadReason = lastReloadReason
    }
}

public final class AppRouteStore {
    public static let shared = AppRouteStore()
    private let ioLock = NSLock()
    private let logBufferLock = NSLock()
    private let logFlushQueue = DispatchQueue(label: "approute.store.logflush", qos: .utility)
    private var pendingLogs: [FlowLogEntry] = []
    private var pendingFlushWork: DispatchWorkItem?
    private var lastWriteErrorMessage: String?
    private let encoder: JSONEncoder
    private let compactEncoder: JSONEncoder
    private let decoder: JSONDecoder

    private init() {
        encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        compactEncoder = JSONEncoder()
        compactEncoder.dateEncodingStrategy = .iso8601
        decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
    }

    public func containerURL() -> URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppRouteConstants.appGroupId)
    }

    /// Real write-probe accessibility check on the selected App Group.
    public func isAppGroupAccessible() -> Bool {
        approuteProbeGroupWritable(AppRouteConstants.appGroupId)
    }

    /// Last config save failure detail, or nil after the most recent save succeeded.
    public func lastConfigWriteError() -> String? {
        ioLock.lock(); defer { ioLock.unlock() }
        return lastWriteErrorMessage
    }

    public func hasCompiledRulesFile() -> Bool {
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.compiledRulesFileName) else {
            return false
        }
        return FileManager.default.fileExists(atPath: url.path)
    }

    public func loadConfig() -> AppRouteConfig {
        ioLock.lock(); defer { ioLock.unlock() }
        return loadConfigUnlocked()
    }

    private func loadConfigUnlocked() -> AppRouteConfig {
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.configFileName),
              let data = try? Data(contentsOf: url),
              let cfg = try? decoder.decode(AppRouteConfig.self, from: data) else {
            return AppRouteConfig.defaultConfig()
        }
        return cfg
    }

    private func rulesSignatureUnlocked(in dir: URL) -> String {
        let url = dir.appendingPathComponent(AppRouteConstants.compiledRulesFileName)
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else {
            return "builtin"
        }
        let size = (attrs[.size] as? NSNumber)?.int64Value ?? 0
        let mtime = (attrs[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
        return "file:\(size):\(Int64(mtime * 1000))"
    }

    @discardableResult
    private func writeRuntimeArtifactsUnlocked(for config: AppRouteConfig, in dir: URL) -> ExtensionRuntimeConfig {
        let rulesSig = rulesSignatureUnlocked(in: dir)
        let snapshot = config.makeRuntimeSnapshot(rulesSignature: rulesSig)
        let runtimeURL = dir.appendingPathComponent(AppRouteConstants.runtimeConfigFileName)
        let singBoxURL = dir.appendingPathComponent(AppRouteConstants.runtimeSingBoxFileName)
        if let runtimeData = try? encoder.encode(snapshot.runtime) {
            try? runtimeData.write(to: runtimeURL, options: .atomic)
        }
        if let singBoxData = snapshot.singBoxJSON.data(using: .utf8) {
            try? singBoxData.write(to: singBoxURL, options: .atomic)
        }
        return snapshot.runtime
    }

    /// Ensures minimal extension runtime files exist (e.g. immediately after app upgrade).
    public func ensureRuntimeArtifactsSynced() {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let dir = containerURL() else { return }
        let runtimeURL = dir.appendingPathComponent(AppRouteConstants.runtimeConfigFileName)
        let singBoxURL = dir.appendingPathComponent(AppRouteConstants.runtimeSingBoxFileName)
        let fm = FileManager.default
        if !fm.fileExists(atPath: runtimeURL.path) || !fm.fileExists(atPath: singBoxURL.path) {
            let cfg = loadConfigUnlocked()
            _ = writeRuntimeArtifactsUnlocked(for: cfg, in: dir)
        }
    }

    /// Extension-only lightweight loader: reads only the ~2KB `approute_runtime.json` without
    /// touching the full `approute_config.json` or multi-MB `approute_rules.json`.
    /// Falls back to a one-time migration build if upgrading from an older version.
    public func loadRuntimeConfig() -> ExtensionRuntimeConfig {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let dir = containerURL() else {
            return ExtensionRuntimeConfig()
        }
        let runtimeURL = dir.appendingPathComponent(AppRouteConstants.runtimeConfigFileName)
        let singBoxURL = dir.appendingPathComponent(AppRouteConstants.runtimeSingBoxFileName)
        let fm = FileManager.default
        if fm.fileExists(atPath: runtimeURL.path),
           fm.fileExists(atPath: singBoxURL.path),
           let data = try? Data(contentsOf: runtimeURL),
           let runtime = try? decoder.decode(ExtensionRuntimeConfig.self, from: data) {
            return runtime
        }
        let cfg = loadConfigUnlocked()
        return writeRuntimeArtifactsUnlocked(for: cfg, in: dir)
    }

    public func runtimeConfigFileURL() -> URL? {
        containerURL()?.appendingPathComponent(AppRouteConstants.runtimeConfigFileName)
    }

    public func runtimeSingBoxFileURL() -> URL? {
        containerURL()?.appendingPathComponent(AppRouteConstants.runtimeSingBoxFileName)
    }

    public func compiledRulesFileURL() -> URL? {
        containerURL()?.appendingPathComponent(AppRouteConstants.compiledRulesFileName)
    }

    @discardableResult
    public func saveConfig(_ config: AppRouteConfig) -> Bool {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let dir = containerURL() else {
            lastWriteErrorMessage = "App Group 容器不可用（\(AppRouteConstants.appGroupId)）"
            return false
        }
        guard let data = try? encoder.encode(config) else {
            lastWriteErrorMessage = "配置 JSON 编码失败"
            return false
        }
        let url = dir.appendingPathComponent(AppRouteConstants.configFileName)
        do {
            try data.write(to: url, options: .atomic)
            _ = writeRuntimeArtifactsUnlocked(for: config, in: dir)
            lastWriteErrorMessage = nil
            return true
        } catch {
            let ns = error as NSError
            lastWriteErrorMessage = "\(ns.localizedDescription) [\(ns.domain):\(ns.code)]"
            return false
        }
    }

    /// Removes locally persisted config/logs/traffic/rules caches from the App Group
    /// container and writes a fresh default config. Never touches MDM profiles or system appRules.
    public func clearAllLocalData() -> Bool {
        ioLock.lock()
        if let dir = containerURL() {
            let names = [
                AppRouteConstants.configFileName,
                AppRouteConstants.runtimeConfigFileName,
                AppRouteConstants.runtimeSingBoxFileName,
                AppRouteConstants.logFileName,
                AppRouteConstants.diagnosticEventFileName,
                AppRouteConstants.extensionHeartbeatFileName,
                AppRouteConstants.trafficUsageFileName,
                AppRouteConstants.compiledRulesFileName,
                // Legacy cache file from versions that tracked observed tunnel apps.
                "approute_observed_tunnel_apps.json"
            ]
            let fm = FileManager.default
            for name in names {
                let url = dir.appendingPathComponent(name)
                if fm.fileExists(atPath: url.path) {
                    try? fm.removeItem(at: url)
                }
            }
        }
        logBufferLock.lock()
        pendingLogs.removeAll()
        pendingFlushWork?.cancel()
        pendingFlushWork = nil
        logBufferLock.unlock()
        lastWriteErrorMessage = nil
        ioLock.unlock()

        return saveConfig(AppRouteConfig.defaultConfig())
    }

    public func loadLogs() -> [FlowLogEntry] {
        ioLock.lock(); defer { ioLock.unlock() }
        return loadLogsUnlocked()
    }

    private func loadLogsUnlocked() -> [FlowLogEntry] {
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.logFileName),
              let data = try? Data(contentsOf: url),
              let logs = try? decoder.decode([FlowLogEntry].self, from: data) else {
            return []
        }
        return logs
    }

    public func appendLog(_ entry: FlowLogEntry, maxCount: Int = AppRouteConstants.maxFlowLogCount) {
        logBufferLock.lock()
        pendingLogs.append(entry)
        pendingFlushWork?.cancel()
        pendingFlushWork = nil
        let batch = pendingLogs
        pendingLogs.removeAll(keepingCapacity: true)
        logBufferLock.unlock()

        writeLogBatch(batch, maxCount: maxCount)
    }

    /// Non-blocking log enqueue for high-frequency connection paths; flushes debounced on a background queue.
    public func enqueueLog(_ entry: FlowLogEntry, maxCount: Int = AppRouteConstants.maxFlowLogCount) {
        let flushDelay: TimeInterval = (AppRouteConstants.currentProcessSource == "EXT") ? 2.0 : 1.0
        logBufferLock.lock()
        pendingLogs.append(entry)
        if pendingLogs.count > maxCount {
            pendingLogs.removeFirst(pendingLogs.count - maxCount)
        }
        if pendingFlushWork == nil {
            let work = DispatchWorkItem { [weak self] in
                self?.flushLogs(maxCount: maxCount)
            }
            pendingFlushWork = work
            logFlushQueue.asyncAfter(deadline: .now() + flushDelay, execute: work)
        }
        logBufferLock.unlock()
    }

    public func flushLogs(maxCount: Int = AppRouteConstants.maxFlowLogCount) {
        logBufferLock.lock()
        pendingFlushWork?.cancel()
        pendingFlushWork = nil
        guard !pendingLogs.isEmpty else {
            logBufferLock.unlock()
            return
        }
        let batch = pendingLogs
        pendingLogs.removeAll(keepingCapacity: true)
        logBufferLock.unlock()

        writeLogBatch(batch, maxCount: maxCount)
    }

    private func writeLogBatch(_ batch: [FlowLogEntry], maxCount: Int) {
        guard !batch.isEmpty else { return }
        autoreleasepool {
            ioLock.lock(); defer { ioLock.unlock() }
            guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.logFileName) else { return }
            var logs = loadLogsUnlocked()
            for entry in batch {
                logs.insert(entry, at: 0)
            }
            if logs.count > maxCount {
                logs = Array(logs.prefix(maxCount))
            }
            if let data = try? compactEncoder.encode(logs) {
                try? data.write(to: url, options: .atomic)
            }
        }
    }

    public func clearLogs() {
        logBufferLock.lock()
        pendingFlushWork?.cancel()
        pendingFlushWork = nil
        pendingLogs.removeAll()
        logBufferLock.unlock()

        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.logFileName) else { return }
        try? FileManager.default.removeItem(at: url)
    }

    public func loadTrafficUsage() -> [TrafficUsageRecord] {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.trafficUsageFileName),
              let data = try? Data(contentsOf: url),
              let records = try? decoder.decode([TrafficUsageRecord].self, from: data) else {
            return []
        }
        return records.sorted { $0.totalBytes > $1.totalBytes }
    }

    public func addTrafficDeltas(_ deltas: [TrafficUsageDelta]) {
        guard !deltas.isEmpty else { return }
        autoreleasepool {
            ioLock.lock(); defer { ioLock.unlock() }
            guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.trafficUsageFileName) else { return }
            var records: [String: TrafficUsageRecord] = [:]
            if let data = try? Data(contentsOf: url),
               let existing = try? decoder.decode([TrafficUsageRecord].self, from: data) {
                for item in existing { records[item.id] = item }
            }
            let now = Date()
            for delta in deltas where delta.uploadBytes > 0 || delta.downloadBytes > 0 {
                var item = records[delta.key] ?? TrafficUsageRecord(
                    bundleId: delta.bundleId, routeID: delta.routeID, routeName: delta.routeName,
                    uploadBytes: 0, downloadBytes: 0, updatedAt: now
                )
                item.uploadBytes += delta.uploadBytes
                item.downloadBytes += delta.downloadBytes
                item.routeName = delta.routeName
                item.updatedAt = now
                records[delta.key] = item
            }
            let sorted = records.values.sorted { $0.updatedAt > $1.updatedAt }.prefix(200).map { $0 }
            if let data = try? compactEncoder.encode(sorted) {
                try? data.write(to: url, options: .atomic)
            }
        }
    }

    public func clearTrafficUsage() {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.trafficUsageFileName) else { return }
        try? FileManager.default.removeItem(at: url)
    }

    /// Share / notification / widget / keyboard extensions run in separate processes with their own
    /// bundle IDs (e.g. `com.atebits.Tweetie2.ShareExtension`); they are not standalone user apps.
    public static func isAuxiliaryAppExtension(_ bundleId: String) -> Bool {
        let last = (bundleId.split(separator: ".").last.map(String.init) ?? bundleId).lowercased()
        return last.hasSuffix("extension") || last.contains("widget") || last.hasSuffix("appex")
    }

    public func loadCompiledRulesJSON() -> String {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.compiledRulesFileName),
              let data = try? Data(contentsOf: url),
              let str = String(data: data, encoding: .utf8) else {
            return ""
        }
        return str
    }

    @discardableResult
    public func saveCompiledRulesJSON(_ json: String) -> Bool {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let dir = containerURL(),
              let data = json.data(using: .utf8) else {
            return false
        }
        let url = dir.appendingPathComponent(AppRouteConstants.compiledRulesFileName)
        do {
            try data.write(to: url, options: .atomic)
            let cfg = loadConfigUnlocked()
            _ = writeRuntimeArtifactsUnlocked(for: cfg, in: dir)
            return true
        } catch {
            return false
        }
    }

    public func clearCompiledRules() {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let dir = containerURL() else { return }
        let url = dir.appendingPathComponent(AppRouteConstants.compiledRulesFileName)
        try? FileManager.default.removeItem(at: url)
        let cfg = loadConfigUnlocked()
        _ = writeRuntimeArtifactsUnlocked(for: cfg, in: dir)
    }

    // MARK: - Structured Diagnostic Events & Extension Heartbeat

    public func loadDiagnosticEvents() -> [DiagnosticEvent] {
        ioLock.lock(); defer { ioLock.unlock() }
        return loadDiagnosticEventsUnlocked()
    }

    private func loadDiagnosticEventsUnlocked() -> [DiagnosticEvent] {
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.diagnosticEventFileName),
              let data = try? Data(contentsOf: url),
              let events = try? decoder.decode([DiagnosticEvent].self, from: data) else {
            return []
        }
        return events
    }

    public func appendDiagnosticEvent(
        level: String = "INFO",
        category: String,
        message: String,
        source: String? = nil,
        maxCount: Int = AppRouteConstants.maxDiagnosticEventCount
    ) {
        let entry = DiagnosticEvent(
            source: source ?? AppRouteConstants.currentProcessSource,
            level: level,
            category: category,
            message: message
        )
        logFlushQueue.async { [weak self] in
            self?.writeDiagnosticEventSync(entry, maxCount: maxCount)
        }
    }

    public func appendDiagnosticEventSync(
        level: String = "INFO",
        category: String,
        message: String,
        source: String? = nil,
        maxCount: Int = AppRouteConstants.maxDiagnosticEventCount
    ) {
        let entry = DiagnosticEvent(
            source: source ?? AppRouteConstants.currentProcessSource,
            level: level,
            category: category,
            message: message
        )
        writeDiagnosticEventSync(entry, maxCount: maxCount)
    }

    private func writeDiagnosticEventSync(_ entry: DiagnosticEvent, maxCount: Int) {
        autoreleasepool {
            ioLock.lock(); defer { ioLock.unlock() }
            guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.diagnosticEventFileName) else { return }
            var events = loadDiagnosticEventsUnlocked()
            events.insert(entry, at: 0)
            if events.count > maxCount {
                events = Array(events.prefix(maxCount))
            }
            if let data = try? compactEncoder.encode(events) {
                try? data.write(to: url, options: .atomic)
            }
        }
    }

    public func clearDiagnosticEvents() {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.diagnosticEventFileName) else { return }
        try? FileManager.default.removeItem(at: url)
    }

    public func loadExtensionHeartbeat() -> ExtensionHeartbeat? {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.extensionHeartbeatFileName),
              let data = try? Data(contentsOf: url),
              let hb = try? decoder.decode(ExtensionHeartbeat.self, from: data) else {
            return nil
        }
        return hb
    }

    public func saveExtensionHeartbeat(_ heartbeat: ExtensionHeartbeat) {
        autoreleasepool {
            ioLock.lock(); defer { ioLock.unlock() }
            guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.extensionHeartbeatFileName),
                  let data = try? compactEncoder.encode(heartbeat) else { return }
            try? data.write(to: url, options: .atomic)
        }
    }

    private static let exportTimestampFormatter: DateFormatter = {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.timeZone = TimeZone(secondsFromGMT: 8 * 3600)
        df.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return df
    }()

    private static let exportFileTimestampFormatter: DateFormatter = {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.timeZone = TimeZone(secondsFromGMT: 8 * 3600)
        df.dateFormat = "yyyyMMdd-HHmmss"
        return df
    }()

    /// Exports a full sanitized plain-text diagnostic report to a temporary file suitable for AirDrop / WeChat / Files share.
    public func exportDiagnosticReportFile(
        vpnStatusSummary: String,
        systemOnDemandEnabled: Bool,
        appexPresent: Bool,
        appexBundleId: String,
        mdmProviderId: String,
        mdmBoundApps: [String],
        lastDisconnectError: String
    ) -> URL? {
        flushLogs()
        let cfg = loadConfig()
        let runtime = loadRuntimeConfig()
        let heartbeat = loadExtensionHeartbeat()
        let events = loadDiagnosticEvents()
        let flows = loadLogs()
        let appGroupOK = isAppGroupAccessible()
        let now = Date()

        let appFootprint = AppRouteConstants.formatMegabytes(AppRoutePhysFootprintBytes())
        let appAvail = AppRouteConstants.formatMegabytes(AppRouteAvailableMemoryBytes())

        var lines: [String] = []
        lines.append("============================================================")
        lines.append("AppRoute iOS 诊断日志报告 (已自动脱敏节点密钥与订阅 Token)")
        lines.append("导出时间 (UTC+8): \(Self.exportTimestampFormatter.string(from: now))")
        lines.append("============================================================")
        lines.append("")
        lines.append("[1] 版本与环境摘要")
        lines.append("- 主程序版本: \(AppRouteConstants.versionDisplayString)")
        lines.append("- 构建时间: \(AppRouteConstants.buildTime.isEmpty ? "-" : AppRouteConstants.buildTime)")
        lines.append("- 内嵌扩展版本 (.appex): \(AppRouteConstants.embeddedExtensionVersionDisplayString)")
        lines.append("- iOS 系统版本: \(ProcessInfo.processInfo.operatingSystemVersionString)")
        lines.append("- 主程序内存: 驻留 \(appFootprint), 剩余可用 \(appAvail)")
        lines.append("- 主 Bundle ID: \(Bundle.main.bundleIdentifier ?? "-")")
        lines.append("- 扩展 Bundle ID: \(appexBundleId) (存在: \(appexPresent ? "是" : "否"))")
        lines.append("- App Group: \(AppRouteConstants.appGroupId) (可读写: \(appGroupOK ? "是" : "否"))")
        lines.append("- 最近配置写入错误: \(lastConfigWriteError() ?? "无")")
        lines.append("- MDM Provider ID: \(mdmProviderId)")
        lines.append("- VPN 状态: \(vpnStatusSummary) | On-Demand: \(systemOnDemandEnabled ? "开启" : "关闭")")
        lines.append("- 系统最近断开错误: \(lastDisconnectError)")
        lines.append("- MDM 绑定应用 (\(mdmBoundApps.count)): \(mdmBoundApps.isEmpty ? "无" : mdmBoundApps.joined(separator: ", "))")
        lines.append("")

        lines.append("[2] 扩展进程心跳与内存记录")
        if let hb = heartbeat {
            lines.append("- 扩展进程 PID: \(hb.pid)")
            lines.append("- 扩展运行版本: \(hb.version)")
            let versionMatch = (hb.version == AppRouteConstants.embeddedExtensionVersionDisplayString)
            lines.append("- 扩展版本是否与当前安装包一致: \(versionMatch ? "一致 (YES)" : "不一致 (NO - 系统可能仍驻留旧版扩展进程)")")
            lines.append("- 最近启动时间: \(Self.exportTimestampFormatter.string(from: hb.bootAt))")
            lines.append("- 最近心跳时间: \(Self.exportTimestampFormatter.string(from: hb.updatedAt))")
            let hbAge = max(0, Int(now.timeIntervalSince(hb.updatedAt)))
            let runStateText: String
            if hb.cleanExit {
                runStateText = "已正常停止 (\(hb.stopReasonText ?? "code=\(hb.stopReasonCode ?? -1)"))"
            } else if hbAge <= 30 {
                runStateText = "正常运行中 ✅ (心跳距今 \(hbAge)s)"
            } else {
                runStateText = "上次非正常终止或休眠 (最后心跳距今 \(hbAge)s)"
            }
            lines.append("- 进程状态: \(runStateText)")
            let ceilingBytes = hb.footprintBytes + hb.availableBytes
            let ceilingText = ceilingBytes > 0 ? " (系统扩展上限 \(AppRouteConstants.formatMegabytes(ceilingBytes)))" : ""
            lines.append("- 扩展内存: 当前驻留 \(AppRouteConstants.formatMegabytes(hb.footprintBytes)), 峰值驻留 \(AppRouteConstants.formatMegabytes(hb.peakFootprintBytes)), 剩余可用预算 \(AppRouteConstants.formatMegabytes(hb.availableBytes))\(ceilingText)")
            lines.append("- 活跃连接: TCP \(hb.activeTCPCount) / UDP \(hb.activeUDPCount)")
            lines.append("- 核心累计启动次数(本进程): \(hb.coreStartCount) | 最近加载原因: \(hb.lastReloadReason)")
        } else {
            lines.append("- 尚无扩展心跳记录（扩展尚未被唤醒或刚清空缓存）")
        }
        lines.append("")

        lines.append("[3] 当前分流与多订阅配置摘要 (已脱敏)")
        lines.append("- 总开关: \(cfg.isEnabled ? "开启" : "关闭") | 拦截 UDP 443: \(cfg.rejectQUIC443 ? "开启" : "关闭")")
        let defaultNodeLabel = cfg.nodes.first(where: { $0.id == cfg.defaultNodeId }).map { "\($0.name) [\($0.protocolType)]" } ?? cfg.defaultNodeId
        lines.append("- 默认回退策略: \(cfg.defaultRouteMode.rawValue) -> \(defaultNodeLabel)")
        lines.append("- 规则集: \(cfg.ruleProfileName) (直连 \(cfg.ruleDirectCount) / 代理 \(cfg.ruleProxyCount) / 拦截 \(cfg.ruleRejectCount), GeoIP-CN: \(cfg.ruleHasGeoIPCN))")
        if let ruleURL = cfg.ruleSourceURL, !ruleURL.isEmpty {
            lines.append("- 规则集来源: \(AppRouteConstants.redactURL(ruleURL))")
        }
        lines.append("- 节点统计: 主 App 存储总计 \(cfg.nodes.count) 个 | 扩展精简运行时仅加载 \(runtime.activeNodes.count) 个活跃节点")
        for active in runtime.activeNodes {
            lines.append("  * 活跃出站: [\(active.id)] \(active.name) (\(active.protocolType), port=\(active.port), udpDisabled=\(active.udpDisabled))")
        }
        lines.append("- 订阅来源 (\(cfg.subscriptionSources.count)):")
        if cfg.subscriptionSources.isEmpty {
            lines.append("  * 无订阅记录")
        } else {
            for src in cfg.subscriptionSources {
                let count = cfg.nodes.filter { $0.subscriptionSourceId == src.id }.count
                let updated = src.lastUpdatedAt.map { Self.exportTimestampFormatter.string(from: $0) } ?? "未更新"
                let errText = src.lastError ?? "正常"
                lines.append("  * [\(src.name)] 节点=\(count) | URL=\(AppRouteConstants.redactURL(src.url)) | 更新=\(updated) | 状态=\(errText)")
            }
        }
        let orphanCount = cfg.nodes.filter {
            guard let sid = $0.subscriptionSourceId else { return false }
            return !cfg.subscriptionSources.contains(where: { $0.id == sid })
        }.count
        let manualCount = cfg.nodes.filter { $0.subscriptionSourceId == nil }.count
        lines.append("- 手动/本机/单链接节点数: \(manualCount) | 残留孤儿节点数: \(orphanCount)")
        lines.append("- 应用独立分流规则 (\(cfg.rules.count)):")
        for r in cfg.rules {
            let nName = cfg.nodes.first(where: { $0.id == r.targetNodeId }).map { "\($0.name) [\($0.protocolType)]" } ?? r.targetNodeId
            lines.append("  * \(r.bundleId) (\(r.displayName)): enabled=\(r.enabled), mode=\(r.routeMode.rawValue), target=\(nName)")
        }
        lines.append("")

        lines.append("[4] 关键诊断事件日志 (共 \(events.count) 条, 最新在前)")
        if events.isEmpty {
            lines.append("(暂无记录)")
        } else {
            for ev in events {
                let ts = Self.exportTimestampFormatter.string(from: ev.timestamp)
                lines.append("\(ts) [\(ev.source)] [\(ev.level)] [\(ev.category)] \(ev.message)")
            }
        }
        lines.append("")

        lines.append("[5] 流量与连接拦截日志 (共 \(flows.count) 条, 最新在前)")
        if flows.isEmpty {
            lines.append("(暂无记录)")
        } else {
            for fl in flows {
                let ts = Self.exportTimestampFormatter.string(from: fl.timestamp)
                lines.append("\(ts) | \(fl.bundleId) | \(fl.destination) | via=\(fl.routedVia) | \(fl.status)")
            }
        }
        lines.append("")

        let content = lines.joined(separator: "\n")
        let fileName = "AppRoute-Logs-\(Self.exportFileTimestampFormatter.string(from: now)).txt"
        let outURL = FileManager.default.temporaryDirectory.appendingPathComponent(fileName)
        do {
            try content.write(to: outURL, atomically: true, encoding: .utf8)
            return outURL
        } catch {
            return nil
        }
    }
}
