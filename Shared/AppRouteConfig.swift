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
    public static let logFileName = "approute_logs.json"
    public static let trafficUsageFileName = "approute_traffic_usage.json"
    public static let compiledRulesFileName = "approute_rules.json"
    public static let observedTunnelAppsFileName = "approute_observed_tunnel_apps.json"
    public static let directNodeId = "DIRECT"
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
    public var outboundJSON: String?
    public var subscriptionSourceId: String?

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
        self.outboundJSON = outboundJSON
        self.subscriptionSourceId = subscriptionSourceId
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
        self.lastUpdatedAt = lastUpdatedAt
        self.lastNodeCount = lastNodeCount
        self.lastFilteredCount = lastFilteredCount
        self.lastDuplicateCount = lastDuplicateCount
        self.lastError = lastError
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, url, autoUpdate, userInfo, lastUpdatedAt, lastNodeCount
        case lastFilteredCount, lastDuplicateCount, lastError
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "订阅来源"
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        autoUpdate = try c.decodeIfPresent(Bool.self, forKey: .autoUpdate) ?? true
        userInfo = try c.decodeIfPresent(SubscriptionUserInfo.self, forKey: .userInfo)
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
    public var rawCount: Int
    public var filteredInfoCount: Int
    public var duplicateCount: Int

    public init(
        nodes: [ProxyNode], sourceURL: String?, sourceName: String, replaceExisting: Bool,
        userInfo: SubscriptionUserInfo?, rawCount: Int, filteredInfoCount: Int, duplicateCount: Int
    ) {
        self.nodes = nodes
        self.sourceURL = sourceURL
        self.sourceName = sourceName
        self.replaceExisting = replaceExisting
        self.userInfo = userInfo
        self.rawCount = rawCount
        self.filteredInfoCount = filteredInfoCount
        self.duplicateCount = duplicateCount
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

public struct ObservedTunnelApp: Codable, Hashable {
    public var bundleId: String
    public var lastSeenAt: Date

    public init(bundleId: String, lastSeenAt: Date) {
        self.bundleId = bundleId
        self.lastSeenAt = lastSeenAt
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

public final class AppRouteStore {
    public static let shared = AppRouteStore()
    private let ioLock = NSLock()
    private let logBufferLock = NSLock()
    private let logFlushQueue = DispatchQueue(label: "approute.store.logflush", qos: .utility)
    private var pendingLogs: [FlowLogEntry] = []
    private var pendingFlushWork: DispatchWorkItem?
    private var lastWriteErrorMessage: String?
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    private init() {
        encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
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
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.configFileName),
              let data = try? Data(contentsOf: url),
              let cfg = try? decoder.decode(AppRouteConfig.self, from: data) else {
            return AppRouteConfig.defaultConfig()
        }
        return cfg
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
            lastWriteErrorMessage = nil
            return true
        } catch {
            let ns = error as NSError
            lastWriteErrorMessage = "\(ns.localizedDescription) [\(ns.domain):\(ns.code)]"
            return false
        }
    }

    /// Removes locally persisted config/logs/traffic/rules/observed-app caches from the App Group
    /// container and writes a fresh default config. Never touches MDM profiles or system appRules.
    public func clearAllLocalData() -> Bool {
        ioLock.lock()
        if let dir = containerURL() {
            let names = [
                AppRouteConstants.configFileName,
                AppRouteConstants.logFileName,
                AppRouteConstants.trafficUsageFileName,
                AppRouteConstants.compiledRulesFileName,
                AppRouteConstants.observedTunnelAppsFileName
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

    public func appendLog(_ entry: FlowLogEntry, maxCount: Int = 80) {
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
    public func enqueueLog(_ entry: FlowLogEntry, maxCount: Int = 80) {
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
            logFlushQueue.asyncAfter(deadline: .now() + 1.0, execute: work)
        }
        logBufferLock.unlock()
    }

    public func flushLogs(maxCount: Int = 80) {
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
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.logFileName) else { return }
        var logs = loadLogsUnlocked()
        for entry in batch {
            logs.insert(entry, at: 0)
        }
        if logs.count > maxCount {
            logs = Array(logs.prefix(maxCount))
        }
        if let data = try? encoder.encode(logs) {
            try? data.write(to: url, options: .atomic)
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
        let sorted = records.values.sorted { $0.updatedAt > $1.updatedAt }.prefix(300).map { $0 }
        if let data = try? encoder.encode(sorted) {
            try? data.write(to: url, options: .atomic)
        }
    }

    public func clearTrafficUsage() {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.trafficUsageFileName) else { return }
        try? FileManager.default.removeItem(at: url)
    }

    public func loadObservedTunnelApps() -> [ObservedTunnelApp] {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.observedTunnelAppsFileName),
              let data = try? Data(contentsOf: url),
              let items = try? decoder.decode([ObservedTunnelApp].self, from: data) else {
            return []
        }
        return items.sorted { $0.lastSeenAt > $1.lastSeenAt }
    }

    /// Share / notification / widget / keyboard extensions run in separate processes with their own
    /// bundle IDs (e.g. `com.atebits.Tweetie2.ShareExtension`); they are not standalone user apps.
    public static func isAuxiliaryAppExtension(_ bundleId: String) -> Bool {
        let last = (bundleId.split(separator: ".").last.map(String.init) ?? bundleId).lowercased()
        return last.hasSuffix("extension") || last.contains("widget") || last.hasSuffix("appex")
    }

    /// Merges recent flow logs into a persistent observed-app list so short log rotation does not lose tunnel apps.
    @discardableResult
    public func mergeObservedTunnelApps(from logs: [FlowLogEntry]) -> [ObservedTunnelApp] {
        ioLock.lock(); defer { ioLock.unlock() }
        let url = containerURL()?.appendingPathComponent(AppRouteConstants.observedTunnelAppsFileName)
        var map: [String: ObservedTunnelApp] = [:]
        if let url, let data = try? Data(contentsOf: url),
           let existing = try? decoder.decode([ObservedTunnelApp].self, from: data) {
            for item in existing where !item.bundleId.isEmpty && !Self.isAuxiliaryAppExtension(item.bundleId) {
                map[item.bundleId.lowercased()] = item
            }
        }
        for log in logs {
            let bid = log.bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !bid.isEmpty, bid.uppercased() != "SYSTEM", !Self.isAuxiliaryAppExtension(bid) else { continue }
            let key = bid.lowercased()
            if let existing = map[key] {
                if log.timestamp > existing.lastSeenAt { map[key] = ObservedTunnelApp(bundleId: existing.bundleId, lastSeenAt: log.timestamp) }
            } else {
                map[key] = ObservedTunnelApp(bundleId: bid, lastSeenAt: log.timestamp)
            }
        }
        let merged = map.values.sorted { $0.lastSeenAt > $1.lastSeenAt }
        if let url, let data = try? encoder.encode(merged) {
            try? data.write(to: url, options: .atomic)
        }
        return merged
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
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.compiledRulesFileName),
              let data = json.data(using: .utf8) else {
            return false
        }
        do {
            try data.write(to: url, options: .atomic)
            return true
        } catch {
            return false
        }
    }

    public func clearCompiledRules() {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.compiledRulesFileName) else { return }
        try? FileManager.default.removeItem(at: url)
    }
}
