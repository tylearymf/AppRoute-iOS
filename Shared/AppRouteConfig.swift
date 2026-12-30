import Foundation

public enum AppRouteConstants {
    private static func infoString(_ key: String, fallback: String) -> String {
        if let value = Bundle.main.object(forInfoDictionaryKey: key) as? String,
           !value.isEmpty,
           !value.hasPrefix("$(") {
            return value
        }
        return fallback
    }

    private static func readAppGroupFromProvision() -> String? {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url),
              let raw = String(data: data, encoding: .isoLatin1),
              let startRange = raw.range(of: "<?xml"),
              let endRange = raw.range(of: "</plist>") else {
            return nil
        }
        let xml = String(raw[startRange.lowerBound..<endRange.upperBound])
        guard let xmlData = xml.data(using: .utf8),
              let plist = try? PropertyListSerialization.propertyList(from: xmlData, format: nil) as? [String: Any],
              let entitlements = plist["Entitlements"] as? [String: Any],
              let groups = entitlements["com.apple.security.application-groups"] as? [String],
              let first = groups.first,
              !first.isEmpty else {
            return nil
        }
        return first
    }

    /// Resolves App Group at runtime from embedded.mobileprovision first so resigned IPAs work without rebuilding.
    public static let appGroupId: String = {
        if let provisionGroup = readAppGroupFromProvision() {
            return provisionGroup
        }
        return infoString("AppRouteAppGroupId", fallback: "group.com.approute.ios")
    }()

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
    public static let compiledRulesFileName = "approute_rules.json"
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

    public init(
        id: String = UUID().uuidString,
        name: String,
        protocolType: String = "SOCKS5",
        host: String,
        port: UInt16,
        username: String = "",
        password: String = "",
        outboundJSON: String? = nil
    ) {
        self.id = id
        self.name = name
        self.protocolType = protocolType
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.outboundJSON = outboundJSON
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

public struct AppRouteConfig: Codable {
    public var nodes: [ProxyNode]
    public var rules: [AppSplitRule]
    public var defaultNodeId: String
    public var defaultRouteMode: RouteMode
    public var rejectQUIC443: Bool
    public var subscriptionURL: String?
    public var ruleProfileName: String
    public var ruleSourceURL: String?
    public var ruleUpdatedAt: Date?
    public var ruleDirectCount: Int
    public var ruleProxyCount: Int
    public var ruleRejectCount: Int
    public var ruleHasGeoIPCN: Bool

    private enum CodingKeys: String, CodingKey {
        case nodes
        case rules
        case defaultNodeId
        case defaultRouteMode
        case rejectQUIC443
        case subscriptionURL
        case ruleProfileName
        case ruleSourceURL
        case ruleUpdatedAt
        case ruleDirectCount
        case ruleProxyCount
        case ruleRejectCount
        case ruleHasGeoIPCN
    }

    public init(
        nodes: [ProxyNode],
        rules: [AppSplitRule],
        defaultNodeId: String = AppRouteConstants.directNodeId,
        defaultRouteMode: RouteMode = .direct,
        rejectQUIC443: Bool = true,
        subscriptionURL: String? = "",
        ruleProfileName: String = "内置白名单 (sr_top500_whitelist)",
        ruleSourceURL: String? = nil,
        ruleUpdatedAt: Date? = nil,
        ruleDirectCount: Int = 0,
        ruleProxyCount: Int = 0,
        ruleRejectCount: Int = 0,
        ruleHasGeoIPCN: Bool = true
    ) {
        self.nodes = nodes
        self.rules = rules
        self.defaultNodeId = defaultNodeId
        self.defaultRouteMode = defaultRouteMode
        self.rejectQUIC443 = rejectQUIC443
        self.subscriptionURL = subscriptionURL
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
        self.nodes = try c.decodeIfPresent([ProxyNode].self, forKey: .nodes) ?? []
        self.rules = try c.decodeIfPresent([AppSplitRule].self, forKey: .rules) ?? []
        let defId = try c.decodeIfPresent(String.self, forKey: .defaultNodeId) ?? AppRouteConstants.directNodeId
        self.defaultNodeId = defId
        self.defaultRouteMode = try c.decodeIfPresent(RouteMode.self, forKey: .defaultRouteMode)
            ?? (defId == AppRouteConstants.directNodeId ? .direct : .global)
        self.rejectQUIC443 = try c.decodeIfPresent(Bool.self, forKey: .rejectQUIC443) ?? true
        self.subscriptionURL = try c.decodeIfPresent(String.self, forKey: .subscriptionURL)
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
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.configFileName),
              let data = try? encoder.encode(config) else {
            return false
        }
        do {
            try data.write(to: url, options: .atomic)
            return true
        } catch {
            return false
        }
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
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.logFileName) else { return }
        var logs = loadLogsUnlocked()
        logs.insert(entry, at: 0)
        if logs.count > maxCount {
            logs = Array(logs.prefix(maxCount))
        }
        if let data = try? encoder.encode(logs) {
            try? data.write(to: url, options: .atomic)
        }
    }

    public func clearLogs() {
        ioLock.lock(); defer { ioLock.unlock() }
        guard let url = containerURL()?.appendingPathComponent(AppRouteConstants.logFileName) else { return }
        try? FileManager.default.removeItem(at: url)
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
