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
    public static let directNodeId = "DIRECT"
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
    public var enabled: Bool

    public init(displayName: String, bundleId: String, targetNodeId: String = AppRouteConstants.directNodeId, enabled: Bool = true) {
        self.displayName = displayName
        self.bundleId = bundleId
        self.targetNodeId = targetNodeId
        self.enabled = enabled
    }
}

public struct AppRouteConfig: Codable {
    public var nodes: [ProxyNode]
    public var rules: [AppSplitRule]
    public var defaultNodeId: String
    public var rejectQUIC443: Bool
    public var subscriptionURL: String?

    private enum CodingKeys: String, CodingKey {
        case nodes
        case rules
        case defaultNodeId
        case rejectQUIC443
        case subscriptionURL
    }

    public init(
        nodes: [ProxyNode],
        rules: [AppSplitRule],
        defaultNodeId: String = AppRouteConstants.directNodeId,
        rejectQUIC443: Bool = true,
        subscriptionURL: String? = ""
    ) {
        self.nodes = nodes
        self.rules = rules
        self.defaultNodeId = defaultNodeId
        self.rejectQUIC443 = rejectQUIC443
        self.subscriptionURL = subscriptionURL
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.nodes = try c.decodeIfPresent([ProxyNode].self, forKey: .nodes) ?? []
        self.rules = try c.decodeIfPresent([AppSplitRule].self, forKey: .rules) ?? []
        self.defaultNodeId = try c.decodeIfPresent(String.self, forKey: .defaultNodeId) ?? AppRouteConstants.directNodeId
        self.rejectQUIC443 = try c.decodeIfPresent(Bool.self, forKey: .rejectQUIC443) ?? true
        self.subscriptionURL = try c.decodeIfPresent(String.self, forKey: .subscriptionURL)
    }

    public static func defaultConfig() -> AppRouteConfig {
        AppRouteConfig(
            nodes: [],
            rules: [
                AppSplitRule(displayName: "Safari", bundleId: "com.apple.mobilesafari", targetNodeId: AppRouteConstants.directNodeId, enabled: true),
                AppSplitRule(displayName: "Chrome", bundleId: "com.google.chrome.ios", targetNodeId: AppRouteConstants.directNodeId, enabled: true),
                AppSplitRule(displayName: "Edge", bundleId: "com.microsoft.msedge", targetNodeId: AppRouteConstants.directNodeId, enabled: true),
                AppSplitRule(displayName: "Telegram", bundleId: "ph.telegra.Telegraph", targetNodeId: AppRouteConstants.directNodeId, enabled: false)
            ],
            defaultNodeId: AppRouteConstants.directNodeId,
            rejectQUIC443: true,
            subscriptionURL: ""
        )
    }

    /// Generates a minimal sing-box JSON config that maps SOCKS5 auth_user == node.id to outbound == node.id.
    public func buildSingBoxConfigJSON(listenPort: UInt16, secret: String) -> String? {
        var users: [[String: String]] = []
        var outbounds: [[String: Any]] = [
            ["type": "direct", "tag": "direct"]
        ]
        var routeRules: [[String: Any]] = []

        for node in nodes {
            users.append(["username": node.id, "password": secret])
            outbounds.append(node.resolvedSingBoxOutboundDict())
            routeRules.append([
                "auth_user": [node.id],
                "outbound": node.id
            ])
        }

        // Always include a dummy user if nodes is empty so sing-box socks inbound stays valid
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
}
