import Foundation
import Security

enum ManageEngineKeychain {
    private static let service = "com.approute.mdm.secrets"

    static func save(_ value: String, key: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        SecItemDelete(query as CFDictionary)
        guard !value.isEmpty else { return }
        var attrs = query
        attrs[kSecValueData as String] = Data(value.utf8)
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        SecItemAdd(attrs as CFDictionary, nil)
    }

    static func read(key: String) -> String {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let str = String(data: data, encoding: .utf8) else {
            return ""
        }
        return str
    }
}

struct MDMDeviceSummary: Identifiable, Hashable {
    let deviceId: String
    let name: String
    let model: String
    let platformText: String
    let osVersion: String

    var id: String { deviceId }

    var subtitle: String {
        [model, platformText, osVersion.isEmpty ? "" : "iOS \(osVersion)"].filter { !$0.isEmpty }.joined(separator: " · ")
    }
}

struct MDMAppFetchResult {
    let apps: [ManageEngineAppItem]
    let skippedMissingIdentifier: Int
}

enum ManageEngineError: LocalizedError {
    case message(String)

    var errorDescription: String? {
        switch self {
        case .message(let text): return text
        }
    }
}

actor ManageEngineAPIClient {
    static let shared = ManageEngineAPIClient()

    private var cachedAccessToken: String?
    private var cachedAccessTokenExpiry: Date = .distantPast

    private let accountsCandidates = [
        "https://accounts.zoho.com",
        "https://accounts.zoho.eu",
        "https://accounts.zoho.com.cn",
        "https://accounts.zoho.in",
        "https://accounts.zoho.com.au"
    ]

    // MARK: - OAuth URLs & token exchange

    nonisolated func makeAuthorizationURL(config: MDMAppSourceConfig) -> URL? {
        var comps = URLComponents(string: config.oauthAccountsBaseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/oauth/v2/auth")
        comps?.queryItems = [
            URLQueryItem(name: "scope", value: "MDMOnDemand.MDMInventory.READ"),
            URLQueryItem(name: "client_id", value: config.clientId.trimmingCharacters(in: .whitespacesAndNewlines)),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "redirect_uri", value: config.redirectUri.trimmingCharacters(in: .whitespacesAndNewlines)),
            URLQueryItem(name: "access_type", value: "offline"),
            URLQueryItem(name: "prompt", value: "consent")
        ]
        return comps?.url
    }

    /// Extracts authorization code from either a pasted full redirect URL or a bare code string.
    nonisolated func extractAuthorizationCode(from raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let comps = URLComponents(string: trimmed),
           let code = comps.queryItems?.first(where: { $0.name == "code" })?.value,
           !code.isEmpty {
            return code.removingPercentEncoding ?? code
        }
        // Sometimes users paste "?code=1000.xxx&..." without scheme
        if let range = trimmed.range(of: "code=") {
            let tail = trimmed[range.upperBound...]
            let codePart = tail.split(separator: "&").first.map(String.init) ?? ""
            return codePart.removingPercentEncoding ?? codePart
        }
        return trimmed
    }

    /// Exchanges an authorization code (or pasted redirect URL) for tokens. Tries known Zoho data centers so users
    /// do not need to know whether their Zoho org lives in .com / .eu / .com.cn.
    /// Returns the accounts base URL that succeeded and stored refresh_token in Keychain.
    @discardableResult
    func exchangeAuthorizationCode(_ rawCode: String, config: MDMAppSourceConfig) async throws -> String {
        let code = extractAuthorizationCode(from: rawCode)
        guard !code.isEmpty else { throw ManageEngineError.message("请先粘贴授权码或跳转后的完整链接") }
        let clientId = config.clientId.trimmingCharacters(in: .whitespacesAndNewlines)
        let clientSecret = ManageEngineKeychain.read(key: "clientSecret").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clientId.isEmpty, !clientSecret.isEmpty else {
            throw ManageEngineError.message("请先在设置中填写 Client ID 和 Client Secret")
        }
        let redirectUri = config.redirectUri.trimmingCharacters(in: .whitespacesAndNewlines)

        var hosts: [String] = []
        let preferred = config.oauthAccountsBaseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if !preferred.isEmpty { hosts.append(preferred) }
        for h in accountsCandidates where !hosts.contains(h) { hosts.append(h) }

        var lastErrorText = "授权码兑换失败"
        for host in hosts {
            do {
                let obj = try await postForm(
                    urlString: host + "/oauth/v2/token",
                    params: [
                        "grant_type": "authorization_code",
                        "client_id": clientId,
                        "client_secret": clientSecret,
                        "redirect_uri": redirectUri,
                        "code": code
                    ]
                )
                guard let access = obj["access_token"] as? String, !access.isEmpty else {
                    lastErrorText = "返回中缺少 access_token: \(Self.describeErrorObject(obj))"
                    continue
                }
                let refresh = (obj["refresh_token"] as? String) ?? ""
                if !refresh.isEmpty {
                    ManageEngineKeychain.save(refresh, key: "refreshToken")
                }
                cachedAccessToken = access
                let expiresIn = (obj["expires_in"] as? NSNumber)?.doubleValue ?? 3600
                cachedAccessTokenExpiry = Date().addingTimeInterval(expiresIn - 120)
                return host
            } catch {
                lastErrorText = error.localizedDescription
            }
        }
        throw ManageEngineError.message("兑换授权码失败（已尝试多个 Zoho 数据中心）：\(lastErrorText)。请检查授权码是否已过期（60 秒内有效）及 redirect_uri 是否一致。")
    }

    // MARK: - Public data fetch

    func fetchDevices(config: MDMAppSourceConfig) async throws -> [MDMDeviceSummary] {
        let bases = apiBaseCandidates(config: config)
        let headers = try await authHeaders(config: config, apiKeyPrefixFallback: true)
        var lastError = "拉取设备列表失败"
        for base in bases {
            let urlString = base + "/devices"
            let (status, data) = try await rawGET(urlString: urlString, extraHeaders: headers)
            if status == 404 { lastError = "404 (\(urlString))"; continue }
            guard (200..<300).contains(status) else {
                lastError = "HTTP \(status): \(Self.shortBody(data))"
                continue
            }
            let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
            let arr = (obj["devices"] as? [[String: Any]]) ?? []
            let mapped: [MDMDeviceSummary] = arr.compactMap { d in
                guard let did = Self.stringValue(d["device_id"]), !did.isEmpty else { return nil }
                let name = (d["device_name"] as? String) ?? (d["name"] as? String) ?? did
                let model = (d["product_name"] as? String) ?? (d["model"] as? String) ?? ""
                let platform = (d["platform_type"] as? String) ?? Self.stringValue(d["platform_type_id"]) ?? ""
                let osVer = Self.stringValue(d["os_version"]) ?? ""
                return MDMDeviceSummary(deviceId: did, name: name, model: model, platformText: platform, osVersion: osVer)
            }
            return mapped
        }
        throw ManageEngineError.message("设备列表接口返回错误：\(lastError)。请确认服务器地址与权限是否正确。")
    }

    func fetchDeviceApps(config: MDMAppSourceConfig) async throws -> MDMAppFetchResult {
        guard !config.deviceId.isEmpty else {
            throw ManageEngineError.message("尚未选择要同步的设备，请先选择本机对应的设备")
        }
        let bases = apiBaseCandidates(config: config)
        let headers = try await authHeaders(config: config, apiKeyPrefixFallback: true)
        var lastError = "拉取应用列表失败"
        for base in bases {
            var comps = URLComponents(string: base + "/devices/\(config.deviceId)/apps")
            comps?.queryItems = [URLQueryItem(name: "include", value: "details")]
            guard let url = comps?.url else { continue }
            let (status, data) = try await rawGET(urlString: url.absoluteString, extraHeaders: headers)
            if status == 404 { lastError = "404 (\(url.absoluteString))"; continue }
            guard (200..<300).contains(status) else {
                lastError = "HTTP \(status): \(Self.shortBody(data))"
                continue
            }
            guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
                lastError = "响应不是有效 JSON"
                continue
            }
            return Self.parseAppsResponse(obj)
        }
        throw ManageEngineError.message("设备应用接口返回错误：\(lastError)。请检查 device_id 或 API 权限。")
    }

    nonisolated static func parseAppsResponse(_ obj: [String: Any]) -> MDMAppFetchResult {
        var map: [String: ManageEngineAppItem] = [:]
        var skipped = 0
        // Process installed_apps first, then apps (repository/associated) so apps can enrich icon & sourceGroup
        for (group, key) in [("installed_apps", "installed_apps"), ("apps", "apps")] {
            guard let arr = obj[key] as? [[String: Any]] else { continue }
            for item in arr {
                let identifier = ((item["identifier"] as? String) ?? (item["bundle_id"] as? String) ?? "")
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                guard !identifier.isEmpty else {
                    skipped += 1
                    continue
                }
                let k = identifier.lowercased()
                let appNameStr = item["app_name"] as? String
                let name = (appNameStr?.isEmpty == false) ? appNameStr! : identifier
                let version = Self.stringValue(item["app_version"])
                let icon = (item["icon"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                let appId = Self.stringValue(item["app_id"])

                if var existing = map[k] {
                    if icon != nil { existing.iconURL = icon }
                    if version != nil { existing.version = version }
                    if name != identifier { existing.name = name }
                    if group == "apps" { existing.sourceGroup = "apps" }
                    if appId != nil { existing.appIdString = appId }
                    map[k] = existing
                } else {
                    map[k] = ManageEngineAppItem(
                        bundleId: identifier,
                        name: name,
                        version: version,
                        iconURL: icon,
                        appIdString: appId,
                        sourceGroup: group
                    )
                }
            }
        }
        let sorted = map.values.sorted {
            let lhsRepo = $0.sourceGroup == "apps"
            let rhsRepo = $1.sourceGroup == "apps"
            if lhsRepo != rhsRepo { return lhsRepo && !rhsRepo }
            return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
        return MDMAppFetchResult(apps: sorted, skippedMissingIdentifier: skipped)
    }

    // MARK: - Internal HTTP & auth helpers

    private nonisolated func apiBaseCandidates(config: MDMAppSourceConfig) -> [String] {
        if config.authType == "onprem" {
            let server = config.onPremServerURL.trimmingCharacters(in: .whitespacesAndNewlines)
                .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            guard !server.isEmpty else { return [] }
            if server.hasSuffix("/api/v1/mdm") || server.hasSuffix("/api/v1") {
                return [server]
            }
            return [server + "/api/v1/mdm", server + "/api/v1"]
        }
        let host = config.cloudBaseURL.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        var roots: [String] = host.isEmpty ? [] : [host]
        for extra in ["https://www.manageengine.com", "https://mdm.manageengine.com"] where !roots.contains(extra) {
            roots.append(extra)
        }
        var result: [String] = []
        for r in roots {
            if r.hasSuffix("/api/v1/mdm") || r.hasSuffix("/api/v1") {
                result.append(r)
            } else {
                result.append(r + "/api/v1/mdm")
                result.append(r + "/api/v1")
            }
        }
        return result
    }

    private func authHeaders(config: MDMAppSourceConfig, apiKeyPrefixFallback: Bool) async throws -> [String: String] {
        if config.authType == "onprem" {
            let key = ManageEngineKeychain.read(key: "apiKey").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty else { throw ManageEngineError.message("请先填写并保存 API Key") }
            return ["Authorization": key]
        }
        let token = try await validAccessToken(config: config)
        return ["Authorization": "Zoho-oauthtoken \(token)"]
    }

    private func validAccessToken(config: MDMAppSourceConfig) async throws -> String {
        if let cached = cachedAccessToken, cachedAccessTokenExpiry > Date() {
            return cached
        }
        let clientId = config.clientId.trimmingCharacters(in: .whitespacesAndNewlines)
        let clientSecret = ManageEngineKeychain.read(key: "clientSecret").trimmingCharacters(in: .whitespacesAndNewlines)
        var refreshToken = ManageEngineKeychain.read(key: "refreshToken").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clientId.isEmpty, !clientSecret.isEmpty, !refreshToken.isEmpty else {
            throw ManageEngineError.message("尚未完成云端 OAuth 授权，请在「MDM 数据源设置」中完成授权")
        }

        var hosts: [String] = []
        let preferred = config.oauthAccountsBaseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if !preferred.isEmpty { hosts.append(preferred) }
        for h in accountsCandidates where !hosts.contains(h) { hosts.append(h) }

        var lastErr = ""
        for host in hosts {
            do {
                let obj = try await postForm(
                    urlString: host + "/oauth/v2/token",
                    params: [
                        "grant_type": "refresh_token",
                        "client_id": clientId,
                        "client_secret": clientSecret,
                        "refresh_token": refreshToken
                    ]
                )
                if let access = obj["access_token"] as? String, !access.isEmpty {
                    cachedAccessToken = access
                    let expiresIn = (obj["expires_in"] as? NSNumber)?.doubleValue ?? 3600
                    cachedAccessTokenExpiry = Date().addingTimeInterval(expiresIn - 120)
                    return access
                }
                lastErr = Self.describeErrorObject(obj)
            } catch {
                lastErr = error.localizedDescription
            }
        }
        throw ManageEngineError.message("刷新云端访问令牌失败：\(lastErr)。如 refresh_token 已被撤销，请重新授权。")
    }

    private func postForm(urlString: String, params: [String: String]) async throws -> [String: Any] {
        guard let url = URL(string: urlString) else { throw ManageEngineError.message("无效地址: \(urlString)") }
        var req = URLRequest(url: url, timeoutInterval: 20)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.httpBody = params.map { "\(Self.formEscape($0.key))=\(Self.formEscape($0.value))" }
            .sorted()
            .joined(separator: "&")
            .data(using: .utf8)

        let (data, resp) = try await URLSession.shared.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200..<300).contains(status), obj["error"] == nil else {
            let detail = Self.describeErrorObject(obj)
            throw ManageEngineError.message(detail.isEmpty ? "HTTP \(status)" : detail)
        }
        return obj
    }

    private func rawGET(urlString: String, extraHeaders: [String: String]) async throws -> (Int, Data) {
        guard let url = URL(string: urlString) else { throw ManageEngineError.message("无效接口地址: \(urlString)") }
        var req = URLRequest(url: url, timeoutInterval: 25)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        for (k, v) in extraHeaders { req.setValue(v, forHTTPHeaderField: k) }
        // For on-prem API key fallback if raw key returned 401
        var (data, resp) = try await URLSession.shared.data(for: req)
        var status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 401, let key = extraHeaders["Authorization"], !key.hasPrefix("Zoho-") {
            var retry = req
            retry.setValue("Zoho-authtoken \(key)", forHTTPHeaderField: "Authorization")
            let r2 = try await URLSession.shared.data(for: retry)
            data = r2.0
            status = (r2.1 as? HTTPURLResponse)?.statusCode ?? status
        }
        return (status, data)
    }

    private nonisolated static func formEscape(_ value: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
    }

    private nonisolated static func stringValue(_ any: Any?) -> String? {
        if let s = any as? String { return s }
        if let n = any as? NSNumber { return n.stringValue }
        return nil
    }

    private nonisolated static func shortBody(_ data: Data) -> String {
        let s = String(data: data.prefix(300), encoding: .utf8) ?? ""
        return s.replacingOccurrences(of: "\n", with: " ")
    }

    private nonisolated static func describeErrorObject(_ obj: [String: Any]) -> String {
        let parts = [obj["error"], obj["error_description"], obj["message"]].compactMap { $0 as? String }
        return parts.isEmpty ? (Self.shortJSON(obj)) : parts.joined(separator: ": ")
    }

    private nonisolated static func shortJSON(_ obj: [String: Any]) -> String {
        guard let d = try? JSONSerialization.data(withJSONObject: obj) else { return "未知错误" }
        return String(data: d, encoding: .utf8) ?? "未知错误"
    }
}
