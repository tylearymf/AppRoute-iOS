import Foundation
import NetworkExtension
import AppRouteCore

struct SubscriptionFetchError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

private struct ExtensionSubscriptionFetchPayload: Codable {
    let ok: Bool
    let statusCode: Int?
    let userAgent: String?
    let userInfo: String?
    let title: String?
    let body: String?
    let error: String?
}

private final class ProviderMessageBox: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false
    private let continuation: CheckedContinuation<Data?, Never>

    init(_ continuation: CheckedContinuation<Data?, Never>) {
        self.continuation = continuation
    }

    func resume(_ data: Data?) {
        lock.lock()
        guard !resumed else { lock.unlock(); return }
        resumed = true
        lock.unlock()
        continuation.resume(returning: data)
    }
}

enum SubscriptionFetcher {
    /// Ordered User-Agents tried when fetching a subscription URL.
    /// Many airports (SSPanel / V2Board / Cloudflare WAF) block bare `clash.meta` with HTTP 403
    /// while accepting iOS Shadowrocket or versioned ClashMeta/Quantumult X client headers.
    static let clientUserAgents: [(label: String, header: String)] = [
        ("Shadowrocket", "Shadowrocket/2075 CFNetwork/1568.300.101 Darwin/24.2.0"),
        ("ClashMeta", "ClashMeta/1.18.10"),
        ("Mihomo", "mihomo/1.18.10"),
        ("QuantumultX", "Quantumult%20X/1.5.2 (iPhone16,2; iOS 18.2)"),
        ("Safari", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1")
    ]

    /// Extracts one or more subscription `http(s)://` URLs if every non-empty, non-comment line
    /// in `raw` is an HTTP(S) subscription link (with a path or query string, not a bare proxy host:port).
    static func extractSubscriptionURLs(from raw: String) -> [String] {
        let lines = raw
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") && !$0.hasPrefix("//") }
        guard !lines.isEmpty else { return [] }

        var urls: [String] = []
        var seen = Set<String>()
        for line in lines {
            let lower = line.lowercased()
            guard lower.hasPrefix("http://") || lower.hasPrefix("https://"),
                  let comps = URLComponents(string: line),
                  let host = comps.host, !host.isEmpty else {
                return []
            }
            // Distinguish a web subscription link from an HTTP proxy URI (`http://user:pass@1.2.3.4:8080`)
            let hasPath = !comps.path.isEmpty && comps.path != "/"
            let hasQuery = (comps.query?.isEmpty == false)
            let hasProxyCreds = (comps.user?.isEmpty == false)
            if !hasPath && !hasQuery && (hasProxyCreds || comps.port != nil) {
                return []
            }
            if !seen.contains(line) {
                seen.insert(line)
                urls.append(line)
            }
        }
        return urls
    }

    static func fetchAndAnalyze(
        urlString: String,
        customRemark: String,
        existingSourceName: String?,
        tunnelSession: NETunnelProviderSession?,
        preferredProxyNodeID: String?
    ) async -> Result<SubscriptionImportResult, SubscriptionFetchError> {
        let trimmedURL = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        let redacted = AppRouteConstants.redactURL(trimmedURL)
        guard let url = URL(string: trimmedURL),
              let scheme = url.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"),
              let host = url.host, !host.isEmpty else {
            return .failure(SubscriptionFetchError(message: "订阅链接格式无效"))
        }

        let sessionCfg = URLSessionConfiguration.ephemeral
        sessionCfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        sessionCfg.timeoutIntervalForRequest = 14
        sessionCfg.timeoutIntervalForResource = 20
        let urlSession = URLSession(configuration: sessionCfg)
        defer { urlSession.finishTasksAndInvalidate() }

        var statusCodes: [Int] = []
        var lastDirectDetail = ""
        var networkFailureCount = 0

        for candidate in clientUserAgents {
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 14)
            req.setValue(candidate.header, forHTTPHeaderField: "User-Agent")
            req.setValue("*/*", forHTTPHeaderField: "Accept")

            do {
                let (data, response) = try await urlSession.data(for: req)
                let http = response as? HTTPURLResponse
                let code = http?.statusCode ?? 0
                if code > 0 && !statusCodes.contains(code) {
                    statusCodes.append(code)
                }

                guard code >= 200 && code < 300 else {
                    lastDirectDetail = "HTTP \(code)"
                    AppRouteStore.shared.appendDiagnosticEvent(
                        level: "WARN",
                        category: "SUBSCRIPTION",
                        message: "直连拉取订阅返回 HTTP \(code) [UA=\(candidate.label)] \(redacted)"
                    )
                    continue
                }

                let text = decodeResponseText(data)
                guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    lastDirectDetail = "返回内容为空"
                    continue
                }

                let headerUserInfo: SubscriptionUserInfo? = {
                    guard let rawHeader = http?.value(forHTTPHeaderField: "subscription-userinfo"),
                          !rawHeader.isEmpty else { return nil }
                    return SubscriptionUserInfo(header: rawHeader)
                }()
                let headerTitle = decodeProfileTitle(http?.value(forHTTPHeaderField: "profile-title"))

                switch buildImportResult(
                    rawText: text,
                    sourceURL: trimmedURL,
                    customRemark: customRemark,
                    existingSourceName: existingSourceName,
                    headerTitle: headerTitle,
                    fallbackHostName: host,
                    replaceExisting: true,
                    userInfo: headerUserInfo,
                    fetchMethodSummary: "直连 (\(candidate.label))"
                ) {
                case .success(let result):
                    AppRouteStore.shared.appendDiagnosticEvent(
                        level: "INFO",
                        category: "SUBSCRIPTION",
                        message: "订阅拉取成功 [直连 UA=\(candidate.label)] \(redacted): 有效 \(result.nodes.count) / 原始 \(result.rawCount) (过滤 \(result.filteredInfoCount), 去重 \(result.duplicateCount))"
                    )
                    return .success(result)
                case .failure(let parseErr):
                    lastDirectDetail = parseErr.message
                    AppRouteStore.shared.appendDiagnosticEvent(
                        level: "WARN",
                        category: "SUBSCRIPTION",
                        message: "直连 HTTP 200 但内容未能解析节点 [UA=\(candidate.label)] \(redacted): \(parseErr.message)"
                    )
                }
            } catch {
                networkFailureCount += 1
                lastDirectDetail = error.localizedDescription
                AppRouteStore.shared.appendDiagnosticEvent(
                    level: "WARN",
                    category: "SUBSCRIPTION",
                    message: "直连拉取网络错误 [UA=\(candidate.label)] \(redacted): \(error.localizedDescription)"
                )
                // Avoid waiting through all 5 UAs if the domain itself is unreachable or GFW-blocked.
                if networkFailureCount >= 2 {
                    break
                }
            }
        }

        // Fallback: if direct requests failed (403 Geo/WAF block or GFW timeout) and the extension is connected,
        // try fetching through an active sing-box proxy outbound!
        if let tunnelSession {
            if let proxyResult = await fetchViaRunningExtension(
                urlString: trimmedURL,
                redactedURL: redacted,
                customRemark: customRemark,
                existingSourceName: existingSourceName,
                fallbackHostName: host,
                session: tunnelSession,
                preferredProxyNodeID: preferredProxyNodeID
            ) {
                return .success(proxyResult)
            }
        }

        let summary: String
        if statusCodes == [403] || statusCodes.contains(403) {
            let codesText = statusCodes.map(String.init).joined(separator: "/")
            let proxyHint = (tunnelSession == nil)
                ? "若该机场限制国内直连或开启了地区防护，可先启用已有可用节点或「扫描本机 VPN」协同后再导入。"
                : "已同时尝试直连与当前代理出站仍被拒绝，请检查订阅链接是否已重置或过期。"
            summary = "订阅服务器拒绝访问 (HTTP \(codesText)，已自动尝试 Shadowrocket / ClashMeta 等 5 种客户端标识)。\(proxyHint)"
        } else if !statusCodes.isEmpty {
            let codesText = statusCodes.map(String.init).joined(separator: "/")
            summary = "订阅拉取失败 (HTTP \(codesText))：\(lastDirectDetail)"
        } else {
            let proxyHint = (tunnelSession == nil)
                ? "（若订阅域名在当前网络无法直连，可先开启已有节点或本机 VPN 协同后再试）"
                : ""
            summary = "无法连接订阅服务器：\(lastDirectDetail)\(proxyHint)"
        }

        AppRouteStore.shared.appendDiagnosticEvent(
            level: "ERROR",
            category: "SUBSCRIPTION",
            message: "订阅最终导入失败 \(redacted): \(summary)"
        )
        return .failure(SubscriptionFetchError(message: summary))
    }

    static func analyzeRawText(
        _ rawText: String,
        customRemark: String,
        fallbackName: String,
        replaceExisting: Bool
    ) -> Result<SubscriptionImportResult, SubscriptionFetchError> {
        buildImportResult(
            rawText: rawText,
            sourceURL: nil,
            customRemark: customRemark,
            existingSourceName: nil,
            headerTitle: nil,
            fallbackHostName: fallbackName,
            replaceExisting: replaceExisting,
            userInfo: nil,
            fetchMethodSummary: "文本解析"
        )
    }

    // MARK: - Private Helpers

    private static func fetchViaRunningExtension(
        urlString: String,
        redactedURL: String,
        customRemark: String,
        existingSourceName: String?,
        fallbackHostName: String,
        session: NETunnelProviderSession,
        preferredProxyNodeID: String?
    ) async -> SubscriptionImportResult? {
        let reqObj: [String: Any] = [
            "type": "fetchSub",
            "url": urlString,
            "nodeID": preferredProxyNodeID ?? ""
        ]
        guard let reqData = try? JSONSerialization.data(withJSONObject: reqObj) else { return nil }

        let replyData: Data? = await withCheckedContinuation { continuation in
            let box = ProviderMessageBox(continuation)
            do {
                try session.sendProviderMessage(reqData) { data in
                    box.resume(data)
                }
            } catch {
                box.resume(nil)
            }
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 22) {
                box.resume(nil)
            }
        }

        guard let replyData,
              let payload = try? JSONDecoder().decode(ExtensionSubscriptionFetchPayload.self, from: replyData) else {
            return nil
        }

        guard payload.ok, let body = payload.body, !body.isEmpty else {
            AppRouteStore.shared.appendDiagnosticEvent(
                level: "WARN",
                category: "SUBSCRIPTION",
                message: "经代理扩展拉取订阅未成功 \(redactedURL): \(payload.error ?? "unknown")"
            )
            return nil
        }

        let userInfo: SubscriptionUserInfo? = {
            guard let raw = payload.userInfo, !raw.isEmpty else { return nil }
            return SubscriptionUserInfo(header: raw)
        }()
        let headerTitle = decodeProfileTitle(payload.title)

        switch buildImportResult(
            rawText: body,
            sourceURL: urlString,
            customRemark: customRemark,
            existingSourceName: existingSourceName,
            headerTitle: headerTitle,
            fallbackHostName: fallbackHostName,
            replaceExisting: true,
            userInfo: userInfo,
            fetchMethodSummary: "代理辅助拉取"
        ) {
        case .success(let result):
            AppRouteStore.shared.appendDiagnosticEvent(
                level: "INFO",
                category: "SUBSCRIPTION",
                message: "订阅经代理扩展拉取成功 \(redactedURL): 有效 \(result.nodes.count) 个节点"
            )
            return result
        case .failure(let err):
            AppRouteStore.shared.appendDiagnosticEvent(
                level: "WARN",
                category: "SUBSCRIPTION",
                message: "代理扩展拉取内容解析失败 \(redactedURL): \(err.message)"
            )
            return nil
        }
    }

    private static func buildImportResult(
        rawText: String,
        sourceURL: String?,
        customRemark: String,
        existingSourceName: String?,
        headerTitle: String?,
        fallbackHostName: String,
        replaceExisting: Bool,
        userInfo: SubscriptionUserInfo?,
        fetchMethodSummary: String?
    ) -> Result<SubscriptionImportResult, SubscriptionFetchError> {
        var parseErr: NSError?
        let jsonStr = ApproutecoreAnalyzeSubscription(rawText, &parseErr)
        if let parseErr {
            return .failure(SubscriptionFetchError(message: parseErr.localizedDescription))
        }
        guard let data = jsonStr.data(using: .utf8),
              let report = try? JSONDecoder().decode(SubscriptionAnalysisPayload.self, from: data),
              !report.nodes.isEmpty else {
            return .failure(SubscriptionFetchError(message: "未解析出任何有效代理节点"))
        }

        let nodes = report.nodes.map {
            ProxyNode(
                id: $0.id,
                name: $0.name,
                protocolType: $0.protocolType,
                host: $0.host,
                port: UInt16(clamping: $0.port),
                udpDisabled: $0.udpDisabled ?? false,
                outboundJSON: $0.outboundJSON
            )
        }

        let trimmedRemark = customRemark.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedName: String
        if !trimmedRemark.isEmpty {
            resolvedName = trimmedRemark
        } else if let existingSourceName, !existingSourceName.isEmpty {
            resolvedName = existingSourceName
        } else if let headerTitle, !headerTitle.isEmpty {
            resolvedName = headerTitle
        } else if let suggested = report.suggestedName?.trimmingCharacters(in: .whitespacesAndNewlines), !suggested.isEmpty {
            resolvedName = suggested
        } else {
            resolvedName = fallbackHostName
        }

        let statusLine = report.statusLine?.trimmingCharacters(in: .whitespacesAndNewlines)
        return .success(
            SubscriptionImportResult(
                nodes: nodes,
                sourceURL: sourceURL,
                sourceName: resolvedName,
                replaceExisting: replaceExisting,
                userInfo: userInfo,
                statusLine: (statusLine?.isEmpty == false) ? statusLine : nil,
                rawCount: report.rawCount,
                filteredInfoCount: report.filteredInfoCount,
                duplicateCount: report.duplicateCount,
                fetchMethodSummary: fetchMethodSummary
            )
        )
    }

    private static func decodeResponseText(_ data: Data) -> String {
        if let utf8 = String(data: data, encoding: .utf8) {
            return utf8
        }
        return String(data: data, encoding: .isoLatin1) ?? ""
    }

    private static func decodeProfileTitle(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.lowercased().hasPrefix("base64:") {
            let b64 = String(trimmed.dropFirst("base64:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            if let data = Data(base64Encoded: b64),
               let decoded = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
               !decoded.isEmpty {
                return decoded
            }
        }
        return trimmed.removingPercentEncoding ?? trimmed
    }
}
