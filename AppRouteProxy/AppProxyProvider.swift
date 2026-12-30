import Foundation
import NetworkExtension
import Network
import AppRouteCore

final class AppProxyProvider: NEAppProxyProvider {

    private let lock = NSLock()
    private var config: AppRouteConfig = AppRouteStore.shared.loadConfig()
    private var activeFlows: [String: NSHashTable<NEAppProxyFlow>] = [:]
    private var activeUDPSessions: [ObjectIdentifier: UDPFlowSession] = [:]
    private let forwardQueue = DispatchQueue(label: "approute.proxy.forward", qos: .userInitiated, attributes: .concurrent)

    private let localSocksPort: UInt16 = 10808
    private let sessionSecret = UUID().uuidString
    private var lastCoreSignature = ""

    private struct ResolvedRoute {
        let mode: RouteMode
        let node: ProxyNode?

        var socksUsername: String? {
            guard let node, mode != .direct else { return nil }
            return mode == .rule ? "rule:\(node.id)" : "global:\(node.id)"
        }

        var logLabel: String {
            guard let node, mode != .direct else { return "DIRECT" }
            let suffix = mode == .rule ? "规则" : "全局"
            return "\(node.name) [\(suffix)]"
        }
    }

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        reloadConfigAndCore(forceRestart: true)
        let running = ApproutecoreIsRunning()
        AppRouteStore.shared.appendLog(
            FlowLogEntry(
                bundleId: "SYSTEM",
                destination: "127.0.0.1:\(localSocksPort)",
                routedVia: running ? "SING-BOX" : "DIRECT-ONLY",
                status: running ? "sing-box 核心已启动 (\(config.nodes.count) 节点)" : "核心未启动（仅直连可用）"
            )
        )
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        closeAllFlows()
        var stopErr: NSError?
        ApproutecoreStop(&stopErr)
        AppRouteStore.shared.appendLog(
            FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "STOP", status: "已停止 (reason=\(reason.rawValue))")
        )
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        reloadConfigAndCore(forceRestart: false)
        let msg = String(data: messageData, encoding: .utf8) ?? ""
        let coreState = ApproutecoreIsRunning() ? "sing-box运行中" : "未启动"
        if msg == "__ping__" {
            AppRouteStore.shared.appendLog(
                FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "PING", status: "主 App 通信正常 (\(coreState))")
            )
            completionHandler?(Data("pong (\(coreState), \(config.nodes.count)节点)".utf8))
            return
        }
        if !msg.isEmpty {
            let closed = closeFlows(for: msg)
            AppRouteStore.shared.appendLog(
                FlowLogEntry(bundleId: msg, destination: "-", routedVia: "RELOAD", status: "热更新并断开 \(closed) 条旧连接")
            )
            completionHandler?(Data("reloaded (\(coreState)), closed \(closed)".utf8))
        } else {
            completionHandler?(Data("reloaded (\(coreState))".utf8))
        }
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let bundleId = flow.metaData.sourceAppSigningIdentifier
        let resolved = resolveRoute(for: bundleId)

        if let tcpFlow = flow as? NEAppProxyTCPFlow {
            trackFlow(tcpFlow, bundleId: bundleId)
            return handleTCPFlow(tcpFlow, bundleId: bundleId, route: resolved)
        } else if let udpFlow = flow as? NEAppProxyUDPFlow {
            trackFlow(udpFlow, bundleId: bundleId)
            let shouldRejectQUIC: Bool = {
                lock.lock(); defer { lock.unlock() }
                return config.rejectQUIC443
            }()
            let flowKey = ObjectIdentifier(udpFlow)
            let session = UDPFlowSession(
                flow: udpFlow,
                bundleId: bundleId,
                socksUsername: resolved.socksUsername,
                routeLabel: resolved.logLabel,
                rejectQUIC443: shouldRejectQUIC,
                useSingBox: ApproutecoreIsRunning(),
                localSocksPort: localSocksPort,
                sessionSecret: sessionSecret,
                queue: forwardQueue
            ) { [weak self] in
                self?.lock.lock()
                self?.activeUDPSessions.removeValue(forKey: flowKey)
                self?.lock.unlock()
            }
            lock.lock()
            activeUDPSessions[flowKey] = session
            lock.unlock()
            session.start()
            return true
        }
        return false
    }

    // MARK: - sing-box Core Lifecycle
    private func reloadConfigAndCore(forceRestart: Bool) {
        let fresh = AppRouteStore.shared.loadConfig()
        let compiledRules = AppRouteStore.shared.loadCompiledRulesJSON()
        let nodesSig = (try? JSONEncoder().encode(fresh.nodes)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
        let sig = "\(nodesSig)|rules:\(compiledRules.count):\(compiledRules.hashValue)"

        lock.lock()
        config = fresh
        let needRestart = forceRestart || sig != lastCoreSignature || !ApproutecoreIsRunning()
        if needRestart {
            lastCoreSignature = sig
        }
        lock.unlock()

        if needRestart, let baseJSON = fresh.buildSingBoxConfigJSON(listenPort: localSocksPort, secret: sessionSecret) {
            var injectErr: NSError?
            let injected = ApproutecoreInjectCompiledRulesIntoSingBox(baseJSON, compiledRules, &injectErr)
            let finalJSON = (injectErr == nil && !injected.isEmpty) ? injected : baseJSON

            var err: NSError?
            let ok = ApproutecoreStart(finalJSON, &err)
            if !ok {
                AppRouteStore.shared.appendLog(
                    FlowLogEntry(
                        bundleId: "SYSTEM",
                        destination: "-",
                        routedVia: "ERROR",
                        status: "sing-box 启动失败: \(err?.localizedDescription ?? "unknown")"
                    )
                )
            }
        }
    }

    // MARK: - TCP Forwarding
    private func handleTCPFlow(_ flow: NEAppProxyTCPFlow, bundleId: String, route: ResolvedRoute) -> Bool {
        guard let (targetEndpoint, destLabel) = extractEndpoint(from: flow) else {
            return false
        }

        let params = NWParameters.tcp
        let routeLabel: String

        if let node = route.node, let socksUser = route.socksUsername {
            if ApproutecoreIsRunning(), let socksPort = Network.NWEndpoint.Port(rawValue: localSocksPort) {
                let proxyEndpoint = Network.NWEndpoint.hostPort(host: .ipv4(.loopback), port: socksPort)
                var proxyConfig = ProxyConfiguration(socksv5Proxy: proxyEndpoint)
                proxyConfig.applyCredential(username: socksUser, password: sessionSecret)

                let privacy = NWParameters.PrivacyContext(description: "AppRoute-\(bundleId)")
                privacy.proxyConfigurations = [proxyConfig]
                params.setPrivacyContext(privacy)
                routeLabel = route.logLabel
            } else if let directPort = Network.NWEndpoint.Port(rawValue: node.port),
                      (node.protocolType.uppercased() == "SOCKS5" || node.protocolType.uppercased() == "HTTP") {
                let proxyEndpoint = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(node.host), port: directPort)
                var proxyConfig = node.protocolType.uppercased() == "HTTP"
                    ? ProxyConfiguration(httpCONNECTProxy: proxyEndpoint)
                    : ProxyConfiguration(socksv5Proxy: proxyEndpoint)
                if !node.username.isEmpty {
                    proxyConfig.applyCredential(username: node.username, password: node.password)
                }
                let privacy = NWParameters.PrivacyContext(description: "AppRoute-Fallback-\(bundleId)")
                privacy.proxyConfigurations = [proxyConfig]
                params.setPrivacyContext(privacy)
                routeLabel = node.name
            } else {
                routeLabel = "DIRECT (核心未就绪)"
            }
        } else {
            routeLabel = "DIRECT"
        }

        AppRouteStore.shared.appendLog(
            FlowLogEntry(bundleId: bundleId, destination: destLabel, routedVia: routeLabel, status: "TCP")
        )

        let connection = NWConnection(to: targetEndpoint, using: params)
        connection.stateUpdateHandler = { [weak self] (state: NWConnection.State) in
            switch state {
            case .ready:
                flow.open(withLocalEndpoint: nil) { openErr in
                    if let openErr {
                        connection.cancel()
                        flow.closeReadWithError(openErr)
                        flow.closeWriteWithError(openErr)
                        return
                    }
                    self?.pump(flow: flow, connection: connection)
                }
            case .failed(let err):
                flow.closeReadWithError(err)
                flow.closeWriteWithError(err)
                connection.cancel()
            default:
                break
            }
        }
        connection.start(queue: forwardQueue)
        return true
    }

    private func pump(flow: NEAppProxyTCPFlow, connection: NWConnection) {
        func readFromApp() {
            flow.readData { data, err in
                if let data, !data.isEmpty {
                    connection.send(content: data, completion: .contentProcessed { sendErr in
                        if sendErr == nil {
                            readFromApp()
                        } else {
                            flow.closeReadWithError(sendErr)
                            flow.closeWriteWithError(sendErr)
                            connection.cancel()
                        }
                    })
                } else {
                    connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
                    flow.closeReadWithError(err)
                }
            }
        }

        func readFromRemote() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, err in
                if let data, !data.isEmpty {
                    flow.write(data) { writeErr in
                        if writeErr == nil && !isComplete {
                            readFromRemote()
                        } else {
                            flow.closeWriteWithError(writeErr)
                            connection.cancel()
                        }
                    }
                } else if isComplete || err != nil {
                    flow.closeWriteWithError(err)
                    connection.cancel()
                }
            }
        }

        readFromApp()
        readFromRemote()
    }

    private func extractEndpoint(from flow: NEAppProxyTCPFlow) -> (Network.NWEndpoint, String)? {
        if #available(iOS 18.0, *) {
            let ep: Network.NWEndpoint = flow.remoteFlowEndpoint
            return (ep, "\(ep)")
        }
        if let hostEp = flow.remoteEndpoint as? NWHostEndpoint,
           let port = Network.NWEndpoint.Port(hostEp.port) {
            let ep = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(hostEp.hostname), port: port)
            return (ep, "\(hostEp.hostname):\(hostEp.port)")
        }
        return nil
    }

    // MARK: - Flow Tracking
    private func resolveRoute(for bundleId: String) -> ResolvedRoute {
        lock.lock(); defer { lock.unlock() }
        let mode: RouteMode
        let targetId: String
        if let matched = config.rules.first(where: { $0.enabled && $0.bundleId.caseInsensitiveCompare(bundleId) == .orderedSame }) {
            mode = matched.routeMode
            targetId = matched.targetNodeId
        } else {
            mode = config.defaultRouteMode
            targetId = config.defaultNodeId
        }
        if mode == .direct || targetId == AppRouteConstants.directNodeId {
            return ResolvedRoute(mode: .direct, node: nil)
        }
        guard let node = config.nodes.first(where: { $0.id == targetId }) else {
            return ResolvedRoute(mode: .direct, node: nil)
        }
        return ResolvedRoute(mode: mode, node: node)
    }

    private func trackFlow(_ flow: NEAppProxyFlow, bundleId: String) {
        lock.lock(); defer { lock.unlock() }
        let table = activeFlows[bundleId] ?? NSHashTable<NEAppProxyFlow>.weakObjects()
        table.add(flow)
        activeFlows[bundleId] = table
    }

    private func closeFlows(for bundleId: String) -> Int {
        lock.lock()
        let flows = activeFlows[bundleId]?.allObjects ?? []
        activeFlows[bundleId] = nil
        let udpToClose = flows.compactMap { activeUDPSessions.removeValue(forKey: ObjectIdentifier($0)) }
        lock.unlock()
        let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNABORTED))
        for session in udpToClose {
            session.close(with: err)
        }
        for f in flows {
            f.closeReadWithError(err)
            f.closeWriteWithError(err)
        }
        return flows.count
    }

    private func closeAllFlows() {
        lock.lock()
        let all = activeFlows.values.flatMap { $0.allObjects }
        activeFlows.removeAll()
        let allUDP = Array(activeUDPSessions.values)
        activeUDPSessions.removeAll()
        lock.unlock()
        let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNABORTED))
        for session in allUDP {
            session.close(with: err)
        }
        for f in all {
            f.closeReadWithError(err)
            f.closeWriteWithError(err)
        }
    }
}
