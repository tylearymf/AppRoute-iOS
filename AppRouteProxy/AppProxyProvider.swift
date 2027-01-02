import Foundation
import Darwin
import NetworkExtension
import Network
import AppRouteCore

final class AppProxyProvider: NEAppProxyProvider {

    private let lock = NSLock()
    private var runtimeConfig: ExtensionRuntimeConfig = AppRouteStore.shared.loadRuntimeConfig()
    private var activeFlows: [String: NSHashTable<NEAppProxyFlow>] = [:]
    private var activeTCPConnections: [ObjectIdentifier: Network.NWConnection] = [:]
    private var activeUDPSessions: [ObjectIdentifier: UDPFlowSession] = [:]
    private let forwardQueue = DispatchQueue(label: "approute.proxy.forward", qos: .userInitiated, attributes: .concurrent)

    private let localSocksPort: UInt16 = AppRouteConstants.defaultLocalSocksPort
    private let sessionSecret = UUID().uuidString
    private var lastCoreSignature = ""
    private var lastRulesSignature = ""
    private var lastGlobalRouteSignature = ""

    private struct ResolvedRoute {
        let mode: RouteMode
        let node: RuntimeProxyNode?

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

    private final class TCPConnectionLifecycle {
        private let lock = NSLock()
        private var appReadClosed = false
        private var remoteReadClosed = false
        private var didFinish = false
        private var connectTimeout: DispatchWorkItem?
        private let onRelease: () -> Void

        init(onRelease: @escaping () -> Void) {
            self.onRelease = onRelease
        }

        func setConnectTimeout(_ work: DispatchWorkItem) {
            lock.lock()
            if didFinish {
                lock.unlock()
                work.cancel()
                return
            }
            connectTimeout = work
            lock.unlock()
        }

        func cancelConnectTimeout() {
            lock.lock()
            let work = connectTimeout
            connectTimeout = nil
            lock.unlock()
            work?.cancel()
        }

        func markAppReadClosed() -> Bool {
            lock.lock()
            appReadClosed = true
            let shouldCancel = !didFinish && remoteReadClosed
            if shouldCancel { didFinish = true }
            lock.unlock()
            if shouldCancel { onRelease() }
            return shouldCancel
        }

        func markRemoteReadClosed() -> Bool {
            lock.lock()
            remoteReadClosed = true
            let shouldCancel = !didFinish && appReadClosed
            if shouldCancel { didFinish = true }
            lock.unlock()
            if shouldCancel { onRelease() }
            return shouldCancel
        }

        func forceFinish() -> Bool {
            lock.lock()
            let first = !didFinish
            didFinish = true
            let work = connectTimeout
            connectTimeout = nil
            lock.unlock()
            work?.cancel()
            if first { onRelease() }
            return first
        }
    }

    private var isMasterEnabled: Bool {
        lock.lock(); defer { lock.unlock() }
        return runtimeConfig.isEnabled
    }

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        _ = reloadConfigAndCore(forceRestart: true)
        let (enabled, activeCount, totalCount): (Bool, Int, Int) = {
            lock.lock(); defer { lock.unlock() }
            return (runtimeConfig.isEnabled, runtimeConfig.activeNodes.count, runtimeConfig.totalNodeCount)
        }()
        let running = ApproutecoreIsRunning()
        if !enabled {
            AppRouteStore.shared.appendLog(
                FlowLogEntry(
                    bundleId: "SYSTEM",
                    destination: "-",
                    routedVia: "STANDBY",
                    status: "总开关已关闭（直连透传，核心未启动）"
                )
            )
        } else {
            AppRouteStore.shared.appendLog(
                FlowLogEntry(
                    bundleId: "SYSTEM",
                    destination: "127.0.0.1:\(localSocksPort)",
                    routedVia: running ? "SING-BOX" : "DIRECT-ONLY",
                    status: running ? "sing-box 核心已启动 (加载 \(activeCount)/\(totalCount) 节点)" : "核心未启动（仅直连可用）"
                )
            )
        }
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        closeAllFlows()
        TrafficTracker.shared.flush()
        var stopErr: NSError?
        ApproutecoreStop(&stopErr)
        AppRouteStore.shared.appendLog(
            FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "STOP", status: "已停止 (reason=\(reason.rawValue))")
        )
        AppRouteStore.shared.flushLogs()
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let msg = String(data: messageData, encoding: .utf8) ?? ""
        let reloadOutcome = reloadConfigAndCore(forceRestart: msg == "__master_on__")
        let (enabled, activeCount, totalCount): (Bool, Int, Int) = {
            lock.lock(); defer { lock.unlock() }
            return (runtimeConfig.isEnabled, runtimeConfig.activeNodes.count, runtimeConfig.totalNodeCount)
        }()
        let coreState = ApproutecoreIsRunning() ? "sing-box运行中" : "未启动"
        if msg == "__ping__" {
            let masterState = enabled ? "总开关开启" : "总开关已关闭"
            AppRouteStore.shared.appendLog(
                FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "PING", status: "主 App 通信正常 (\(masterState), \(coreState), 活跃\(activeCount)/\(totalCount))")
            )
            completionHandler?(Data("pong (\(masterState), \(coreState), 活跃\(activeCount)/\(totalCount)节点)".utf8))
            return
        }
        if msg == "__master_off__" {
            // Force standby direct mode in memory even if shared-file read raced with the UI write.
            lock.lock()
            runtimeConfig.isEnabled = false
            lastCoreSignature = ""
            lock.unlock()
            if ApproutecoreIsRunning() {
                var stopErr: NSError?
                ApproutecoreStop(&stopErr)
            }
            let closed = closeAllFlows()
            AppRouteStore.shared.appendLog(
                FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "STANDBY", status: "总开关已关闭，停止核心并断开 \(closed) 条连接")
            )
            AppRouteStore.shared.flushLogs()
            completionHandler?(Data("总开关已关闭，已断开 \(closed) 条连接".utf8))
            return
        }
        if msg == "__master_on__" {
            let closed = closeAllFlows()
            AppRouteStore.shared.appendLog(
                FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "SING-BOX", status: "总开关已开启 (\(coreState), 加载 \(activeCount)/\(totalCount) 节点)，重置 \(closed) 条连接")
            )
            AppRouteStore.shared.flushLogs()
            completionHandler?(Data("总开关已开启 (\(coreState))，重置 \(closed) 条连接".utf8))
            return
        }
        if let probeNodeId = extractProbeNodeID(from: msg), let reply = completionHandler {
            guard enabled else {
                let fallback: [String: Any] = ["ok": false, "tag": probeNodeId, "error": "总开关已关闭，请先开启总开关"]
                let data = (try? JSONSerialization.data(withJSONObject: fallback)) ?? Data("{\"ok\":false}".utf8)
                reply(data)
                return
            }
            let nodeId = probeNodeId
            DispatchQueue.global(qos: .userInitiated).async {
                var probeErr: NSError?
                let json = ApproutecoreProbeOutbound(nodeId, 12, &probeErr)
                if probeErr != nil && json.isEmpty {
                    let fallback: [String: Any] = ["ok": false, "tag": nodeId, "error": probeErr?.localizedDescription ?? "出口检测失败"]
                    let data = (try? JSONSerialization.data(withJSONObject: fallback)) ?? Data("{\"ok\":false}".utf8)
                    reply(data)
                } else {
                    reply(Data(json.utf8))
                }
            }
            return
        }
        if !msg.isEmpty {
            let closed = closeFlows(for: msg)
            AppRouteStore.shared.appendLog(
                FlowLogEntry(bundleId: msg, destination: "-", routedVia: "RELOAD", status: "热更新并断开 \(closed) 条旧连接")
            )
            completionHandler?(Data("reloaded (\(coreState)), closed \(closed)".utf8))
        } else {
            var closed = 0
            if reloadOutcome.shouldResetAllFlows {
                closed = closeAllFlows()
                if closed > 0 {
                    AppRouteStore.shared.appendLog(
                        FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "RELOAD", status: "全局配置更新，断开 \(closed) 条存量连接")
                    )
                }
            } else {
                AppRouteStore.shared.flushLogs()
            }
            completionHandler?(Data("reloaded (\(coreState))\(closed > 0 ? ", closed \(closed)" : "")".utf8))
        }
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let bundleId = flow.metaData.sourceAppSigningIdentifier
        let resolved = resolveRoute(for: bundleId)

        if let tcpFlow = flow as? NEAppProxyTCPFlow {
            guard let (targetEndpoint, cleanHost, _, destLabel) = extractEndpoint(from: tcpFlow) else {
                return false
            }
            trackFlow(tcpFlow, bundleId: bundleId)
            forwardQueue.async { [weak self] in
                self?.startTCPFlow(tcpFlow, targetEndpoint: targetEndpoint, cleanHost: cleanHost, destLabel: destLabel, bundleId: bundleId, route: resolved)
            }
            return true
        } else if let udpFlow = flow as? NEAppProxyUDPFlow {
            trackFlow(udpFlow, bundleId: bundleId)
            let shouldRejectQUIC: Bool = {
                lock.lock(); defer { lock.unlock() }
                return runtimeConfig.isEnabled && resolved.mode != .direct && runtimeConfig.rejectQUIC443
            }()
            let flowKey = ObjectIdentifier(udpFlow)
            let session = UDPFlowSession(
                flow: udpFlow,
                bundleId: bundleId,
                routeMode: resolved.mode,
                socksUsername: resolved.socksUsername,
                routeLabel: resolved.logLabel,
                routeID: resolved.node?.id ?? AppRouteConstants.directNodeId,
                nodeHost: resolved.node?.host ?? "",
                nodeUDPDisabled: resolved.node?.udpDisabled ?? false,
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

    // MARK: - sing-box Core Lifecycle (Minimal Runtime Storage Split)

    private func reloadConfigAndCore(forceRestart: Bool) -> (restartedCore: Bool, shouldResetAllFlows: Bool) {
        let fresh = AppRouteStore.shared.loadRuntimeConfig()
        let sigEncoder = JSONEncoder()
        sigEncoder.outputFormatting = [.sortedKeys]
        let nodesSig = (try? sigEncoder.encode(fresh.activeNodes)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
        let coreSig = "\(fresh.isEnabled)|\(nodesSig)"
        let globalSig = "\(fresh.isEnabled)|\(fresh.defaultRouteMode.rawValue)|\(fresh.defaultNodeId)|\(fresh.rejectQUIC443)|\(fresh.rulesSignature)"

        lock.lock()
        let wasEnabled = runtimeConfig.isEnabled
        runtimeConfig = fresh
        let globalChanged = !lastGlobalRouteSignature.isEmpty && globalSig != lastGlobalRouteSignature
        lastGlobalRouteSignature = globalSig
        if !fresh.isEnabled {
            lastCoreSignature = ""
            lock.unlock()
            UDPFlowSession.resetUDPCircuitBreaker()
            if ApproutecoreIsRunning() {
                var stopErr: NSError?
                ApproutecoreStop(&stopErr)
            }
            return (false, wasEnabled || globalChanged)
        }
        let needRulesReload = forceRestart || fresh.rulesSignature != lastRulesSignature
        if needRulesReload {
            lastRulesSignature = fresh.rulesSignature
        }
        let needRestart = forceRestart || coreSig != lastCoreSignature || !ApproutecoreIsRunning()
        if needRestart {
            lastCoreSignature = coreSig
        }
        lock.unlock()

        if needRulesReload {
            let rulesPath: String
            if let url = AppRouteStore.shared.compiledRulesFileURL(),
               FileManager.default.fileExists(atPath: url.path) {
                rulesPath = url.path
            } else {
                rulesPath = ""
            }
            var ruleErr: NSError?
            _ = ApproutecoreLoadRulesFromFile(rulesPath, &ruleErr)
        }

        if needRestart {
            UDPFlowSession.resetUDPCircuitBreaker()
            if let singBoxPath = AppRouteStore.shared.runtimeSingBoxFileURL()?.path {
                var err: NSError?
                let ok = ApproutecoreStartFromFile(
                    singBoxPath,
                    AppRouteConstants.singBoxSecretPlaceholder,
                    sessionSecret,
                    &err
                )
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
        return (needRestart, needRestart || globalChanged)
    }

    // MARK: - TCP Forwarding

    private func startTCPFlow(
        _ flow: NEAppProxyTCPFlow,
        targetEndpoint: Network.NWEndpoint,
        cleanHost: String,
        destLabel: String,
        bundleId: String,
        route: ResolvedRoute
    ) {
        let params = NWParameters.tcp
        let routeLabel: String
        let trafficRouteID: String
        var useProxy = false

        if UDPFlowSession.isPrivateOrLocalIP(cleanHost) {
            params.preferNoProxies = true
            routeLabel = "DIRECT (本地)"
            trafficRouteID = AppRouteConstants.directNodeId
        } else if route.mode == .direct || route.node == nil {
            params.preferNoProxies = true
            routeLabel = "DIRECT"
            trafficRouteID = AppRouteConstants.directNodeId
        } else if route.mode == .rule {
            let decision = ApproutecoreDecideRoute(cleanHost)
            if decision == "reject" {
                let rejectErr = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED))
                flow.closeReadWithError(rejectErr)
                flow.closeWriteWithError(rejectErr)
                recordTCPFailure(bundleId: bundleId, destination: destLabel, routedVia: "REJECT [规则]", statusPrefix: "已拦截", reason: "命中拦截规则")
                return
            } else if decision == "direct" {
                params.preferNoProxies = true
                routeLabel = "DIRECT [规则]"
                trafficRouteID = AppRouteConstants.directNodeId
            } else {
                useProxy = true
                routeLabel = route.logLabel
                trafficRouteID = route.node?.id ?? AppRouteConstants.directNodeId
            }
        } else {
            useProxy = true
            routeLabel = route.logLabel
            trafficRouteID = route.node?.id ?? AppRouteConstants.directNodeId
        }

        var finalRouteLabel = routeLabel
        var finalTrafficRouteID = trafficRouteID

        if useProxy, let node = route.node, let socksUser = route.socksUsername {
            // Fast-fail raw IPv6 literals on IPv4-only proxy nodes BEFORE flow.open so
            // Happy Eyeballs and WebRTC ICE fall back to IPv4 in <1ms instead of fake-connecting
            // and dying with 0 bytes downloaded.
            if UDPFlowSession.isIPv6Literal(cleanHost) && !UDPFlowSession.isIPv6Literal(node.host) {
                let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ENETUNREACH))
                flow.closeReadWithError(err)
                flow.closeWriteWithError(err)
                return
            }

            if ApproutecoreIsRunning(), let socksPort = Network.NWEndpoint.Port(rawValue: localSocksPort) {
                let proxyEndpoint = Network.NWEndpoint.hostPort(host: .ipv4(.loopback), port: socksPort)
                var proxyConfig = ProxyConfiguration(socksv5Proxy: proxyEndpoint)
                proxyConfig.applyCredential(username: socksUser, password: sessionSecret)

                let privacy = NWParameters.PrivacyContext(description: "AppRoute-\(bundleId)")
                privacy.proxyConfigurations = [proxyConfig]
                params.setPrivacyContext(privacy)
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
                finalRouteLabel = route.mode == .rule ? "\(node.name) [降级全局]" : node.name
            } else {
                params.preferNoProxies = true
                finalRouteLabel = "DIRECT (核心未就绪)"
                finalTrafficRouteID = AppRouteConstants.directNodeId
            }
        }

        let flowKey = ObjectIdentifier(flow)
        let connection = Network.NWConnection(to: targetEndpoint, using: params)
        lock.lock()
        activeTCPConnections[flowKey] = connection
        lock.unlock()

        let lifecycle = TCPConnectionLifecycle { [weak self] in
            self?.lock.lock()
            self?.activeTCPConnections.removeValue(forKey: flowKey)
            self?.lock.unlock()
        }

        let stateLock = NSLock()
        var loggedReady = false

        let failFlow: (Error?, String?, Bool) -> Void = { [weak self] err, explicitReason, suppressLog in
            if lifecycle.forceFinish() {
                stateLock.lock()
                let wasReady = loggedReady
                stateLock.unlock()
                if let self, !wasReady, !suppressLog {
                    let reason = explicitReason ?? self.shortTCPError(err)
                    self.recordTCPFailure(bundleId: bundleId, destination: destLabel, routedVia: finalRouteLabel, statusPrefix: "未连通", reason: reason)
                }
                connection.stateUpdateHandler = nil
                flow.closeReadWithError(err)
                flow.closeWriteWithError(err)
                connection.cancel()
            }
        }

        let timeoutWork = DispatchWorkItem {
            failFlow(NSError(domain: NSPOSIXErrorDomain, code: Int(ETIMEDOUT)), "连接超时(15s)", false)
        }
        lifecycle.setConnectTimeout(timeoutWork)
        forwardQueue.asyncAfter(deadline: .now() + 15, execute: timeoutWork)

        connection.stateUpdateHandler = { [weak self] (state: Network.NWConnection.State) in
            switch state {
            case .ready:
                lifecycle.cancelConnectTimeout()
                flow.open(withLocalEndpoint: nil) { openErr in
                    if let openErr {
                        // Silently reclaim speculative/Happy-Eyeballs sockets cancelled by the app itself
                        // so they don't spam failure logs or consume the throttle slot for real errors.
                        if Self.isPeerClosedFlowError(openErr) {
                            failFlow(openErr, nil, true)
                        } else {
                            failFlow(openErr, "打开流失败: \((openErr as NSError).localizedDescription)", false)
                        }
                        return
                    }
                    stateLock.lock()
                    let alreadyLogged = loggedReady
                    loggedReady = true
                    stateLock.unlock()
                    if !alreadyLogged {
                        AppRouteStore.shared.enqueueLog(
                            FlowLogEntry(bundleId: bundleId, destination: destLabel, routedVia: finalRouteLabel, status: "已连通")
                        )
                    }
                    self?.pump(
                        flow: flow,
                        connection: connection,
                        lifecycle: lifecycle,
                        bundleId: bundleId,
                        routeID: finalTrafficRouteID,
                        routeLabel: finalRouteLabel
                    ) { reason in
                        self?.recordTCPFailure(bundleId: bundleId, destination: destLabel, routedVia: finalRouteLabel, statusPrefix: "异常断连", reason: reason)
                    }
                }
            case .waiting(let err):
                failFlow(err, nil, false)
            case .failed(let err):
                failFlow(err, nil, false)
            case .cancelled:
                _ = lifecycle.forceFinish()
            default:
                break
            }
        }
        connection.start(queue: forwardQueue)
    }

    private static func isPeerClosedFlowError(_ err: Error) -> Bool {
        let ns = err as NSError
        if ns.domain == NEAppProxyFlowErrorDomain && ns.code == NEAppProxyFlowError.peerClosed.rawValue {
            return true
        }
        return ns.localizedDescription.localizedCaseInsensitiveContains("peer closed")
    }

    private var tcpFailureLogTimes: [String: TimeInterval] = [:]

    private func recordTCPFailure(bundleId: String, destination: String, routedVia: String, statusPrefix: String, reason: String) {
        let now = Date().timeIntervalSince1970
        let key = "\(bundleId)|\(destination)|\(statusPrefix)"
        lock.lock()
        let last = tcpFailureLogTimes[key] ?? 0
        guard now - last > 8 else {
            lock.unlock()
            return
        }
        tcpFailureLogTimes[key] = now
        lock.unlock()

        let cleanReason = reason.replacingOccurrences(of: "\n", with: " ")
        let shortReason = cleanReason.count > 56 ? String(cleanReason.prefix(56)) + "…" : cleanReason
        AppRouteStore.shared.enqueueLog(
            FlowLogEntry(bundleId: bundleId, destination: destination, routedVia: routedVia, status: "\(statusPrefix): \(shortReason)")
        )
    }

    private func shortTCPError(_ err: Error?) -> String {
        guard let err else { return "连接已关闭" }
        let ns = err as NSError
        let desc = ns.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        if desc.isEmpty {
            return "\(ns.domain)(\(ns.code))"
        }
        return "\(desc) [\(ns.code)]"
    }

    private func pump(
        flow: NEAppProxyTCPFlow,
        connection: Network.NWConnection,
        lifecycle: TCPConnectionLifecycle,
        bundleId: String,
        routeID: String,
        routeLabel: String,
        onEarlyError: @escaping (String) -> Void
    ) {
        let pumpLock = NSLock()
        var downloadedBytes = 0

        func abortBoth(_ err: Error?) {
            if lifecycle.forceFinish() {
                if let err {
                    pumpLock.lock()
                    let down = downloadedBytes
                    pumpLock.unlock()
                    if down < 2048 {
                        onEarlyError("\(shortTCPError(err)) (下行\(down)B)")
                    }
                }
                connection.stateUpdateHandler = nil
                flow.closeReadWithError(err)
                flow.closeWriteWithError(err)
                connection.cancel()
            }
        }

        func readFromApp() {
            flow.readData { data, err in
                if let data, !data.isEmpty {
                    TrafficTracker.shared.add(bundleId: bundleId, routeID: routeID, routeName: routeLabel, uploadBytes: Int64(data.count), downloadBytes: 0)
                    connection.send(content: data, completion: .contentProcessed { sendErr in
                        if sendErr == nil {
                            readFromApp()
                        } else {
                            abortBoth(sendErr)
                        }
                    })
                } else if let err {
                    abortBoth(err)
                } else {
                    connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
                    flow.closeReadWithError(nil)
                    if lifecycle.markAppReadClosed() {
                        connection.cancel()
                    }
                }
            }
        }

        func reportEmptyRemoteClose() {
            pumpLock.lock()
            let down = downloadedBytes
            pumpLock.unlock()
            if down < 64 {
                onEarlyError("远端建连后未返回数据即关闭 (下行\(down)B)")
            }
        }

        func readFromRemote() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, err in
                if let data, !data.isEmpty {
                    pumpLock.lock()
                    downloadedBytes += data.count
                    pumpLock.unlock()
                    TrafficTracker.shared.add(bundleId: bundleId, routeID: routeID, routeName: routeLabel, uploadBytes: 0, downloadBytes: Int64(data.count))
                    flow.write(data) { writeErr in
                        if let writeErr {
                            abortBoth(writeErr)
                        } else if isComplete {
                            flow.closeWriteWithError(nil)
                            reportEmptyRemoteClose()
                            if lifecycle.markRemoteReadClosed() {
                                connection.cancel()
                            }
                        } else {
                            readFromRemote()
                        }
                    }
                } else if let err {
                    abortBoth(err)
                } else if isComplete {
                    flow.closeWriteWithError(nil)
                    reportEmptyRemoteClose()
                    if lifecycle.markRemoteReadClosed() {
                        connection.cancel()
                    }
                } else {
                    readFromRemote()
                }
            }
        }

        readFromApp()
        readFromRemote()
    }

    private func extractProbeNodeID(from jsonString: String) -> String? {
        guard let data = jsonString.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              obj["type"] as? String == "probe" else { return nil }
        return obj["nodeID"] as? String ?? ""
    }

    private func extractEndpoint(from flow: NEAppProxyTCPFlow) -> (Network.NWEndpoint, String, UInt16, String)? {
        if #available(iOS 18.0, *) {
            let ep: Network.NWEndpoint = flow.remoteFlowEndpoint
            if case let .hostPort(host, port) = ep {
                let rawHost: String
                switch host {
                case .name(let name, _):
                    rawHost = name
                case .ipv4(let addr):
                    rawHost = "\(addr)"
                case .ipv6(let addr):
                    rawHost = "\(addr)"
                @unknown default:
                    rawHost = "\(host)"
                }
                let clean = UDPFlowSession.stripZoneID(rawHost)
                let label = clean.contains(":") ? "[\(clean)]:\(port.rawValue)" : "\(clean):\(port.rawValue)"
                return (ep, clean, port.rawValue, label)
            }
            return (ep, UDPFlowSession.stripZoneID("\(ep)"), 0, "\(ep)")
        }
        if let hostEp = flow.remoteEndpoint as? NWHostEndpoint,
           let port = Network.NWEndpoint.Port(hostEp.port) {
            let ep = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(hostEp.hostname), port: port)
            let clean = UDPFlowSession.stripZoneID(hostEp.hostname)
            let label = clean.contains(":") ? "[\(clean)]:\(port.rawValue)" : "\(clean):\(port.rawValue)"
            return (ep, clean, port.rawValue, label)
        }
        return nil
    }

    // MARK: - Flow Tracking

    private func resolveRoute(for bundleId: String) -> ResolvedRoute {
        lock.lock(); defer { lock.unlock() }
        guard runtimeConfig.isEnabled else {
            return ResolvedRoute(mode: .direct, node: nil)
        }
        let mode: RouteMode
        let targetId: String
        if let matched = runtimeConfig.activeRules.first(where: { $0.bundleId.caseInsensitiveCompare(bundleId) == .orderedSame }) {
            mode = matched.routeMode
            targetId = matched.targetNodeId
        } else {
            mode = runtimeConfig.defaultRouteMode
            targetId = runtimeConfig.defaultNodeId
        }
        if mode == .direct || targetId == AppRouteConstants.directNodeId {
            return ResolvedRoute(mode: .direct, node: nil)
        }
        guard let node = runtimeConfig.activeNodes.first(where: { $0.id == targetId }) else {
            return ResolvedRoute(mode: .direct, node: nil)
        }
        return ResolvedRoute(mode: mode, node: node)
    }

    private func trackFlow(_ flow: NEAppProxyFlow, bundleId: String) {
        let key = bundleId.lowercased()
        lock.lock(); defer { lock.unlock() }
        let table = activeFlows[key] ?? NSHashTable<NEAppProxyFlow>.weakObjects()
        table.add(flow)
        activeFlows[key] = table
    }

    private func closeFlows(for bundleId: String) -> Int {
        let key = bundleId.lowercased()
        lock.lock()
        let flows = activeFlows[key]?.allObjects ?? []
        activeFlows[key] = nil
        let tcpConns = flows.compactMap { activeTCPConnections.removeValue(forKey: ObjectIdentifier($0)) }
        let udpToClose = flows.compactMap { activeUDPSessions.removeValue(forKey: ObjectIdentifier($0)) }
        lock.unlock()
        let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNABORTED))
        for conn in tcpConns {
            conn.cancel()
        }
        for session in udpToClose {
            session.close(with: err)
        }
        for f in flows {
            f.closeReadWithError(err)
            f.closeWriteWithError(err)
        }
        return flows.count
    }

    @discardableResult
    private func closeAllFlows() -> Int {
        lock.lock()
        let all = activeFlows.values.flatMap { $0.allObjects }
        activeFlows.removeAll()
        let allTCP = Array(activeTCPConnections.values)
        activeTCPConnections.removeAll()
        let allUDP = Array(activeUDPSessions.values)
        activeUDPSessions.removeAll()
        lock.unlock()
        let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNABORTED))
        for conn in allTCP {
            conn.cancel()
        }
        for session in allUDP {
            session.close(with: err)
        }
        for f in all {
            f.closeReadWithError(err)
            f.closeWriteWithError(err)
        }
        return all.count
    }
}
