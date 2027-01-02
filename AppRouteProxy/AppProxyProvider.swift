import Foundation
import Darwin
import NetworkExtension
import Network
import AppRouteCore

final class AppProxyProvider: NEAppProxyProvider {

    private let lock = NSLock()
    private var runtimeConfig: ExtensionRuntimeConfig = AppRouteStore.shared.loadRuntimeConfig()
    private var activeFlows: [String: NSHashTable<NEAppProxyFlow>] = [:]
    private var activeTCPContexts: [ObjectIdentifier: ActiveTCPContext] = [:]
    private var activeUDPSessions: [ObjectIdentifier: UDPFlowSession] = [:]
    private var cachedPrivacyContexts: [String: NWParameters.PrivacyContext] = [:]
    private let forwardQueue = DispatchQueue(label: "approute.proxy.forward", qos: .userInitiated, attributes: .concurrent)

    // Strict concurrency & memory budgets for iOS NEAppProxyProvider's 15.0 MB Jetsam ceiling:
    // - Cap simultaneous in-flight TCP/TLS handshakes at 4 so bursty apps (opening 25 sockets in 1ms)
    //   don't spike 5+ MB of simultaneous X.509 certificate verification buffers.
    // - Cap active open TCP tunnels at 10 (evicting idle HTTP keep-alive sockets first, then queuing bursts).
    private let maxConcurrentHandshakes = 4
    private let maxActiveTCPFlows = 10
    private let maxPendingTCPQueue = 28
    private var inFlightHandshakes = 0
    private var pendingTCPQueue: [PendingTCPStart] = []

    private let localSocksPort: UInt16 = AppRouteConstants.defaultLocalSocksPort
    private let sessionSecret = UUID().uuidString
    private let processBootAt = Date()
    private var lastCoreSignature = ""
    private var lastRulesSignature = ""
    private var lastGlobalRouteSignature = ""
    private var peakFootprintBytes: UInt64 = 0
    private var coreStartCount: Int = 0
    private var lastReloadReason: String = "boot"
    private var heartbeatTimer: DispatchSourceTimer?
    private var lastMemTrimAt: TimeInterval = 0
    private var lastMemWarnLogAt: TimeInterval = 0

    private struct PendingTCPStart {
        let flow: NEAppProxyTCPFlow
        let targetEndpoint: Network.NWEndpoint
        let cleanHost: String
        let destLabel: String
        let bundleId: String
        let route: ResolvedRoute
        let enqueuedUptime: TimeInterval
    }

    private final class ActiveTCPContext {
        let flow: NEAppProxyTCPFlow
        let connection: Network.NWConnection
        let lifecycle: TCPConnectionLifecycle
        private let stateLock = NSLock()
        private var lastActivityUptime: TimeInterval
        private var evicted = false

        init(flow: NEAppProxyTCPFlow, connection: Network.NWConnection, lifecycle: TCPConnectionLifecycle) {
            self.flow = flow
            self.connection = connection
            self.lifecycle = lifecycle
            self.lastActivityUptime = ProcessInfo.processInfo.systemUptime
        }

        func touch() {
            stateLock.lock()
            lastActivityUptime = ProcessInfo.processInfo.systemUptime
            stateLock.unlock()
        }

        var lastUptime: TimeInterval {
            stateLock.lock()
            defer { stateLock.unlock() }
            return lastActivityUptime
        }

        func markEvicted() {
            stateLock.lock()
            evicted = true
            stateLock.unlock()
        }

        var wasEvicted: Bool {
            stateLock.lock()
            defer { stateLock.unlock() }
            return evicted
        }
    }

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
        private var handshakeCompleted = false
        private var didFinish = false
        private var connectTimeout: DispatchWorkItem?
        private let onHandshakeDone: () -> Void
        private let onRelease: () -> Void

        init(onHandshakeDone: @escaping () -> Void, onRelease: @escaping () -> Void) {
            self.onHandshakeDone = onHandshakeDone
            self.onRelease = onRelease
        }

        func completeHandshakeIfNeeded() {
            lock.lock()
            let first = !handshakeCompleted
            handshakeCompleted = true
            lock.unlock()
            if first { onHandshakeDone() }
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
            let needHandshakeRelease = !handshakeCompleted
            handshakeCompleted = true
            let work = connectTimeout
            connectTimeout = nil
            lock.unlock()
            work?.cancel()
            if needHandshakeRelease { onHandshakeDone() }
            if first { onRelease() }
            return first
        }
    }

    private var isMasterEnabled: Bool {
        lock.lock(); defer { lock.unlock() }
        return runtimeConfig.isEnabled
    }

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        let currentPID = getpid()
        if let prev = AppRouteStore.shared.loadExtensionHeartbeat(), prev.pid != currentPID {
            if !prev.cleanExit {
                let peakMB = AppRouteConstants.formatMegabytes(prev.peakFootprintBytes)
                let lastMB = AppRouteConstants.formatMegabytes(prev.footprintBytes)
                let availMB = AppRouteConstants.formatMegabytes(prev.availableBytes)
                let warnMsg = "检测到上次扩展进程非正常终止(疑似系统内存回收或覆盖升级): PID=\(prev.pid), 版本=\(prev.version), 最后驻留=\(lastMB), 峰值=\(peakMB), 剩余预算=\(availMB), 连接=TCP \(prev.activeTCPCount)/UDP \(prev.activeUDPCount)"
                AppRouteStore.shared.appendDiagnosticEventSync(level: "WARN", category: "LIFECYCLE", message: warnMsg)
                AppRouteStore.shared.appendLog(
                    FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "WARN", status: "上次扩展异常退出 (驻留\(lastMB)/余\(availMB))")
                )
            } else {
                AppRouteStore.shared.appendDiagnosticEventSync(
                    level: "INFO",
                    category: "LIFECYCLE",
                    message: "扩展新进程启动 (PID=\(currentPID), 版本=\(AppRouteConstants.versionDisplayString))；上次正常退出原因: \(prev.stopReasonText ?? "unknown")"
                )
            }
        } else {
            AppRouteStore.shared.appendDiagnosticEventSync(
                level: "INFO",
                category: "LIFECYCLE",
                message: "扩展进程启动 (PID=\(currentPID), 版本=\(AppRouteConstants.versionDisplayString))"
            )
        }

        _ = reloadConfigAndCore(forceRestart: true, trigger: "startProxy")
        startHeartbeatMonitor()

        let (enabled, activeCount, totalCount): (Bool, Int, Int) = {
            lock.lock(); defer { lock.unlock() }
            return (runtimeConfig.isEnabled, runtimeConfig.activeNodes.count, runtimeConfig.totalNodeCount)
        }()
        let running = ApproutecoreIsRunning()
        let memText = currentMemoryShortSummary()
        if !enabled {
            AppRouteStore.shared.appendLog(
                FlowLogEntry(
                    bundleId: "SYSTEM",
                    destination: "-",
                    routedVia: "STANDBY",
                    status: "总开关已关闭（直连透传，\(AppRouteConstants.buildRevision.isEmpty ? AppRouteConstants.versionDisplayString : AppRouteConstants.buildRevision)）"
                )
            )
        } else {
            AppRouteStore.shared.appendLog(
                FlowLogEntry(
                    bundleId: "SYSTEM",
                    destination: "127.0.0.1:\(localSocksPort)",
                    routedVia: running ? "SING-BOX" : "DIRECT-ONLY",
                    status: running
                        ? "sing-box 已启动 (活跃 \(activeCount)/\(totalCount) 节点 · \(memText))"
                        : "核心未启动（仅直连可用 · \(memText)）"
                )
            )
        }
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stopHeartbeatMonitor()
        let reasonText = Self.describeStopReason(reason)
        closeAllFlows()
        TrafficTracker.shared.flush()
        var stopErr: NSError?
        ApproutecoreStop(&stopErr)
        recordHeartbeatSnapshot(cleanExit: true, stopReasonCode: reason.rawValue, stopReasonText: reasonText)
        AppRouteStore.shared.appendDiagnosticEventSync(
            level: "INFO",
            category: "LIFECYCLE",
            message: "stopProxy 调用: \(reasonText) (code=\(reason.rawValue), \(currentMemoryShortSummary()))"
        )
        AppRouteStore.shared.appendLog(
            FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "STOP", status: "扩展已停止: \(reasonText)")
        )
        AppRouteStore.shared.flushLogs()
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let msg = String(data: messageData, encoding: .utf8) ?? ""

        // 1. Read-only health/version ping — NEVER reload or restart sing-box here.
        if msg == "__ping__" {
            let (enabled, activeCount, totalCount): (Bool, Int, Int) = {
                lock.lock(); defer { lock.unlock() }
                return (runtimeConfig.isEnabled, runtimeConfig.activeNodes.count, runtimeConfig.totalNodeCount)
            }()
            let coreState = ApproutecoreIsRunning() ? "sing-box运行中" : "未启动"
            let masterState = enabled ? "总开关开启" : "总开关已关闭"
            let memText = currentMemoryShortSummary()
            recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
            AppRouteStore.shared.appendLog(
                FlowLogEntry(
                    bundleId: "SYSTEM",
                    destination: "-",
                    routedVia: "PING",
                    status: "\(AppRouteConstants.versionDisplayString) | \(masterState), \(coreState), 活跃\(activeCount)/\(totalCount), \(memText)"
                )
            )
            completionHandler?(Data("pong (\(AppRouteConstants.versionDisplayString), \(masterState), \(coreState), 活跃\(activeCount)/\(totalCount), \(memText))".utf8))
            return
        }

        // 2. Exit IP probe — only ensure core is booted if master is enabled and core isn't running yet.
        if let probeNodeId = extractProbeNodeID(from: msg), let reply = completionHandler {
            let enabled = isMasterEnabled
            if enabled && !ApproutecoreIsRunning() {
                _ = reloadConfigAndCore(forceRestart: false, trigger: "probe_wakeup")
            }
            guard isMasterEnabled else {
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

        // 3. Proxy-assisted subscription fetch — uses running sing-box outbound when direct fetch is geo/WAF/GFW blocked.
        if let fetchReq = extractFetchSubscriptionRequest(from: msg), let reply = completionHandler {
            if isMasterEnabled && !ApproutecoreIsRunning() {
                _ = reloadConfigAndCore(forceRestart: false, trigger: "fetchSub_wakeup")
            }
            let chosenTag: String = {
                lock.lock(); defer { lock.unlock() }
                if !fetchReq.nodeID.isEmpty, runtimeConfig.activeNodes.contains(where: { $0.id == fetchReq.nodeID }) {
                    return fetchReq.nodeID
                }
                return runtimeConfig.activeNodes.first?.id ?? ""
            }()
            guard isMasterEnabled, ApproutecoreIsRunning(), !chosenTag.isEmpty else {
                let fallback: [String: Any] = ["ok": false, "statusCode": 0, "error": "当前无运行中的代理出站节点可用于代拉取"]
                let data = (try? JSONSerialization.data(withJSONObject: fallback)) ?? Data("{\"ok\":false}".utf8)
                reply(data)
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                var fetchErr: NSError?
                let json = ApproutecoreFetchSubscriptionViaOutbound(fetchReq.url, chosenTag, 18, &fetchErr)
                if fetchErr != nil && json.isEmpty {
                    let fallback: [String: Any] = ["ok": false, "statusCode": 0, "error": fetchErr?.localizedDescription ?? "经代理拉取订阅失败"]
                    let data = (try? JSONSerialization.data(withJSONObject: fallback)) ?? Data("{\"ok\":false}".utf8)
                    reply(data)
                } else {
                    reply(Data(json.utf8))
                }
            }
            return
        }

        // 4. Master off -> enter zero-memory standby direct mode immediately.
        if msg == "__master_off__" {
            lock.lock()
            runtimeConfig.isEnabled = false
            lastCoreSignature = ""
            lastReloadReason = "master_off"
            lock.unlock()
            if ApproutecoreIsRunning() {
                var stopErr: NSError?
                ApproutecoreStop(&stopErr)
            }
            let closed = closeAllFlows()
            recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
            AppRouteStore.shared.appendDiagnosticEvent(level: "INFO", category: "CORE", message: "总开关关闭: 停止 sing-box 并断开 \(closed) 条连接")
            AppRouteStore.shared.appendLog(
                FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "STANDBY", status: "总开关已关闭，停止核心并断开 \(closed) 条连接")
            )
            AppRouteStore.shared.flushLogs()
            completionHandler?(Data("总开关已关闭，已断开 \(closed) 条连接".utf8))
            return
        }

        // 5. Master on or config change -> diff-based reload (only restarts sing-box if not running or active nodes changed).
        let triggerLabel = msg.isEmpty ? "config_sync" : msg
        let reloadOutcome = reloadConfigAndCore(forceRestart: false, trigger: triggerLabel)
        let (_, activeCount, totalCount): (Bool, Int, Int) = {
            lock.lock(); defer { lock.unlock() }
            return (runtimeConfig.isEnabled, runtimeConfig.activeNodes.count, runtimeConfig.totalNodeCount)
        }()
        let coreState = ApproutecoreIsRunning() ? "sing-box运行中" : "未启动"

        if msg == "__master_on__" {
            let closed = closeAllFlows()
            AppRouteStore.shared.appendLog(
                FlowLogEntry(
                    bundleId: "SYSTEM",
                    destination: "-",
                    routedVia: "SING-BOX",
                    status: "总开关生效 (\(coreState), 活跃 \(activeCount)/\(totalCount) 节点)，重置 \(closed) 条连接"
                )
            )
            AppRouteStore.shared.flushLogs()
            completionHandler?(Data("已就绪 (\(coreState), 活跃\(activeCount)/\(totalCount))，重置 \(closed) 条连接".utf8))
            return
        }
        if !msg.isEmpty {
            let closed = closeFlows(for: msg)
            if closed > 0 || reloadOutcome.restartedCore {
                AppRouteStore.shared.appendLog(
                    FlowLogEntry(
                        bundleId: msg,
                        destination: "-",
                        routedVia: "RELOAD",
                        status: reloadOutcome.restartedCore
                            ? "切换出站并重载核心 (\(reloadOutcome.reason))，断开 \(closed) 条旧连接"
                            : "策略热更新，断开 \(closed) 条旧连接"
                    )
                )
            }
            completionHandler?(Data("reloaded (\(coreState)), closed \(closed)".utf8))
        } else {
            var closed = 0
            if reloadOutcome.shouldResetAllFlows {
                closed = closeAllFlows()
                if closed > 0 || reloadOutcome.restartedCore {
                    AppRouteStore.shared.appendLog(
                        FlowLogEntry(
                            bundleId: "SYSTEM",
                            destination: "-",
                            routedVia: "RELOAD",
                            status: "全局配置更新 (\(reloadOutcome.reason))，断开 \(closed) 条存量连接"
                        )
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
            if UDPFlowSession.isUnspecifiedIP(cleanHost) {
                let err = NSError(domain: NSPOSIXErrorDomain, code: Int(EADDRNOTAVAIL))
                tcpFlow.closeReadWithError(err)
                tcpFlow.closeWriteWithError(err)
                return true
            }
            trackFlow(tcpFlow, bundleId: bundleId)
            forwardQueue.async { [weak self] in
                self?.scheduleOrStartTCPFlow(
                    PendingTCPStart(
                        flow: tcpFlow,
                        targetEndpoint: targetEndpoint,
                        cleanHost: cleanHost,
                        destLabel: destLabel,
                        bundleId: bundleId,
                        route: resolved,
                        enqueuedUptime: ProcessInfo.processInfo.systemUptime
                    )
                )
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

    private func reloadConfigAndCore(forceRestart: Bool, trigger: String) -> (restartedCore: Bool, shouldResetAllFlows: Bool, reason: String) {
        let fresh = AppRouteStore.shared.loadRuntimeConfig()
        let sigEncoder = JSONEncoder()
        sigEncoder.outputFormatting = [.sortedKeys]
        let nodesSig = (try? sigEncoder.encode(fresh.activeNodes)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
        let coreSig = "\(fresh.isEnabled)|\(nodesSig)"
        let globalSig = "\(fresh.isEnabled)|\(fresh.defaultRouteMode.rawValue)|\(fresh.defaultNodeId)|\(fresh.rejectQUIC443)|\(fresh.rulesSignature)"
        let runningBefore = ApproutecoreIsRunning()

        lock.lock()
        let wasEnabled = runtimeConfig.isEnabled
        let prevCoreSig = lastCoreSignature
        let prevRulesSig = lastRulesSignature
        runtimeConfig = fresh
        let globalChanged = !lastGlobalRouteSignature.isEmpty && globalSig != lastGlobalRouteSignature
        lastGlobalRouteSignature = globalSig
        if !fresh.isEnabled {
            lastCoreSignature = ""
            lastReloadReason = "standby_disabled(\(trigger))"
            cachedPrivacyContexts.removeAll()
            lock.unlock()
            UDPFlowSession.resetUDPCircuitBreaker()
            if runningBefore {
                var stopErr: NSError?
                ApproutecoreStop(&stopErr)
                AppRouteStore.shared.appendDiagnosticEvent(level: "INFO", category: "CORE", message: "sing-box 已停止 (原因: 总开关关闭, trigger=\(trigger))")
            }
            recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
            return (false, wasEnabled || globalChanged, "standby")
        }
        let needRulesReload = forceRestart || fresh.rulesSignature != prevRulesSig
        if needRulesReload {
            lastRulesSignature = fresh.rulesSignature
        }
        let sigChanged = coreSig != prevCoreSig
        let needRestart = forceRestart || sigChanged || !runningBefore
        let restartReason: String
        if forceRestart {
            restartReason = "初始化启动(\(trigger))"
        } else if !runningBefore {
            restartReason = "核心未运行自动拉起(\(trigger))"
        } else if sigChanged {
            restartReason = "活跃出站节点变更(\(trigger))"
        } else if needRulesReload {
            restartReason = "分流规则集热更新(\(trigger))"
        } else {
            restartReason = "路由映射同步(\(trigger))"
        }
        if needRestart {
            lastCoreSignature = coreSig
            coreStartCount += 1
            lastReloadReason = restartReason
            cachedPrivacyContexts.removeAll()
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
            if let ruleErr {
                AppRouteStore.shared.appendDiagnosticEvent(
                    level: "ERROR",
                    category: "RULES",
                    message: "扩展加载分流规则失败: \(ruleErr.localizedDescription)"
                )
            } else {
                AppRouteStore.shared.appendDiagnosticEvent(
                    level: "INFO",
                    category: "RULES",
                    message: "扩展已加载分流规则 (\(rulesPath.isEmpty ? "内置默认" : "自定义编译文件"), sig=\(fresh.rulesSignature))"
                )
            }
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
                    let errMsg = err?.localizedDescription ?? "unknown"
                    AppRouteStore.shared.appendDiagnosticEventSync(
                        level: "ERROR",
                        category: "CORE",
                        message: "sing-box 启动失败 (\(restartReason)): \(errMsg) | \(currentMemoryShortSummary())"
                    )
                    AppRouteStore.shared.appendLog(
                        FlowLogEntry(
                            bundleId: "SYSTEM",
                            destination: "-",
                            routedVia: "ERROR",
                            status: "sing-box 启动失败: \(errMsg)"
                        )
                    )
                } else {
                    AppRouteStore.shared.appendDiagnosticEvent(
                        level: "INFO",
                        category: "CORE",
                        message: "sing-box 核心启动成功: 原因=\(restartReason), 活跃节点=\(fresh.activeNodes.count)/\(fresh.totalNodeCount), \(currentMemoryShortSummary())"
                    )
                }
            }
        }
        recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
        return (needRestart, needRestart || globalChanged, restartReason)
    }

    // MARK: - Memory & Heartbeat Telemetry

    private func currentMemoryShortSummary() -> String {
        let foot = AppRoutePhysFootprintBytes()
        let avail = AppRouteAvailableMemoryBytes()
        lock.lock()
        if foot > peakFootprintBytes { peakFootprintBytes = foot }
        lock.unlock()
        return String(format: "内存%.1fM/余%.1fM", Double(foot) / 1_048_576.0, Double(avail) / 1_048_576.0)
    }

    private func startHeartbeatMonitor() {
        stopHeartbeatMonitor()
        recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
        let timer = DispatchSource.makeTimerSource(queue: forwardQueue)
        timer.schedule(deadline: .now() + 5, repeating: 5)
        timer.setEventHandler { [weak self] in
            autoreleasepool {
                self?.checkMemoryAndWriteHeartbeat()
            }
        }
        lock.lock()
        heartbeatTimer = timer
        lock.unlock()
        timer.resume()
    }

    private func stopHeartbeatMonitor() {
        lock.lock()
        let timer = heartbeatTimer
        heartbeatTimer = nil
        lock.unlock()
        timer?.cancel()
    }

    private func checkMemoryAndWriteHeartbeat() {
        // Sweep idle keep-alive sockets so inactive connections don't hold ~350KB each against the 15MB ceiling.
        let availNow = AppRouteAvailableMemoryBytes()
        let idleThreshold: TimeInterval = (availNow > 0 && availNow < 4_500_000) ? 4.0 : 18.0
        _ = evictIdleTCPFlows(olderThan: idleThreshold, maxToEvict: 6)

        let beforeFoot = AppRoutePhysFootprintBytes()
        let beforeAvail = AppRouteAvailableMemoryBytes()
        let now = Date().timeIntervalSince1970
        var shouldTrim = false
        var shouldLogWarn = false
        lock.lock()
        if beforeFoot > peakFootprintBytes { peakFootprintBytes = beforeFoot }
        // iOS NEAppProxyProvider total Jetsam ceiling is 15.0 MB; silently trim below 4.2 MB headroom,
        // and only emit a WARN log when remaining headroom drops below 2.4 MB.
        if ((beforeAvail > 0 && beforeAvail < 4_400_000) || beforeFoot > 11_500_000) && (now - lastMemTrimAt > 8) {
            lastMemTrimAt = now
            shouldTrim = true
            if beforeAvail > 0 && beforeAvail < 2_500_000 && (now - lastMemWarnLogAt > 30) {
                lastMemWarnLogAt = now
                shouldLogWarn = true
            }
        }
        lock.unlock()

        if shouldTrim {
            if beforeAvail > 0 && beforeAvail < 2_800_000 {
                _ = evictIdleTCPFlows(olderThan: 1.5, maxToEvict: 4)
            }
            ApproutecoreTrimMemory()
            if shouldLogWarn {
                let afterFoot = AppRoutePhysFootprintBytes()
                let afterAvail = AppRouteAvailableMemoryBytes()
                AppRouteStore.shared.appendDiagnosticEvent(
                    level: "WARN",
                    category: "MEMORY",
                    message: "扩展内存接近 15MB 上限，已回收空闲连接与缓存: 驻留 \(AppRouteConstants.formatMegabytes(beforeFoot))->\(AppRouteConstants.formatMegabytes(afterFoot)), 剩余预算 \(AppRouteConstants.formatMegabytes(beforeAvail))->\(AppRouteConstants.formatMegabytes(afterAvail))"
                )
            }
        }
        recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
    }

    private func recordHeartbeatSnapshot(cleanExit: Bool, stopReasonCode: Int?, stopReasonText: String?) {
        let foot = AppRoutePhysFootprintBytes()
        let avail = AppRouteAvailableMemoryBytes()
        let snapshot: ExtensionHeartbeat = {
            lock.lock()
            defer { lock.unlock() }
            if foot > peakFootprintBytes { peakFootprintBytes = foot }
            return ExtensionHeartbeat(
                pid: getpid(),
                version: AppRouteConstants.versionDisplayString,
                bootAt: processBootAt,
                updatedAt: Date(),
                cleanExit: cleanExit,
                stopReasonCode: stopReasonCode,
                stopReasonText: stopReasonText,
                footprintBytes: foot,
                peakFootprintBytes: peakFootprintBytes,
                availableBytes: avail,
                activeTCPCount: activeTCPContexts.count,
                activeUDPCount: activeUDPSessions.count,
                coreStartCount: coreStartCount,
                lastReloadReason: lastReloadReason
            )
        }()
        AppRouteStore.shared.saveExtensionHeartbeat(snapshot)
    }

    private static func describeStopReason(_ reason: NEProviderStopReason) -> String {
        switch reason.rawValue {
        case 0: return "无特定原因(none)"
        case 1: return "用户手动断开(userInitiated)"
        case 2: return "认证失败(providerFailed)"
        case 3: return "无可用网络(noNetworkAvailable)"
        case 4: return "网络切换待恢复(unrecoverableNetworkChange)"
        case 5: return "配置被停用(providerDisabled)"
        case 6: return "认证已取消(authenticationCanceled)"
        case 7: return "VPN配置变更或移除(configurationFailed/Removed)"
        case 8: return "系统空闲休眠(idleTimeout)"
        case 9: return "配置已停用(configurationDisabled)"
        case 10: return "配置已移除(configurationRemoved)"
        case 11: return "被更高优先级配置接管(superceded)"
        case 12: return "宿主App更新或卸载(userLogout/appUpdate)"
        case 13, 14: return "系统休眠/睡眠断开(sleep)"
        default: return "系统停止(code=\(reason.rawValue))"
        }
    }

    // MARK: - TCP Concurrency Gate, Idle Keep-Alive Eviction & Shared PrivacyContext

    private func sharedPrivacyContext(for socksUser: String, socksPort: Network.NWEndpoint.Port) -> NWParameters.PrivacyContext {
        lock.lock()
        if let existing = cachedPrivacyContexts[socksUser] {
            lock.unlock()
            return existing
        }
        let proxyEndpoint = Network.NWEndpoint.hostPort(host: .ipv4(.loopback), port: socksPort)
        var proxyConfig = ProxyConfiguration(socksv5Proxy: proxyEndpoint)
        proxyConfig.applyCredential(username: socksUser, password: sessionSecret)
        let privacy = NWParameters.PrivacyContext(description: "AppRoute-\(socksUser)")
        privacy.proxyConfigurations = [proxyConfig]
        cachedPrivacyContexts[socksUser] = privacy
        lock.unlock()
        return privacy
    }

    @discardableResult
    private func evictIdleTCPFlows(olderThan minIdleSeconds: TimeInterval, maxToEvict: Int) -> Int {
        let now = ProcessInfo.processInfo.systemUptime
        lock.lock()
        let candidates = activeTCPContexts.values
            .filter { now - $0.lastUptime >= minIdleSeconds }
            .sorted { $0.lastUptime < $1.lastUptime }
            .prefix(maxToEvict)
        lock.unlock()

        var evictedCount = 0
        for ctx in candidates {
            ctx.markEvicted()
            if ctx.lifecycle.forceFinish() {
                evictedCount += 1
                ctx.connection.stateUpdateHandler = nil
                ctx.flow.closeReadWithError(nil)
                ctx.flow.closeWriteWithError(nil)
                ctx.connection.cancel()
            }
        }
        return evictedCount
    }

    private func scheduleOrStartTCPFlow(_ item: PendingTCPStart) {
        let avail = AppRouteAvailableMemoryBytes()
        if avail > 0 && avail < 3_600_000 {
            _ = evictIdleTCPFlows(olderThan: 1.5, maxToEvict: 4)
            ApproutecoreTrimMemory()
        }

        lock.lock()
        let needSlotEvict = activeTCPContexts.count >= maxActiveTCPFlows
        lock.unlock()
        if needSlotEvict {
            _ = evictIdleTCPFlows(olderThan: 1.5, maxToEvict: 3)
        }

        let latestAvail = AppRouteAvailableMemoryBytes()
        lock.lock()
        // Hard emergency floor: if free headroom is < 1.8 MB and active sockets are still full,
        // shed new burst connections gracefully rather than letting Jetsam kill the entire tunnel.
        if latestAvail > 0 && latestAvail < 1_850_000 && activeTCPContexts.count >= 6 {
            lock.unlock()
            let err = NSError(domain: NSPOSIXErrorDomain, code: Int(EAGAIN))
            item.flow.closeReadWithError(err)
            item.flow.closeWriteWithError(err)
            return
        }

        if inFlightHandshakes < maxConcurrentHandshakes && activeTCPContexts.count < maxActiveTCPFlows {
            inFlightHandshakes += 1
            lock.unlock()
            startTCPFlow(
                item.flow,
                targetEndpoint: item.targetEndpoint,
                cleanHost: item.cleanHost,
                destLabel: item.destLabel,
                bundleId: item.bundleId,
                route: item.route,
                reservedHandshakeSlot: true
            )
            return
        }

        if pendingTCPQueue.count >= maxPendingTCPQueue {
            let dropped = pendingTCPQueue.removeFirst()
            pendingTCPQueue.append(item)
            lock.unlock()
            let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNABORTED))
            dropped.flow.closeReadWithError(err)
            dropped.flow.closeWriteWithError(err)
            return
        }
        pendingTCPQueue.append(item)
        lock.unlock()
    }

    private func onHandshakeSlotReleased() {
        lock.lock()
        if inFlightHandshakes > 0 {
            inFlightHandshakes -= 1
        }
        lock.unlock()
        drainPendingTCPQueue()
    }

    private func drainPendingTCPQueue() {
        while true {
            let now = ProcessInfo.processInfo.systemUptime
            lock.lock()
            while let first = pendingTCPQueue.first, now - first.enqueuedUptime > 10.0 {
                let expired = pendingTCPQueue.removeFirst()
                lock.unlock()
                let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ETIMEDOUT))
                expired.flow.closeReadWithError(err)
                expired.flow.closeWriteWithError(err)
                lock.lock()
            }
            guard !pendingTCPQueue.isEmpty,
                  inFlightHandshakes < maxConcurrentHandshakes,
                  activeTCPContexts.count < maxActiveTCPFlows else {
                lock.unlock()
                return
            }
            let next = pendingTCPQueue.removeFirst()
            inFlightHandshakes += 1
            lock.unlock()

            forwardQueue.async { [weak self] in
                self?.startTCPFlow(
                    next.flow,
                    targetEndpoint: next.targetEndpoint,
                    cleanHost: next.cleanHost,
                    destLabel: next.destLabel,
                    bundleId: next.bundleId,
                    route: next.route,
                    reservedHandshakeSlot: true
                )
            }
        }
    }

    // MARK: - TCP Forwarding

    private func startTCPFlow(
        _ flow: NEAppProxyTCPFlow,
        targetEndpoint: Network.NWEndpoint,
        cleanHost: String,
        destLabel: String,
        bundleId: String,
        route: ResolvedRoute,
        reservedHandshakeSlot: Bool
    ) {
        let releaseReservedSlotIfEarlyExit: () -> Void = { [weak self] in
            if reservedHandshakeSlot {
                self?.onHandshakeSlotReleased()
            }
        }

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
                releaseReservedSlotIfEarlyExit()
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
                releaseReservedSlotIfEarlyExit()
                let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ENETUNREACH))
                flow.closeReadWithError(err)
                flow.closeWriteWithError(err)
                return
            }

            if ApproutecoreIsRunning(), let socksPort = Network.NWEndpoint.Port(rawValue: localSocksPort) {
                // Reuse one shared PrivacyContext per SOCKS user instead of allocating a new native
                // nw_context per TCP socket inside the 15 MB extension budget.
                params.setPrivacyContext(sharedPrivacyContext(for: socksUser, socksPort: socksPort))
            } else if let directPort = Network.NWEndpoint.Port(rawValue: node.port),
                      (node.protocolType.uppercased() == "SOCKS5" || node.protocolType.uppercased() == "HTTP") {
                let fallbackKey = "fallback:\(node.id)"
                let privacy: NWParameters.PrivacyContext = {
                    lock.lock()
                    if let cached = cachedPrivacyContexts[fallbackKey] {
                        lock.unlock()
                        return cached
                    }
                    let proxyEndpoint = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(node.host), port: directPort)
                    var proxyConfig = node.protocolType.uppercased() == "HTTP"
                        ? ProxyConfiguration(httpCONNECTProxy: proxyEndpoint)
                        : ProxyConfiguration(socksv5Proxy: proxyEndpoint)
                    if !node.username.isEmpty {
                        proxyConfig.applyCredential(username: node.username, password: node.password)
                    }
                    let ctx = NWParameters.PrivacyContext(description: "AppRoute-\(fallbackKey)")
                    ctx.proxyConfigurations = [proxyConfig]
                    cachedPrivacyContexts[fallbackKey] = ctx
                    lock.unlock()
                    return ctx
                }()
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

        let lifecycle = TCPConnectionLifecycle(
            onHandshakeDone: { [weak self] in
                if reservedHandshakeSlot {
                    self?.onHandshakeSlotReleased()
                }
            },
            onRelease: { [weak self] in
                guard let self else { return }
                self.lock.lock()
                self.activeTCPContexts.removeValue(forKey: flowKey)
                self.lock.unlock()
                self.drainPendingTCPQueue()
            }
        )
        let tcpContext = ActiveTCPContext(flow: flow, connection: connection, lifecycle: lifecycle)

        lock.lock()
        activeTCPContexts[flowKey] = tcpContext
        lock.unlock()

        let stateLock = NSLock()
        var loggedReady = false

        let failFlow: (Error?, String?, Bool) -> Void = { [weak self] err, explicitReason, suppressLog in
            if lifecycle.forceFinish() {
                stateLock.lock()
                let wasReady = loggedReady
                stateLock.unlock()
                if let self, !wasReady, !suppressLog, !tcpContext.wasEvicted {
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
            failFlow(NSError(domain: NSPOSIXErrorDomain, code: Int(ETIMEDOUT)), "连接超时(12s)", false)
        }
        lifecycle.setConnectTimeout(timeoutWork)
        forwardQueue.asyncAfter(deadline: .now() + 12, execute: timeoutWork)

        connection.stateUpdateHandler = { [weak self] (state: Network.NWConnection.State) in
            switch state {
            case .ready:
                lifecycle.cancelConnectTimeout()
                lifecycle.completeHandshakeIfNeeded()
                tcpContext.touch()
                flow.open(withLocalEndpoint: nil) { openErr in
                    if let openErr {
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
                    if !alreadyLogged, self?.shouldLogTCPReady(bundleId: bundleId, destination: destLabel, routedVia: finalRouteLabel) == true {
                        AppRouteStore.shared.enqueueLog(
                            FlowLogEntry(bundleId: bundleId, destination: destLabel, routedVia: finalRouteLabel, status: "已连通")
                        )
                    }
                    self?.pump(
                        flow: flow,
                        connection: connection,
                        tcpContext: tcpContext,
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
        if ns.domain == NEAppProxyErrorDomain && ns.code == NEAppProxyFlowError.Code.peerReset.rawValue {
            return true
        }
        return ns.localizedDescription.localizedCaseInsensitiveContains("peer closed")
    }

    private var tcpFailureLogTimes: [String: TimeInterval] = [:]
    private var tcpReadyLogTimes: [String: TimeInterval] = [:]

    private func shouldLogTCPReady(bundleId: String, destination: String, routedVia: String) -> Bool {
        let now = Date().timeIntervalSince1970
        let key = "\(bundleId)|\(destination)|\(routedVia)"
        lock.lock()
        defer { lock.unlock() }
        if tcpReadyLogTimes.count > 128 {
            tcpReadyLogTimes.removeAll(keepingCapacity: true)
        }
        if let last = tcpReadyLogTimes[key], now - last < 3.0 {
            return false
        }
        tcpReadyLogTimes[key] = now
        return true
    }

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
        AppRouteStore.shared.appendDiagnosticEvent(
            level: "WARN",
            category: "NETWORK",
            message: "TCP \(statusPrefix) [\(bundleId)] -> \(destination) via \(routedVia): \(shortReason)"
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
        tcpContext: ActiveTCPContext,
        lifecycle: TCPConnectionLifecycle,
        bundleId: String,
        routeID: String,
        routeLabel: String,
        onEarlyError: @escaping (String) -> Void
    ) {
        let pumpLock = NSLock()
        var uploadedBytes = 0
        var downloadedBytes = 0
        var appInitiatedClose = false

        func abortBoth(_ err: Error?) {
            if lifecycle.forceFinish() {
                if let err, !tcpContext.wasEvicted, !Self.isPeerClosedFlowError(err) {
                    pumpLock.lock()
                    let up = uploadedBytes
                    let down = downloadedBytes
                    let appClosed = appInitiatedClose
                    pumpLock.unlock()
                    if !appClosed && up > 0 && down < 2048 {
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
                autoreleasepool {
                    if let data, !data.isEmpty {
                        tcpContext.touch()
                        pumpLock.lock()
                        uploadedBytes += data.count
                        pumpLock.unlock()
                        TrafficTracker.shared.add(bundleId: bundleId, routeID: routeID, routeName: routeLabel, uploadBytes: Int64(data.count), downloadBytes: 0)
                        connection.send(content: data, completion: .contentProcessed { sendErr in
                            if sendErr == nil {
                                readFromApp()
                            } else {
                                abortBoth(sendErr)
                            }
                        })
                    } else if let err {
                        pumpLock.lock()
                        appInitiatedClose = true
                        pumpLock.unlock()
                        abortBoth(err)
                    } else {
                        pumpLock.lock()
                        appInitiatedClose = true
                        pumpLock.unlock()
                        connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
                        flow.closeReadWithError(nil)
                        if lifecycle.markAppReadClosed() {
                            connection.cancel()
                        }
                    }
                }
            }
        }

        func reportEmptyRemoteClose() {
            guard !tcpContext.wasEvicted else { return }
            pumpLock.lock()
            let up = uploadedBytes
            let down = downloadedBytes
            let appClosed = appInitiatedClose
            pumpLock.unlock()
            // Only flag an early 0-byte remote drop if the app actually sent a request (up > 0)
            // and did NOT close its own speculative/preconnect socket first.
            if !appClosed && up > 0 && down == 0 {
                onEarlyError("远端建连后未返回数据即关闭 (上行\(up)B/下行0B)")
            }
        }

        func readFromRemote() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 16384) { data, _, isComplete, err in
                autoreleasepool {
                    if let data, !data.isEmpty {
                        tcpContext.touch()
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

    private func extractFetchSubscriptionRequest(from jsonString: String) -> (url: String, nodeID: String)? {
        guard let data = jsonString.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              obj["type"] as? String == "fetchSub",
              let url = obj["url"] as? String,
              !url.isEmpty else { return nil }
        let nodeID = (obj["nodeID"] as? String) ?? ""
        return (url, nodeID)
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
        let queuedRemoved = pendingTCPQueue.filter { $0.bundleId.caseInsensitiveCompare(bundleId) == .orderedSame }
        pendingTCPQueue.removeAll { $0.bundleId.caseInsensitiveCompare(bundleId) == .orderedSame }
        let tcpContexts = flows.compactMap { activeTCPContexts.removeValue(forKey: ObjectIdentifier($0)) }
        let udpToClose = flows.compactMap { activeUDPSessions.removeValue(forKey: ObjectIdentifier($0)) }
        lock.unlock()
        let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNABORTED))
        for item in queuedRemoved {
            item.flow.closeReadWithError(err)
            item.flow.closeWriteWithError(err)
        }
        for ctx in tcpContexts {
            ctx.markEvicted()
            _ = ctx.lifecycle.forceFinish()
            ctx.connection.stateUpdateHandler = nil
            ctx.connection.cancel()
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
        let allQueued = pendingTCPQueue
        pendingTCPQueue.removeAll()
        let allTCP = Array(activeTCPContexts.values)
        activeTCPContexts.removeAll()
        let allUDP = Array(activeUDPSessions.values)
        activeUDPSessions.removeAll()
        lock.unlock()
        let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNABORTED))
        for item in allQueued {
            item.flow.closeReadWithError(err)
            item.flow.closeWriteWithError(err)
        }
        for ctx in allTCP {
            ctx.markEvicted()
            _ = ctx.lifecycle.forceFinish()
            ctx.connection.stateUpdateHandler = nil
            ctx.connection.cancel()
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
