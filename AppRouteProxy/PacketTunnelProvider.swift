import Foundation
import Darwin
import NetworkExtension
import AppRouteCore

/// Per-App Packet Tunnel provider (`com.apple.networkextension.packet-tunnel`, 50.0 MB iOS Jetsam ceiling).
/// Bridges `NEPacketTunnelFlow` L3 IP packets + `NEPacket.metadata?.sourceAppSigningIdentifier` into the
/// in-process Go gVisor + sing-box TUN engine (`Core/tun_engine.go`).
final class PacketTunnelProvider: NEPacketTunnelProvider {

    private let stateLock = NSLock()
    private var isTunnelRunning = false
    private var runtimeConfig: ExtensionRuntimeConfig = AppRouteStore.shared.loadRuntimeConfig()
    private let processBootAt = Date()
    private var peakFootprintBytes: UInt64 = 0
    private var coreStartCount: Int = 0
    private var lastReloadReason: String = "boot"
    private var lastActiveTCPCount: Int = 0
    private var lastActiveUDPCount: Int = 0
    private var lastMemTrimAt: TimeInterval = 0
    private var lastMemWarnLogAt: TimeInterval = 0
    private var telemetryTimer: DispatchSourceTimer?

    private let egressQueue = DispatchQueue(label: "approute.tunnel.egress", qos: .userInitiated)
    private let telemetryQueue = DispatchQueue(label: "approute.tunnel.telemetry", qos: .utility)

    private struct TunEngineStatus: Decodable {
        let runningSingBox: Bool
        let isEnabled: Bool
        let activeNodes: Int
        let totalNodes: Int
        let restartedCore: Bool
        let shouldResetAllFlows: Bool
        let reason: String
        let rulesLoaded: Bool
        let rulesSource: String?
        let rulesError: String?
        let coreError: String?
    }

    private struct TunTelemetryPayload: Decodable {
        struct FlowLog: Decodable {
            let bundleId: String
            let destination: String
            let routedVia: String
            let status: String
        }
        struct DiagEvent: Decodable {
            let level: String
            let category: String
            let message: String
        }
        struct Traffic: Decodable {
            let bundleId: String
            let routeID: String
            let routeName: String
            let uploadBytes: Int64
            let downloadBytes: Int64
        }
        let activeTCP: Int
        let activeUDP: Int
        let logs: [FlowLog]?
        let events: [DiagEvent]?
        let traffic: [Traffic]?
    }

    private var isMasterEnabled: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return runtimeConfig.isEnabled
    }

    // MARK: - NEPacketTunnelProvider Lifecycle

    override func startTunnel(options: [String: NSObject]? = nil, completionHandler: @escaping (Error?) -> Void) {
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
                    message: "PacketTunnel 扩展新进程启动 (PID=\(currentPID), 版本=\(AppRouteConstants.versionDisplayString))；上次正常退出原因: \(prev.stopReasonText ?? "unknown")"
                )
            }
        } else {
            AppRouteStore.shared.appendDiagnosticEventSync(
                level: "INFO",
                category: "LIFECYCLE",
                message: "PacketTunnel 扩展进程启动 (PID=\(currentPID), 版本=\(AppRouteConstants.versionDisplayString))"
            )
        }

        let settings = buildTunnelNetworkSettings()
        setTunnelNetworkSettings(settings) { [weak self] settingsError in
            guard let self else {
                completionHandler(settingsError)
                return
            }
            if let settingsError {
                AppRouteStore.shared.appendDiagnosticEventSync(
                    level: "ERROR",
                    category: "LIFECYCLE",
                    message: "setTunnelNetworkSettings 失败: \(settingsError.localizedDescription)"
                )
                completionHandler(settingsError)
                return
            }

            let status = self.startOrReloadEngine(isInitialStart: true, trigger: "startTunnel")
            guard ApproutecoreIsTunEngineRunning() else {
                let err = NSError(
                    domain: "AppRoute.PacketTunnel",
                    code: -1,
                    userInfo: [NSLocalizedDescriptionKey: status?.coreError ?? "gVisor TUN 引擎启动失败"]
                )
                AppRouteStore.shared.appendDiagnosticEventSync(
                    level: "ERROR",
                    category: "CORE",
                    message: "TUN 引擎未能进入运行状态: \(err.localizedDescription)"
                )
                completionHandler(err)
                return
            }

            self.stateLock.lock()
            self.isTunnelRunning = true
            let enabled = self.runtimeConfig.isEnabled
            let activeCount = self.runtimeConfig.activeNodes.count
            let totalCount = self.runtimeConfig.totalNodeCount
            self.stateLock.unlock()

            self.startTelemetryTimer()
            self.startInboundPacketLoop()
            self.egressQueue.async { [weak self] in
                self?.runOutboundPacketLoop()
            }

            let running = ApproutecoreIsRunning()
            let memText = self.currentMemoryShortSummary()
            if !enabled {
                AppRouteStore.shared.appendLog(
                    FlowLogEntry(
                        bundleId: "SYSTEM",
                        destination: "TUN 172.19.0.1",
                        routedVia: "STANDBY",
                        status: "PacketTunnel 待机直连透传（\(AppRouteConstants.buildRevision.isEmpty ? AppRouteConstants.versionDisplayString : AppRouteConstants.buildRevision) · \(memText)）"
                    )
                )
            } else {
                AppRouteStore.shared.appendLog(
                    FlowLogEntry(
                        bundleId: "SYSTEM",
                        destination: "TUN 172.19.0.1",
                        routedVia: running ? "SING-BOX" : "DIRECT-ONLY",
                        status: running
                            ? "PacketTunnel + sing-box 已启动 (活跃 \(activeCount)/\(totalCount) 节点 · \(memText))"
                            : "PacketTunnel 已启动但核心未就绪（仅直连可用 · \(memText)）"
                    )
                )
            }
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stateLock.lock()
        isTunnelRunning = false
        stateLock.unlock()

        stopTelemetryTimer()
        drainGoTelemetry()
        ApproutecoreStopTunEngine()
        TrafficTracker.shared.flush()

        let reasonText = Self.describeStopReason(reason)
        recordHeartbeatSnapshot(cleanExit: true, stopReasonCode: reason.rawValue, stopReasonText: reasonText)
        AppRouteStore.shared.appendDiagnosticEventSync(
            level: "INFO",
            category: "LIFECYCLE",
            message: "stopTunnel 调用: \(reasonText) (code=\(reason.rawValue), \(currentMemoryShortSummary()))"
        )
        AppRouteStore.shared.appendLog(
            FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "STOP", status: "扩展已停止: \(reasonText)")
        )
        AppRouteStore.shared.flushLogs()
        completionHandler()
    }

    // MARK: - App <-> Extension IPC

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let msg = String(data: messageData, encoding: .utf8) ?? ""

        // 1. Read-only health/version ping — never restarts sing-box or drops connections.
        if msg == "__ping__" {
            drainGoTelemetry()
            let (enabled, activeCount, totalCount): (Bool, Int, Int) = {
                stateLock.lock(); defer { stateLock.unlock() }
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
                    status: "\(AppRouteConstants.versionDisplayString) | PacketTunnel | \(masterState), \(coreState), 活跃\(activeCount)/\(totalCount), \(memText)"
                )
            )
            completionHandler?(Data("pong (PacketTunnel · \(AppRouteConstants.versionDisplayString), \(masterState), \(coreState), 活跃\(activeCount)/\(totalCount), \(memText))".utf8))
            return
        }

        // 2. Exit IP probe
        if let probeNodeId = extractProbeNodeID(from: msg), let reply = completionHandler {
            if isMasterEnabled && !ApproutecoreIsRunning() {
                _ = startOrReloadEngine(isInitialStart: false, trigger: "probe_wakeup")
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

        // 3. Proxy-assisted subscription fetch
        if let fetchReq = extractFetchSubscriptionRequest(from: msg), let reply = completionHandler {
            if isMasterEnabled && !ApproutecoreIsRunning() {
                _ = startOrReloadEngine(isInitialStart: false, trigger: "fetchSub_wakeup")
            }
            let chosenTag: String = {
                stateLock.lock(); defer { stateLock.unlock() }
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

        // 4. Master OFF -> keep gVisor L3 stack alive in standby direct passthrough, stop sing-box.
        if msg == "__master_off__" {
            _ = startOrReloadEngine(isInitialStart: false, trigger: "master_off")
            if ApproutecoreIsRunning() {
                var stopErr: NSError?
                ApproutecoreStop(&stopErr)
            }
            let closed = ApproutecoreCloseAllTunFlows()
            drainGoTelemetry()
            recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
            AppRouteStore.shared.appendDiagnosticEvent(level: "INFO", category: "CORE", message: "总开关关闭: 停止 sing-box 并断开 \(closed) 条连接 (gVisor 待机直连)")
            AppRouteStore.shared.appendLog(
                FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "STANDBY", status: "总开关已关闭，停止核心并断开 \(closed) 条连接")
            )
            AppRouteStore.shared.flushLogs()
            completionHandler?(Data("总开关已关闭，已断开 \(closed) 条连接".utf8))
            return
        }

        // 5. Master ON or config/per-app reload
        let triggerLabel = msg.isEmpty ? "config_sync" : msg
        let status = startOrReloadEngine(isInitialStart: false, trigger: triggerLabel)
        let (_, activeCount, totalCount): (Bool, Int, Int) = {
            stateLock.lock(); defer { stateLock.unlock() }
            return (runtimeConfig.isEnabled, runtimeConfig.activeNodes.count, runtimeConfig.totalNodeCount)
        }()
        let coreState = ApproutecoreIsRunning() ? "sing-box运行中" : "未启动"

        if msg == "__master_on__" {
            let closed = ApproutecoreCloseAllTunFlows()
            drainGoTelemetry()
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
            let closed = ApproutecoreCloseTunFlowsForApp(msg)
            let restarted = status?.restartedCore ?? false
            let reason = status?.reason ?? "热更新"
            if closed > 0 || restarted {
                AppRouteStore.shared.appendLog(
                    FlowLogEntry(
                        bundleId: msg,
                        destination: "-",
                        routedVia: "RELOAD",
                        status: restarted
                            ? "切换出站并重载核心 (\(reason))，断开 \(closed) 条旧连接"
                            : "策略热更新，断开 \(closed) 条旧连接"
                    )
                )
            }
            completionHandler?(Data("reloaded (\(coreState)), closed \(closed)".utf8))
        } else {
            var closed = 0
            if status?.shouldResetAllFlows ?? false {
                closed = ApproutecoreCloseAllTunFlows()
                if closed > 0 || (status?.restartedCore ?? false) {
                    AppRouteStore.shared.appendLog(
                        FlowLogEntry(
                            bundleId: "SYSTEM",
                            destination: "-",
                            routedVia: "RELOAD",
                            status: "全局配置更新 (\(status?.reason ?? "sync"))，断开 \(closed) 条存量连接"
                        )
                    )
                }
            } else {
                AppRouteStore.shared.flushLogs()
            }
            completionHandler?(Data("reloaded (\(coreState))\(closed > 0 ? ", closed \(closed)" : "")".utf8))
        }
    }

    // MARK: - Network Settings & L3 Packet Pumps

    private func buildTunnelNetworkSettings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: 1400)

        let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::1"], networkPrefixLengths: [NSNumber(value: 126)])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6

        let dns = NEDNSSettings(servers: ["172.19.0.2"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        return settings
    }

    private func startInboundPacketLoop() {
        packetFlow.readPacketObjects { [weak self] packets in
            guard let self else { return }
            self.stateLock.lock()
            let stillRunning = self.isTunnelRunning
            self.stateLock.unlock()
            guard stillRunning else { return }

            if !packets.isEmpty {
                autoreleasepool {
                    var estimatedBytes = 0
                    for p in packets {
                        estimatedBytes += p.data.count + 40
                    }
                    var batch = Data(capacity: estimatedBytes)
                    for pkt in packets {
                        let raw = pkt.data
                        guard !raw.isEmpty, raw.count <= 65535 else { continue }
                        let bundleId = pkt.metadata?.sourceAppSigningIdentifier ?? ""
                        let bundleBytes = bundleId.utf8
                        let bLen = min(bundleBytes.count, 65535)
                        var bLenBE = UInt16(bLen).bigEndian
                        withUnsafeBytes(of: &bLenBE) { batch.append(contentsOf: $0) }
                        if bLen > 0 {
                            batch.append(contentsOf: bundleBytes.prefix(bLen))
                        }
                        var pLenBE = UInt16(raw.count).bigEndian
                        withUnsafeBytes(of: &pLenBE) { batch.append(contentsOf: $0) }
                        batch.append(raw)
                    }
                    if !batch.isEmpty {
                        _ = ApproutecorePushTunPackets(batch)
                    }
                }
            }
            self.startInboundPacketLoop()
        }
    }

    private func runOutboundPacketLoop() {
        while true {
            stateLock.lock()
            let running = isTunnelRunning
            stateLock.unlock()
            if !running { break }

            autoreleasepool {
                guard let batch = ApproutecorePullTunPackets(250), !batch.isEmpty else { return }
                var outPackets: [NEPacket] = []
                outPackets.reserveCapacity(16)

                batch.withUnsafeBytes { rawBuf in
                    guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                    let total = rawBuf.count
                    var offset = 0
                    while offset + 2 <= total {
                        let pktLen = (Int(base[offset]) << 8) | Int(base[offset + 1])
                        offset += 2
                        guard pktLen > 0, offset + pktLen <= total else { break }
                        let firstByte = base[offset]
                        let family: sa_family_t = (firstByte >> 4) == 6 ? sa_family_t(AF_INET6) : sa_family_t(AF_INET)
                        let pktData = Data(bytes: base.advanced(by: offset), count: pktLen)
                        outPackets.append(NEPacket(data: pktData, protocolFamily: family))
                        offset += pktLen
                    }
                }

                if !outPackets.isEmpty {
                    packetFlow.writePacketObjects(outPackets)
                }
            }
        }
    }

    // MARK: - Go TUN Engine Boot / Hot Reload

    @discardableResult
    private func startOrReloadEngine(isInitialStart: Bool, trigger: String) -> TunEngineStatus? {
        AppRouteStore.shared.ensureRuntimeArtifactsSynced()
        let fresh = AppRouteStore.shared.loadRuntimeConfig()
        stateLock.lock()
        runtimeConfig = fresh
        stateLock.unlock()

        let runtimePath = AppRouteStore.shared.runtimeConfigFileURL()?.path ?? ""
        let singBoxPath = AppRouteStore.shared.runtimeSingBoxFileURL()?.path ?? ""
        let rulesPath: String
        if let url = AppRouteStore.shared.compiledRulesFileURL(),
           FileManager.default.fileExists(atPath: url.path) {
            rulesPath = url.path
        } else {
            rulesPath = ""
        }

        var goErr: NSError?
        let jsonStr: String
        if isInitialStart {
            jsonStr = ApproutecoreStartTunEngine(runtimePath, singBoxPath, rulesPath, &goErr)
        } else {
            jsonStr = ApproutecoreReloadTunEngine(runtimePath, singBoxPath, rulesPath, &goErr)
        }

        if let goErr {
            AppRouteStore.shared.appendDiagnosticEventSync(
                level: "ERROR",
                category: "CORE",
                message: "TUN 引擎加载失败 (\(trigger)): \(goErr.localizedDescription) | \(currentMemoryShortSummary())"
            )
            recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
            return nil
        }

        let status = jsonStr.data(using: .utf8).flatMap { try? JSONDecoder().decode(TunEngineStatus.self, from: $0) }
        if let status {
            stateLock.lock()
            if status.restartedCore {
                coreStartCount += 1
            }
            lastReloadReason = "\(status.reason)(\(trigger))"
            stateLock.unlock()

            if let rErr = status.rulesError, !rErr.isEmpty {
                AppRouteStore.shared.appendDiagnosticEvent(level: "ERROR", category: "RULES", message: "扩展加载分流规则失败: \(rErr)")
            } else if status.rulesLoaded {
                AppRouteStore.shared.appendDiagnosticEvent(
                    level: "INFO",
                    category: "RULES",
                    message: "扩展已加载分流规则 (\(status.rulesSource ?? "内置默认"), sig=\(fresh.rulesSignature))"
                )
            }

            if let cErr = status.coreError, !cErr.isEmpty {
                AppRouteStore.shared.appendDiagnosticEventSync(
                    level: "ERROR",
                    category: "CORE",
                    message: "sing-box 启动失败 (\(status.reason)/\(trigger)): \(cErr) | \(currentMemoryShortSummary())"
                )
                AppRouteStore.shared.appendLog(
                    FlowLogEntry(bundleId: "SYSTEM", destination: "-", routedVia: "ERROR", status: "sing-box 启动失败: \(cErr)")
                )
            } else if status.restartedCore {
                AppRouteStore.shared.appendDiagnosticEvent(
                    level: "INFO",
                    category: "CORE",
                    message: "sing-box 核心启动成功: 原因=\(status.reason)(\(trigger)), 活跃节点=\(status.activeNodes)/\(status.totalNodes), \(currentMemoryShortSummary())"
                )
            } else if !status.isEnabled && status.reason == "standby" {
                AppRouteStore.shared.appendDiagnosticEvent(
                    level: "INFO",
                    category: "CORE",
                    message: "PacketTunnel 处于待机直连模式 (trigger=\(trigger), \(currentMemoryShortSummary()))"
                )
            }
        }

        recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
        return status
    }

    // MARK: - Telemetry, 50MB Memory Monitor & Heartbeat

    private func startTelemetryTimer() {
        stopTelemetryTimer()
        recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
        let timer = DispatchSource.makeTimerSource(queue: telemetryQueue)
        timer.schedule(deadline: .now() + 4, repeating: 4)
        timer.setEventHandler { [weak self] in
            autoreleasepool {
                self?.onTelemetryTick()
            }
        }
        stateLock.lock()
        telemetryTimer = timer
        stateLock.unlock()
        timer.resume()
    }

    private func stopTelemetryTimer() {
        stateLock.lock()
        let timer = telemetryTimer
        telemetryTimer = nil
        stateLock.unlock()
        timer?.cancel()
    }

    private func onTelemetryTick() {
        drainGoTelemetry()

        let beforeFoot = AppRoutePhysFootprintBytes()
        let beforeAvail = AppRouteAvailableMemoryBytes()
        let now = Date().timeIntervalSince1970
        var shouldTrim = false
        var shouldLogWarn = false

        stateLock.lock()
        if beforeFoot > peakFootprintBytes { peakFootprintBytes = beforeFoot }
        // NEPacketTunnelProvider provides a 50.0 MB Jetsam ceiling:
        // silently trim caches below 12 MB headroom (or > 36 MB resident), and warn below 7 MB headroom.
        if ((beforeAvail > 0 && beforeAvail < 12_000_000) || beforeFoot > 36_000_000) && (now - lastMemTrimAt > 10) {
            lastMemTrimAt = now
            shouldTrim = true
            if beforeAvail > 0 && beforeAvail < 7_000_000 && (now - lastMemWarnLogAt > 30) {
                lastMemWarnLogAt = now
                shouldLogWarn = true
            }
        }
        stateLock.unlock()

        if shouldTrim {
            ApproutecoreTrimMemory()
            if shouldLogWarn {
                let afterFoot = AppRoutePhysFootprintBytes()
                let afterAvail = AppRouteAvailableMemoryBytes()
                AppRouteStore.shared.appendDiagnosticEvent(
                    level: "WARN",
                    category: "MEMORY",
                    message: "PacketTunnel 扩展内存接近 50MB 上限，已回收缓存: 驻留 \(AppRouteConstants.formatMegabytes(beforeFoot))->\(AppRouteConstants.formatMegabytes(afterFoot)), 剩余预算 \(AppRouteConstants.formatMegabytes(beforeAvail))->\(AppRouteConstants.formatMegabytes(afterAvail))"
                )
            }
        }

        recordHeartbeatSnapshot(cleanExit: false, stopReasonCode: nil, stopReasonText: nil)
    }

    private func drainGoTelemetry() {
        let json = ApproutecoreDrainTunTelemetry()
        guard let data = json.data(using: .utf8),
              let payload = try? JSONDecoder().decode(TunTelemetryPayload.self, from: data) else {
            return
        }
        stateLock.lock()
        lastActiveTCPCount = payload.activeTCP
        lastActiveUDPCount = payload.activeUDP
        stateLock.unlock()

        if let traffic = payload.traffic {
            for item in traffic {
                TrafficTracker.shared.add(
                    bundleId: item.bundleId,
                    routeID: item.routeID,
                    routeName: item.routeName,
                    uploadBytes: item.uploadBytes,
                    downloadBytes: item.downloadBytes
                )
            }
        }
        if let logs = payload.logs {
            for log in logs {
                AppRouteStore.shared.enqueueLog(
                    FlowLogEntry(
                        bundleId: log.bundleId,
                        destination: log.destination,
                        routedVia: log.routedVia,
                        status: log.status
                    )
                )
            }
        }
        if let events = payload.events {
            for ev in events {
                AppRouteStore.shared.appendDiagnosticEvent(
                    level: ev.level,
                    category: ev.category,
                    message: ev.message
                )
            }
        }
    }

    private func currentMemoryShortSummary() -> String {
        let foot = AppRoutePhysFootprintBytes()
        let avail = AppRouteAvailableMemoryBytes()
        stateLock.lock()
        if foot > peakFootprintBytes { peakFootprintBytes = foot }
        stateLock.unlock()
        return String(format: "内存%.1fM/余%.1fM", Double(foot) / 1_048_576.0, Double(avail) / 1_048_576.0)
    }

    private func recordHeartbeatSnapshot(cleanExit: Bool, stopReasonCode: Int?, stopReasonText: String?) {
        let foot = AppRoutePhysFootprintBytes()
        let avail = AppRouteAvailableMemoryBytes()
        let snapshot: ExtensionHeartbeat = {
            stateLock.lock()
            defer { stateLock.unlock() }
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
                activeTCPCount: lastActiveTCPCount,
                activeUDPCount: lastActiveUDPCount,
                coreStartCount: coreStartCount,
                lastReloadReason: lastReloadReason
            )
        }()
        AppRouteStore.shared.saveExtensionHeartbeat(snapshot)
    }

    // MARK: - Helpers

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
}
