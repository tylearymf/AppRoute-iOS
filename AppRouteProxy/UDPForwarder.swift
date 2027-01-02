import Foundation
import Darwin
import NetworkExtension
import Network
import AppRouteCore

/// Handles a single NEAppProxyUDPFlow, performing route-aware split forwarding:
/// - Port 53 -> split-DNS via ApproutecoreResolveDoH (domestic DNS for CN, proxy DoH + AAAA/HTTPS suppression for proxied)
/// - Local / CN direct -> native direct UDP (allowing domestic QUIC)
/// - Proxied UDP -> fast-fail IPv6 literals (ENETUNREACH), fast-fail UDP-disabled or circuit-broken nodes (ECONNREFUSED),
///   and SOCKS5 UDP Associate via embedded sing-box for healthy UDP-capable nodes.
final class UDPFlowSession {
    private let flow: NEAppProxyUDPFlow
    private let bundleId: String
    private let routeMode: RouteMode
    private let socksUsername: String?
    private let routeLabel: String
    private let routeID: String
    private let nodeHost: String
    private let nodeUDPDisabled: Bool
    private let rejectQUIC443: Bool
    private let useSingBox: Bool
    private let localSocksPort: UInt16
    private let sessionSecret: String
    private let queue: DispatchQueue
    private let onFinish: () -> Void

    private let lock = NSLock()
    private var isClosed = false
    private var loggedFirstPacket = false
    private var forwardedAnyPacket = false
    private var lastActivityTime = ProcessInfo.processInfo.systemUptime
    private var idleTimer: DispatchSourceTimer?
    private var lastDNSFailureLogAt: TimeInterval = 0
    private var proxiedSentCount = 0
    private var proxiedReplyCount = 0
    private var lastProxiedTarget = ""
    private var didLogSilentUDP = false
    private var hostDecisions: [String: String] = [:]

    private var effectiveProxiedRouteLabel: String {
        if socksUsername != nil {
            return useSingBox ? routeLabel : "DIRECT (UDP降级)"
        }
        return "DIRECT"
    }

    private var effectiveProxiedRouteID: String {
        (socksUsername != nil && useSingBox) ? routeID : AppRouteConstants.directNodeId
    }

    // SOCKS5 UDP Associate state
    private var socksControlConn: Network.NWConnection?
    private var socksRelayConn: Network.NWConnection?
    private var socksRelayReady = false
    private var socksControlStarted = false
    private var pendingPackets: [(host: String, port: UInt16, data: Data)] = []

    // Direct UDP connections keyed by "host:port"
    private var directConns: [String: Network.NWConnection] = [:]
    private let maxDirectConns = 32

    // Per-node runtime dead-UDP circuit breaker (10-minute TTL)
    private static let udpCircuitLock = NSLock()
    private static var brokenUDPNodes: [String: TimeInterval] = [:]
    private static let udpCircuitTTL: TimeInterval = 600

    static func isNodeUDPCircuitBroken(_ nodeID: String) -> Bool {
        guard nodeID != AppRouteConstants.directNodeId else { return false }
        let now = Date().timeIntervalSince1970
        udpCircuitLock.lock()
        defer { udpCircuitLock.unlock() }
        guard let markedAt = brokenUDPNodes[nodeID] else { return false }
        if now - markedAt > udpCircuitTTL {
            brokenUDPNodes.removeValue(forKey: nodeID)
            return false
        }
        return true
    }

    static func markNodeUDPCircuitBroken(_ nodeID: String) {
        guard nodeID != AppRouteConstants.directNodeId else { return }
        udpCircuitLock.lock()
        brokenUDPNodes[nodeID] = Date().timeIntervalSince1970
        udpCircuitLock.unlock()
    }

    static func clearNodeUDPCircuitBroken(_ nodeID: String) {
        guard nodeID != AppRouteConstants.directNodeId else { return }
        udpCircuitLock.lock()
        brokenUDPNodes.removeValue(forKey: nodeID)
        udpCircuitLock.unlock()
    }

    static func resetUDPCircuitBreaker() {
        udpCircuitLock.lock()
        brokenUDPNodes.removeAll()
        udpCircuitLock.unlock()
    }

    init(
        flow: NEAppProxyUDPFlow,
        bundleId: String,
        routeMode: RouteMode,
        socksUsername: String?,
        routeLabel: String,
        routeID: String,
        nodeHost: String,
        nodeUDPDisabled: Bool,
        rejectQUIC443: Bool,
        useSingBox: Bool,
        localSocksPort: UInt16,
        sessionSecret: String,
        queue: DispatchQueue,
        onFinish: @escaping () -> Void
    ) {
        self.flow = flow
        self.bundleId = bundleId
        self.routeMode = routeMode
        self.socksUsername = socksUsername
        self.routeLabel = routeLabel
        self.routeID = routeID
        self.nodeHost = nodeHost
        self.nodeUDPDisabled = nodeUDPDisabled
        self.rejectQUIC443 = rejectQUIC443
        self.useSingBox = useSingBox
        self.localSocksPort = localSocksPort
        self.sessionSecret = sessionSecret
        self.queue = queue
        self.onFinish = onFinish
    }

    func start() {
        startIdleTimer()
        flow.open(withLocalEndpoint: nil) { [weak self] openErr in
            guard let self else { return }
            if let openErr {
                self.close(with: openErr)
                return
            }
            self.readLoop()
        }
    }

    private func startIdleTimer() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 30, repeating: 30)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let idle = ProcessInfo.processInfo.systemUptime - self.lastActivityTime
            let closed = self.isClosed
            self.lock.unlock()
            if !closed && idle > 90 {
                self.close(with: nil)
            }
        }
        lock.lock()
        if !isClosed {
            idleTimer = timer
            lock.unlock()
            timer.resume()
        } else {
            lock.unlock()
            timer.cancel()
        }
    }

    private func touchActivity() {
        lock.lock()
        lastActivityTime = ProcessInfo.processInfo.systemUptime
        lock.unlock()
    }

    func close(with error: Error? = nil) {
        lock.lock()
        if isClosed {
            lock.unlock()
            return
        }
        isClosed = true
        let timer = idleTimer
        let ctrl = socksControlConn
        let relay = socksRelayConn
        let directs = Array(directConns.values)
        idleTimer = nil
        socksControlConn = nil
        socksRelayConn = nil
        directConns.removeAll()
        pendingPackets.removeAll()
        hostDecisions.removeAll()
        lock.unlock()

        reportSilentUDPIfNeeded(force: true)

        timer?.cancel()
        ctrl?.cancel()
        relay?.cancel()
        for conn in directs {
            conn.cancel()
        }
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
        onFinish()
    }

    // MARK: - Reading Datagrams from App

    private func readLoop() {
        if #available(iOS 18.0, *) {
            flow.readDatagrams { [weak self] (items: [(Data, Network.NWEndpoint)]?, err: Error?) in
                guard let self else { return }
                if let err {
                    self.close(with: err)
                    return
                }
                guard let items, !items.isEmpty else {
                    self.close(with: nil)
                    return
                }
                let pairs: [(Data, String, UInt16)] = items.compactMap { data, ep in
                    guard let (host, port) = Self.extractHostPort(from: ep) else { return nil }
                    return (data, host, port)
                }
                self.queue.async {
                    self.processDatagramBatch(pairs)
                }
            }
        } else {
            flow.readDatagrams { [weak self] (datagrams: [Data]?, endpoints, err: Error?) in
                guard let self else { return }
                if let err {
                    self.close(with: err)
                    return
                }
                guard let datagrams, let endpoints, !datagrams.isEmpty, datagrams.count == endpoints.count else {
                    self.close(with: nil)
                    return
                }
                var pairs: [(Data, String, UInt16)] = []
                pairs.reserveCapacity(datagrams.count)
                for i in 0..<datagrams.count {
                    if let hostEp = endpoints[i] as? NWHostEndpoint,
                       let port = UInt16(hostEp.port) {
                        pairs.append((datagrams[i], hostEp.hostname, port))
                    }
                }
                self.queue.async {
                    self.processDatagramBatch(pairs)
                }
            }
        }
    }

    private func cachedRuleDecision(for host: String) -> String {
        lock.lock()
        if let existing = hostDecisions[host] {
            lock.unlock()
            return existing
        }
        lock.unlock()

        let decision = ApproutecoreDecideRoute(host)
        lock.lock()
        if hostDecisions.count > 64 {
            hostDecisions.removeAll(keepingCapacity: true)
        }
        hostDecisions[host] = decision
        lock.unlock()
        return decision
    }

    private func processDatagramBatch(_ pairs: [(Data, String, UInt16)]) {
        var sawBlocked = false
        var sawIPv6Blocked = false
        var sawForwarded = false

        for (data, rawHost, port) in pairs {
            let cleanHost = Self.stripZoneID(rawHost)

            // Drop invalid unspecified destination addresses (e.g. Chrome probing 0.0.0.0:443 or [::]:443)
            // before opening useless direct sockets or polluting flow logs.
            if Self.isUnspecifiedIP(cleanHost) {
                sawBlocked = true
                continue
            }

            if port == 53 {
                sawForwarded = true
                handleDNSDatagram(rawHost: rawHost, port: port, data: data)
                continue
            }

            if Self.isPrivateOrLocalIP(cleanHost) {
                sawForwarded = true
                handleDirectDatagram(host: rawHost, port: port, data: data, label: "DIRECT (本地)")
                continue
            }

            if routeMode == .direct || socksUsername == nil {
                sawForwarded = true
                handleDirectDatagram(host: rawHost, port: port, data: data, label: "DIRECT")
                continue
            }

            if routeMode == .rule {
                let decision = cachedRuleDecision(for: cleanHost)
                if decision == "reject" {
                    sawBlocked = true
                    continue
                }
                if decision == "direct" {
                    // Domestic direct traffic bypasses QUIC 443 blocking and sing-box relay.
                    sawForwarded = true
                    handleDirectDatagram(host: rawHost, port: port, data: data, label: "DIRECT [规则]")
                    continue
                }
            }

            // Proxied UDP path (.global or .rule -> "proxy")
            if rejectQUIC443 && port == 443 {
                sawBlocked = true
                continue
            }
            if Self.isIPv6Literal(cleanHost) && !Self.isIPv6Literal(nodeHost) {
                sawIPv6Blocked = true
                continue
            }
            if useSingBox && (nodeUDPDisabled || Self.isNodeUDPCircuitBroken(routeID)) {
                sawBlocked = true
                continue
            }

            sawForwarded = true
            handleProxiedDatagram(host: cleanHost, port: port, data: data)
        }

        if !sawForwarded {
            lock.lock()
            let hasForwarded = forwardedAnyPacket
            lock.unlock()
            if !hasForwarded {
                if sawIPv6Blocked {
                    close(with: NSError(domain: NSPOSIXErrorDomain, code: Int(ENETUNREACH)))
                    return
                }
                if sawBlocked {
                    close(with: NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED)))
                    return
                }
            }
        }

        lock.lock()
        let closed = isClosed
        lock.unlock()
        if !closed {
            readLoop()
        }
    }

    private func writeDatagramToApp(_ data: Data, host: String, port: UInt16, isProxiedReply: Bool) {
        if isProxiedReply && port != 53 {
            lock.lock()
            proxiedReplyCount += 1
            lock.unlock()
            Self.clearNodeUDPCircuitBroken(routeID)
        }
        if #available(iOS 18.0, *) {
            if let nwPort = Network.NWEndpoint.Port(rawValue: port) {
                let ep = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(host), port: nwPort)
                flow.writeDatagrams([(data, ep)]) { _ in }
            }
        } else {
            let ep = NWHostEndpoint(hostname: host, port: "\(port)")
            flow.writeDatagrams([data], sentBy: [ep]) { _ in }
        }
    }

    private func markForwardedAndShouldLog() -> (closed: Bool, shouldLog: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if isClosed { return (true, false) }
        lastActivityTime = ProcessInfo.processInfo.systemUptime
        forwardedAnyPacket = true
        let shouldLog = !loggedFirstPacket
        if shouldLog { loggedFirstPacket = true }
        return (false, shouldLog)
    }

    private func handleDNSDatagram(rawHost: String, port: UInt16, data: Data) {
        let state = markForwardedAndShouldLog()
        if state.closed { return }

        let label = (socksUsername != nil && useSingBox) ? "DNS(DoH)" : "DIRECT"
        if Self.shouldLogDNSEntry(for: bundleId) {
            AppRouteStore.shared.enqueueLog(
                FlowLogEntry(bundleId: bundleId, destination: "\(rawHost):\(port)", routedVia: label, status: "UDP")
            )
        }
        if let socksUser = socksUsername, useSingBox {
            sendDNSViaDoH(username: socksUser, host: rawHost, port: port, payload: data)
        } else {
            sendDirectUDP(host: rawHost, port: port, payload: data, routeLabel: "DIRECT")
        }
    }

    private func handleDirectDatagram(host: String, port: UInt16, data: Data, label: String) {
        let state = markForwardedAndShouldLog()
        if state.closed { return }
        TrafficTracker.shared.add(bundleId: bundleId, routeID: AppRouteConstants.directNodeId, routeName: label, uploadBytes: Int64(data.count), downloadBytes: 0)
        if state.shouldLog {
            AppRouteStore.shared.enqueueLog(
                FlowLogEntry(bundleId: bundleId, destination: "\(host):\(port)", routedVia: label, status: "UDP")
            )
        }
        sendDirectUDP(host: host, port: port, payload: data, routeLabel: label)
    }

    private func handleProxiedDatagram(host: String, port: UInt16, data: Data) {
        let state = markForwardedAndShouldLog()
        if state.closed { return }

        let measuredRouteName = effectiveProxiedRouteLabel
        TrafficTracker.shared.add(bundleId: bundleId, routeID: effectiveProxiedRouteID, routeName: measuredRouteName, uploadBytes: Int64(data.count), downloadBytes: 0)

        if state.shouldLog {
            let dest = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
            AppRouteStore.shared.enqueueLog(
                FlowLogEntry(bundleId: bundleId, destination: dest, routedVia: measuredRouteName, status: "UDP")
            )
        }

        if let socksUser = socksUsername, useSingBox {
            let dest = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
            lock.lock()
            proxiedSentCount += 1
            lastProxiedTarget = dest
            let shouldScheduleCheck = proxiedSentCount == 1
            lock.unlock()
            if shouldScheduleCheck {
                queue.asyncAfter(deadline: .now() + 3.0) { [weak self] in
                    self?.reportSilentUDPIfNeeded(force: false)
                }
            }
            sendViaSocks5UDP(username: socksUser, host: host, port: port, payload: data)
        } else {
            sendDirectUDP(host: host, port: port, payload: data, routeLabel: measuredRouteName)
        }
    }

    private func reportSilentUDPIfNeeded(force: Bool) {
        lock.lock()
        if didLogSilentUDP || socksUsername == nil || !useSingBox || (!force && isClosed) {
            lock.unlock()
            return
        }
        guard proxiedSentCount >= 4, proxiedReplyCount == 0 else {
            lock.unlock()
            return
        }
        didLogSilentUDP = true
        let target = lastProxiedTarget
        let sent = proxiedSentCount
        let label = routeLabel
        let failedRouteID = routeID
        lock.unlock()

        Self.markNodeUDPCircuitBroken(failedRouteID)
        Self.logSilentUDPThrottled(bundleId: bundleId, target: target, sent: sent, routeLabel: label)
        if !force {
            close(with: NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED)))
        }
    }

    private static let silentUDPLock = NSLock()
    private static var lastSilentUDPTimes: [String: TimeInterval] = [:]

    private static func logSilentUDPThrottled(bundleId: String, target: String, sent: Int, routeLabel: String) {
        guard !target.isEmpty else { return }
        let now = Date().timeIntervalSince1970
        let key = "\(bundleId)|\(target)"
        silentUDPLock.lock()
        let last = lastSilentUDPTimes[key] ?? 0
        guard now - last > 30 else {
            silentUDPLock.unlock()
            return
        }
        lastSilentUDPTimes[key] = now
        silentUDPLock.unlock()
        AppRouteStore.shared.enqueueLog(
            FlowLogEntry(bundleId: bundleId, destination: target, routedVia: routeLabel, status: "UDP无回包(已熔断切TCP, 发\(sent)收0)")
        )
        AppRouteStore.shared.appendDiagnosticEvent(
            level: "WARN",
            category: "NETWORK",
            message: "UDP无回包已触发节点 10 分钟熔断降级 TCP: [\(bundleId)] -> \(target) via \(routeLabel) (发\(sent)收0)"
        )
    }

    private static let dnsLogLock = NSLock()
    private static var lastDNSLogByBundle: [String: TimeInterval] = [:]

    /// Throttles repetitive DNS(DoH) log rows per app so a burst of DNS retries doesn't crowd out TCP flows.
    static func shouldLogDNSEntry(for bundleId: String) -> Bool {
        let now = Date().timeIntervalSince1970
        dnsLogLock.lock()
        defer { dnsLogLock.unlock() }
        let last = lastDNSLogByBundle[bundleId] ?? 0
        guard now - last >= 5 else { return false }
        lastDNSLogByBundle[bundleId] = now
        return true
    }

    static func stripZoneID(_ raw: String) -> String {
        var h = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if h.hasPrefix("[") && h.hasSuffix("]") && h.count > 2 {
            h = String(h.dropFirst().dropLast())
        }
        if let pct = h.firstIndex(of: "%") {
            h = String(h[..<pct])
        }
        return h
    }

    static func isIPv6Literal(_ raw: String) -> Bool {
        let host = stripZoneID(raw)
        guard host.contains(":") else { return false }
        var v6 = in6_addr()
        return inet_pton(AF_INET6, host, &v6) == 1
    }

    static func isUnspecifiedIP(_ raw: String) -> Bool {
        let host = stripZoneID(raw)
        if host.isEmpty || host == "0.0.0.0" || host == "::" || host == "0:0:0:0:0:0:0:0" {
            return true
        }
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            let b = withUnsafeBytes(of: &v4) { Array($0) }
            return b[0] == 0
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 {
            let b = withUnsafeBytes(of: &v6) { Array($0) }
            return b.allSatisfy { $0 == 0 }
        }
        return false
    }

    static func isPrivateOrLocalIP(_ raw: String) -> Bool {
        let host = stripZoneID(raw)
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            let b = withUnsafeBytes(of: &v4) { Array($0) }
            switch b[0] {
            case 10, 127, 224...239:
                return true
            case 172:
                return (16...31).contains(b[1])
            case 192:
                return b[1] == 168
            case 169:
                return b[1] == 254
            default:
                return b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255
            }
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 {
            let b = withUnsafeBytes(of: &v6) { Array($0) }
            if b[0] == 0xff || (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) {
                return true
            }
            let isLoopback = b.dropLast().allSatisfy { $0 == 0 } && b[15] == 1
            let isUnspecified = b.allSatisfy { $0 == 0 }
            return isLoopback || isUnspecified
        }
        return false
    }

    private func sendDNSViaDoH(username: String, host: String, port: UInt16, payload: Data) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            var err: NSError?
            let resultB64 = ApproutecoreResolveDoH(payload.base64EncodedString(), username, self.sessionSecret, Int(self.localSocksPort), &err)
            let resultData = Data(base64Encoded: resultB64) ?? Data()

            self.lock.lock()
            let closed = self.isClosed
            self.lock.unlock()
            if closed { return }

            if err == nil, resultData.count >= 12 {
                self.touchActivity()
                TrafficTracker.shared.add(bundleId: self.bundleId, routeID: self.effectiveProxiedRouteID, routeName: "DNS(DoH)", uploadBytes: 0, downloadBytes: Int64(resultData.count))
                // Answer with the original requested server address as source so the app's socket accepts it.
                self.writeDatagramToApp(resultData, host: host, port: port, isProxiedReply: false)
            } else {
                let now = Date().timeIntervalSince1970
                self.lock.lock()
                let shouldLogFail = (now - self.lastDNSFailureLogAt) > 60
                if shouldLogFail { self.lastDNSFailureLogAt = now }
                self.lock.unlock()
                if shouldLogFail {
                    let errDesc = err?.localizedDescription ?? "empty reply"
                    AppRouteStore.shared.enqueueLog(
                        FlowLogEntry(bundleId: self.bundleId, destination: "DNS DoH失败回退直连(\(host))", routedVia: "DNS", status: "UDP")
                    )
                    AppRouteStore.shared.appendDiagnosticEvent(
                        level: "WARN",
                        category: "DNS",
                        message: "DoH 查询失败已回退直连 UDP [\(self.bundleId)] (\(host)): \(errDesc)"
                    )
                }
                self.sendDirectUDP(host: host, port: port, payload: payload, routeLabel: "DIRECT")
            }
        }
    }

    // MARK: - Direct UDP Forwarding

    private func sendDirectUDP(host: String, port: UInt16, payload: Data, routeLabel: String) {
        let key = "\(host):\(port)"
        lock.lock()
        if isClosed {
            lock.unlock()
            return
        }
        if let existing = directConns[key] {
            lock.unlock()
            existing.send(content: payload, completion: .contentProcessed { _ in })
            return
        }
        if directConns.count >= maxDirectConns, let firstKey = directConns.keys.first {
            let evicted = directConns.removeValue(forKey: firstKey)
            evicted?.cancel()
        }
        guard let nwPort = Network.NWEndpoint.Port(rawValue: port) else {
            lock.unlock()
            return
        }
        let endpoint = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(host), port: nwPort)
        let udpParams = NWParameters.udp
        udpParams.preferNoProxies = true
        let conn = Network.NWConnection(to: endpoint, using: udpParams)
        directConns[key] = conn
        lock.unlock()

        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.receiveDirectLoop(conn: conn, key: key, host: host, port: port, routeLabel: routeLabel)
            case .waiting, .failed, .cancelled:
                conn.stateUpdateHandler = nil
                self?.removeDirectConn(key: key)
            default:
                break
            }
        }
        conn.start(queue: queue)
        conn.send(content: payload, completion: .contentProcessed { _ in })
    }

    private func receiveDirectLoop(conn: Network.NWConnection, key: String, host: String, port: UInt16, routeLabel: String) {
        conn.receiveMessage { [weak self] data, _, _, err in
            guard let self else { return }
            self.lock.lock()
            let closed = self.isClosed
            self.lock.unlock()
            if closed { return }
            if err != nil {
                self.removeDirectConn(key: key)
                return
            }

            if let data, !data.isEmpty {
                self.touchActivity()
                TrafficTracker.shared.add(bundleId: self.bundleId, routeID: AppRouteConstants.directNodeId, routeName: routeLabel, uploadBytes: 0, downloadBytes: Int64(data.count))
                self.writeDatagramToApp(data, host: host, port: port, isProxiedReply: false)
            }
            self.receiveDirectLoop(conn: conn, key: key, host: host, port: port, routeLabel: routeLabel)
        }
    }

    private func removeDirectConn(key: String) {
        lock.lock()
        let removed = directConns.removeValue(forKey: key)
        lock.unlock()
        removed?.stateUpdateHandler = nil
        removed?.cancel()
    }

    // MARK: - SOCKS5 UDP Associate via Embedded sing-box

    private func sendViaSocks5UDP(username: String, host: String, port: UInt16, payload: Data) {
        lock.lock()
        if isClosed {
            lock.unlock()
            return
        }
        if socksRelayReady, let relay = socksRelayConn {
            lock.unlock()
            if let packet = Self.buildSocks5UDPPacket(host: host, port: port, payload: payload) {
                relay.send(content: packet, completion: .contentProcessed { _ in })
            }
            return
        }
        if pendingPackets.count < 64 {
            pendingPackets.append((host, port, payload))
        }
        let needStart = !socksControlStarted
        if needStart {
            socksControlStarted = true
        }
        lock.unlock()

        if needStart {
            establishSocks5UDPAssociate(username: username, password: sessionSecret)
        }
    }

    private func establishSocks5UDPAssociate(username: String, password: String) {
        guard let socksPort = Network.NWEndpoint.Port(rawValue: localSocksPort) else {
            close(with: nil)
            return
        }
        let endpoint = Network.NWEndpoint.hostPort(host: .ipv4(.loopback), port: socksPort)
        let ctrl = Network.NWConnection(to: endpoint, using: .tcp)

        lock.lock()
        if isClosed {
            lock.unlock()
            ctrl.cancel()
            return
        }
        socksControlConn = ctrl
        lock.unlock()

        ctrl.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.socks5SendGreeting(ctrl: ctrl, username: username, password: password)
            case .failed(let err):
                self.close(with: err)
            case .cancelled:
                break
            default:
                break
            }
        }
        ctrl.start(queue: queue)
    }

    private func socks5SendGreeting(ctrl: Network.NWConnection, username: String, password: String) {
        let greeting = Data([0x05, 0x01, 0x02])
        ctrl.send(content: greeting, completion: .contentProcessed { [weak self] err in
            guard let self, err == nil else { self?.close(with: err); return }
            ctrl.receive(minimumIncompleteLength: 2, maximumLength: 2) { data, _, _, rerr in
                guard rerr == nil, let data, data.count == 2, data[0] == 0x05, data[1] == 0x02 else {
                    self.close(with: rerr)
                    return
                }
                self.socks5SendAuth(ctrl: ctrl, username: username, password: password)
            }
        })
    }

    private func socks5SendAuth(ctrl: Network.NWConnection, username: String, password: String) {
        let uBytes = Array(username.utf8.prefix(255))
        let pBytes = Array(password.utf8.prefix(255))
        var auth = Data([0x01, UInt8(uBytes.count)])
        auth.append(contentsOf: uBytes)
        auth.append(UInt8(pBytes.count))
        auth.append(contentsOf: pBytes)

        ctrl.send(content: auth, completion: .contentProcessed { [weak self] err in
            guard let self, err == nil else { self?.close(with: err); return }
            ctrl.receive(minimumIncompleteLength: 2, maximumLength: 2) { data, _, _, rerr in
                guard rerr == nil, let data, data.count == 2, data[1] == 0x00 else {
                    self.close(with: rerr)
                    return
                }
                self.socks5SendUDPAssociate(ctrl: ctrl)
            }
        })
    }

    private func socks5SendUDPAssociate(ctrl: Network.NWConnection) {
        let req = Data([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        ctrl.send(content: req, completion: .contentProcessed { [weak self] err in
            guard let self, err == nil else { self?.close(with: err); return }
            ctrl.receive(minimumIncompleteLength: 4, maximumLength: 4) { hdr, _, _, rerr in
                guard rerr == nil, let hdr, hdr.count == 4, hdr[0] == 0x05, hdr[1] == 0x00 else {
                    self.close(with: rerr)
                    return
                }
                let atyp = hdr[3]
                let readPortAndStart: (Int) -> Void = { remaining in
                    ctrl.receive(minimumIncompleteLength: remaining, maximumLength: remaining) { body, _, _, berr in
                        guard berr == nil, let body, body.count == remaining else {
                            self.close(with: berr)
                            return
                        }
                        let bodyBytes = Array(body)
                        let portHi = UInt16(bodyBytes[bodyBytes.count - 2])
                        let portLo = UInt16(bodyBytes[bodyBytes.count - 1])
                        let relayPort = (portHi << 8) | portLo
                        guard let nwRelayPort = Network.NWEndpoint.Port(rawValue: relayPort) else {
                            self.close(with: nil)
                            return
                        }
                        self.startSocks5UDPRelay(port: nwRelayPort)
                        self.monitorSocks5Control(ctrl: ctrl)
                    }
                }
                switch atyp {
                case 0x01:
                    readPortAndStart(4 + 2)
                case 0x04:
                    readPortAndStart(16 + 2)
                case 0x03:
                    ctrl.receive(minimumIncompleteLength: 1, maximumLength: 1) { lenData, _, _, lerr in
                        guard lerr == nil, let lenData, lenData.count == 1 else {
                            self.close(with: lerr)
                            return
                        }
                        readPortAndStart(Int(lenData[0]) + 2)
                    }
                default:
                    self.close(with: nil)
                }
            }
        })
    }

    private func monitorSocks5Control(ctrl: Network.NWConnection) {
        ctrl.receive(minimumIncompleteLength: 1, maximumLength: 64) { [weak self] _, _, isComplete, err in
            if isComplete || err != nil {
                self?.close(with: err)
            } else {
                self?.monitorSocks5Control(ctrl: ctrl)
            }
        }
    }

    private func startSocks5UDPRelay(port: Network.NWEndpoint.Port) {
        let endpoint = Network.NWEndpoint.hostPort(host: .ipv4(.loopback), port: port)
        let relay = Network.NWConnection(to: endpoint, using: .udp)

        lock.lock()
        if isClosed {
            lock.unlock()
            relay.cancel()
            return
        }
        socksRelayConn = relay
        lock.unlock()

        relay.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.lock.lock()
                self.socksRelayReady = true
                let queued = self.pendingPackets
                self.pendingPackets.removeAll()
                self.lock.unlock()

                for pkt in queued {
                    if let framed = Self.buildSocks5UDPPacket(host: pkt.host, port: pkt.port, payload: pkt.data) {
                        relay.send(content: framed, completion: .contentProcessed { _ in })
                    }
                }
                self.receiveSocks5UDPLoop(relay: relay)
            case .failed(let err):
                self.close(with: err)
            default:
                break
            }
        }
        relay.start(queue: queue)
    }

    private func receiveSocks5UDPLoop(relay: Network.NWConnection) {
        relay.receiveMessage { [weak self] data, _, _, err in
            guard let self else { return }
            self.lock.lock()
            let closed = self.isClosed
            self.lock.unlock()
            if closed { return }
            if let err {
                self.close(with: err)
                return
            }

            if let data, let (host, port, payload) = Self.parseSocks5UDPPacket(data) {
                self.touchActivity()
                TrafficTracker.shared.add(bundleId: self.bundleId, routeID: self.effectiveProxiedRouteID, routeName: self.effectiveProxiedRouteLabel, uploadBytes: 0, downloadBytes: Int64(payload.count))
                self.writeDatagramToApp(payload, host: host, port: port, isProxiedReply: true)
            }
            self.receiveSocks5UDPLoop(relay: relay)
        }
    }

    // MARK: - SOCKS5 UDP Packet Framing & Endpoint Helpers

    private static func extractHostPort(from endpoint: Network.NWEndpoint) -> (String, UInt16)? {
        if case let .hostPort(host, port) = endpoint {
            let hostStr: String
            switch host {
            case .name(let name, _):
                hostStr = name
            case .ipv4(let addr):
                hostStr = "\(addr)"
            case .ipv6(let addr):
                hostStr = "\(addr)"
            @unknown default:
                hostStr = "\(host)"
            }
            return (hostStr, port.rawValue)
        }
        return nil
    }

    private static func buildSocks5UDPPacket(host: String, port: UInt16, payload: Data) -> Data? {
        var packet = Data([0x00, 0x00, 0x00]) // RSV(2) + FRAG(1)

        var ipv4 = in_addr()
        var ipv6 = in6_addr()
        if inet_pton(AF_INET, host, &ipv4) == 1 {
            packet.append(0x01)
            withUnsafeBytes(of: &ipv4) { packet.append(contentsOf: $0) }
        } else if inet_pton(AF_INET6, host, &ipv6) == 1 {
            packet.append(0x04)
            withUnsafeBytes(of: &ipv6) { packet.append(contentsOf: $0) }
        } else {
            let domainBytes = Array(host.utf8)
            guard domainBytes.count <= 255 else { return nil }
            packet.append(0x03)
            packet.append(UInt8(domainBytes.count))
            packet.append(contentsOf: domainBytes)
        }

        packet.append(UInt8(port >> 8))
        packet.append(UInt8(port & 0xFF))
        packet.append(payload)
        return packet
    }

    private static func parseSocks5UDPPacket(_ data: Data) -> (String, UInt16, Data)? {
        let bytes = Array(data)
        guard bytes.count >= 10, bytes[0] == 0x00, bytes[1] == 0x00, bytes[2] == 0x00 else {
            return nil
        }
        let atyp = bytes[3]
        let host: String
        let portOffset: Int

        switch atyp {
        case 0x01:
            guard bytes.count >= 10 else { return nil }
            var addr = in_addr()
            _ = withUnsafeMutableBytes(of: &addr) { dst in
                bytes[4..<8].withUnsafeBytes { src in
                    dst.copyMemory(from: src)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else { return nil }
            host = String(cString: buf)
            portOffset = 8

        case 0x04:
            guard bytes.count >= 22 else { return nil }
            var addr = in6_addr()
            _ = withUnsafeMutableBytes(of: &addr) { dst in
                bytes[4..<20].withUnsafeBytes { src in
                    dst.copyMemory(from: src)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
            host = String(cString: buf)
            portOffset = 20

        case 0x03:
            guard bytes.count >= 5 else { return nil }
            let len = Int(bytes[4])
            guard bytes.count >= 5 + len + 2 else { return nil }
            guard let domain = String(bytes: bytes[5..<(5 + len)], encoding: .utf8) else { return nil }
            host = domain
            portOffset = 5 + len

        default:
            return nil
        }

        let port = (UInt16(bytes[portOffset]) << 8) | UInt16(bytes[portOffset + 1])
        let payloadStart = portOffset + 2
        let payload = payloadStart < bytes.count ? Data(bytes[payloadStart..<bytes.count]) : Data()
        return (host, port, payload)
    }
}
