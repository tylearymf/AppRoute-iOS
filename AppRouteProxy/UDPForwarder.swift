import Foundation
import Darwin
import NetworkExtension
import Network

/// Handles a single NEAppProxyUDPFlow, forwarding datagrams either through the embedded
/// sing-box SOCKS5 UDP Associate relay or directly via NWConnection(.udp), with optional
/// precise blocking of UDP port 443 (QUIC -> TCP fallback).
final class UDPFlowSession {
    private let flow: NEAppProxyUDPFlow
    private let bundleId: String
    private let socksUsername: String?
    private let routeLabel: String
    private let rejectQUIC443: Bool
    private let useSingBox: Bool
    private let localSocksPort: UInt16
    private let sessionSecret: String
    private let queue: DispatchQueue
    private let onFinish: () -> Void

    private let lock = NSLock()
    private var isClosed = false
    private var loggedFirstPacket = false
    private var forwardedAnyNon443 = false

    // SOCKS5 UDP Associate state
    private var socksControlConn: Network.NWConnection?
    private var socksRelayConn: Network.NWConnection?
    private var socksRelayReady = false
    private var socksControlStarted = false
    private var pendingPackets: [(host: String, port: UInt16, data: Data)] = []

    // Direct UDP connections keyed by "host:port"
    private var directConns: [String: Network.NWConnection] = [:]
    private let maxDirectConns = 32

    init(
        flow: NEAppProxyUDPFlow,
        bundleId: String,
        socksUsername: String?,
        routeLabel: String,
        rejectQUIC443: Bool,
        useSingBox: Bool,
        localSocksPort: UInt16,
        sessionSecret: String,
        queue: DispatchQueue,
        onFinish: @escaping () -> Void
    ) {
        self.flow = flow
        self.bundleId = bundleId
        self.socksUsername = socksUsername
        self.routeLabel = routeLabel
        self.rejectQUIC443 = rejectQUIC443
        self.useSingBox = useSingBox
        self.localSocksPort = localSocksPort
        self.sessionSecret = sessionSecret
        self.queue = queue
        self.onFinish = onFinish
    }

    func start() {
        flow.open(withLocalEndpoint: nil) { [weak self] openErr in
            guard let self else { return }
            if let openErr {
                self.close(with: openErr)
                return
            }
            self.readLoop()
        }
    }

    func close(with error: Error? = nil) {
        lock.lock()
        if isClosed {
            lock.unlock()
            return
        }
        isClosed = true
        let ctrl = socksControlConn
        let relay = socksRelayConn
        let directs = Array(directConns.values)
        socksControlConn = nil
        socksRelayConn = nil
        directConns.removeAll()
        pendingPackets.removeAll()
        lock.unlock()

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
        flow.readDatagrams { [weak self] datagrams, endpoints, err in
            guard let self else { return }
            if let err {
                self.close(with: err)
                return
            }
            guard let datagrams, let endpoints, !datagrams.isEmpty, datagrams.count == endpoints.count else {
                self.close(with: nil)
                return
            }

            var rejectedOnly443 = true
            for i in 0..<datagrams.count {
                guard let (host, port) = Self.extractHostPort(from: endpoints[i]) else { continue }
                if self.rejectQUIC443 && port == 443 {
                    continue
                }
                rejectedOnly443 = false
                self.handleDatagram(host: host, port: port, data: datagrams[i])
            }

            if rejectedOnly443 {
                self.lock.lock()
                let hasForwarded = self.forwardedAnyNon443
                self.lock.unlock()
                if !hasForwarded {
                    let quicErr = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED))
                    self.close(with: quicErr)
                    return
                }
            }

            self.lock.lock()
            let closed = self.isClosed
            self.lock.unlock()
            if !closed {
                self.readLoop()
            }
        }
    }

    private func handleDatagram(host: String, port: UInt16, data: Data) {
        lock.lock()
        if isClosed {
            lock.unlock()
            return
        }
        forwardedAnyNon443 = true
        let shouldLog = !loggedFirstPacket
        if shouldLog { loggedFirstPacket = true }
        lock.unlock()

        if shouldLog {
            let label = (socksUsername != nil && useSingBox) ? routeLabel : "DIRECT"
            AppRouteStore.shared.appendLog(
                FlowLogEntry(bundleId: bundleId, destination: "\(host):\(port)", routedVia: label, status: "UDP")
            )
        }

        if let socksUser = socksUsername, useSingBox {
            sendViaSocks5UDP(username: socksUser, host: host, port: port, payload: data)
        } else {
            sendDirectUDP(host: host, port: port, payload: data)
        }
    }

    // MARK: - Direct UDP Forwarding

    private func sendDirectUDP(host: String, port: UInt16, payload: Data) {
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
        let conn = Network.NWConnection(to: endpoint, using: .udp)
        directConns[key] = conn
        lock.unlock()

        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                conn.send(content: payload, completion: .contentProcessed { _ in })
                self?.receiveDirectLoop(conn: conn, host: host, port: port)
            case .failed:
                self?.removeDirectConn(key: key)
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func receiveDirectLoop(conn: Network.NWConnection, host: String, port: UInt16) {
        conn.receiveMessage { [weak self] data, _, _, err in
            guard let self else { return }
            self.lock.lock()
            let closed = self.isClosed
            self.lock.unlock()
            if closed || err != nil { return }

            if let data, !data.isEmpty {
                let ep = NetworkExtension.NWHostEndpoint(hostname: host, port: "\(port)")
                self.flow.writeDatagrams([data], sentBy: [ep]) { _ in }
            }
            self.receiveDirectLoop(conn: conn, host: host, port: port)
        }
    }

    private func removeDirectConn(key: String) {
        lock.lock()
        let removed = directConns.removeValue(forKey: key)
        lock.unlock()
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
        // VER=5, NMETHODS=1, METHOD=0x02 (Username/Password)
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
        // VER=5, CMD=3 (UDP ASSOCIATE), RSV=0, ATYP=1 (IPv4 0.0.0.0:0)
        let req = Data([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        ctrl.send(content: req, completion: .contentProcessed { [weak self] err in
            guard let self, err == nil else { self?.close(with: err); return }
            ctrl.receive(minimumIncompleteLength: 10, maximumLength: 262) { data, _, _, rerr in
                guard rerr == nil, let data, data.count >= 10, data[0] == 0x05, data[1] == 0x00 else {
                    self.close(with: rerr)
                    return
                }
                guard let relayPort = Self.parseSocks5ReplyPort(data),
                      let nwRelayPort = Network.NWEndpoint.Port(rawValue: relayPort) else {
                    self.close(with: nil)
                    return
                }
                self.startSocks5UDPRelay(port: nwRelayPort)
                self.monitorSocks5Control(ctrl: ctrl)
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
            if closed || err != nil { return }

            if let data, let (host, port, payload) = Self.parseSocks5UDPPacket(data) {
                let ep = NetworkExtension.NWHostEndpoint(hostname: host, port: "\(port)")
                self.flow.writeDatagrams([payload], sentBy: [ep]) { _ in }
            }
            self.receiveSocks5UDPLoop(relay: relay)
        }
    }

    // MARK: - SOCKS5 UDP Packet Framing & Endpoint Helpers

    private static func extractHostPort(from endpoint: NetworkExtension.NWEndpoint) -> (String, UInt16)? {
        guard let hostEp = endpoint as? NetworkExtension.NWHostEndpoint,
              let port = UInt16(hostEp.port) else {
            return nil
        }
        return (hostEp.hostname, port)
    }

    private static func parseSocks5ReplyPort(_ data: Data) -> UInt16? {
        let bytes = Array(data)
        guard bytes.count >= 4 else { return nil }
        let atyp = bytes[3]
        let portOffset: Int
        switch atyp {
        case 0x01:
            portOffset = 4 + 4
        case 0x03:
            guard bytes.count >= 5 else { return nil }
            portOffset = 5 + Int(bytes[4])
        case 0x04:
            portOffset = 4 + 16
        default:
            return nil
        }
        guard bytes.count >= portOffset + 2 else { return nil }
        return (UInt16(bytes[portOffset]) << 8) | UInt16(bytes[portOffset + 1])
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
