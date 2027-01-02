import Foundation

/// Buffers traffic counters with a tiny lock and flushes aggregated deltas periodically.
/// Avoids file I/O and per-packet GCD block allocations on the forwarding path.
final class TrafficTracker {
    static let shared = TrafficTracker()

    private let lock = NSLock()
    private let flushQueue = DispatchQueue(label: "approute.traffic.tracker.flush", qos: .utility)
    private var pending: [String: TrafficUsageDelta] = [:]
    private var timer: DispatchSourceTimer?

    private init() {
        let timer = DispatchSource.makeTimerSource(queue: flushQueue)
        timer.schedule(deadline: .now() + 6, repeating: 6)
        timer.setEventHandler { [weak self] in
            autoreleasepool {
                self?.flushLocked()
            }
        }
        self.timer = timer
        timer.resume()
    }

    func add(bundleId: String, routeID: String, routeName: String, uploadBytes: Int64, downloadBytes: Int64) {
        guard uploadBytes > 0 || downloadBytes > 0 else { return }
        let normalizedBundle = bundleId.lowercased()
        lock.lock()
        let key = "\(normalizedBundle)|\(routeID)"
        if var existing = pending[key] {
            existing.uploadBytes += uploadBytes
            existing.downloadBytes += downloadBytes
            existing.routeName = routeName
            pending[key] = existing
        } else {
            pending[key] = TrafficUsageDelta(
                bundleId: normalizedBundle, routeID: routeID, routeName: routeName,
                uploadBytes: uploadBytes, downloadBytes: downloadBytes
            )
        }
        lock.unlock()
    }

    func flush() {
        flushQueue.sync {
            flushLocked()
        }
    }

    private func flushLocked() {
        lock.lock()
        guard !pending.isEmpty else {
            lock.unlock()
            return
        }
        let deltas = Array(pending.values)
        pending.removeAll(keepingCapacity: true)
        lock.unlock()
        AppRouteStore.shared.addTrafficDeltas(deltas)
    }
}
