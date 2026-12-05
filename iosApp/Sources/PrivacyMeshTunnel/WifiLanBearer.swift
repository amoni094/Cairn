import Foundation
import Network
import Security

/// DNS-SD `_mesh._tcp` discovery (deniable generic type) plus unicast UDP data.
/// Identity is not in the beacon; peers use the LXMF announce after connect.
final class WifiLanBearer {
    static let serviceType = "_mesh._tcp"
    static let dataPort: UInt16 = 7788

    var onPacket: ((Data) -> Void)?
    var onPeer: ((String, UInt16) -> Void)?

    private var listener: NWListener?
    private var browser: NWBrowser?
    private var peers: [String: UInt16] = [:]
    private let lock = NSLock()
    private let instanceName: String = WifiLanBearer.randomInstanceName()
    private var announceTimer: DispatchSourceTimer?

    func start(meshId: Data) {
        _ = meshId
        startListener()
        startBrowser()
        startAnnounceJitter()
    }

    func stop() {
        announceTimer?.cancel()
        announceTimer = nil
        listener?.cancel()
        browser?.cancel()
        lock.lock(); peers.removeAll(); lock.unlock()
    }

    @discardableResult
    func send(_ packet: Data) -> Bool {
        lock.lock()
        let snapshot = peers
        lock.unlock()
        if snapshot.isEmpty { return false }
        for (host, port) in snapshot {
            sendUnicast(packet, host: host, port: port)
        }
        return true
    }

    func send(_ packet: Data, host: String, port: UInt16) {
        sendUnicast(packet, host: host, port: port)
    }

    private func startListener() {
        do {
            let params = NWParameters.udp
            params.allowLocalEndpointReuse = true
            params.includePeerToPeer = true
            let listener = try NWListener(using: params, on: NWEndpoint.Port(rawValue: Self.dataPort)!)
            listener.service = NWListener.Service(name: instanceName, type: Self.serviceType)
            listener.newConnectionHandler = { [weak self] conn in
                conn.start(queue: .global(qos: .utility))
                self?.receive(on: conn)
            }
            listener.start(queue: .global(qos: .utility))
            self.listener = listener
        } catch {
            // Port in use — still usable as client.
        }
    }

    private func startBrowser() {
        let params = NWParameters()
        params.includePeerToPeer = true
        let browser = NWBrowser(for: .bonjour(type: Self.serviceType, domain: "local."), using: params)
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self else { return }
            for result in results {
                if case let .service(name, _, _, _) = result.endpoint, name == self.instanceName {
                    continue
                }
                self.resolve(result)
            }
        }
        browser.start(queue: .global(qos: .utility))
        self.browser = browser
    }

    /// Bonjour is OS-paced; keep a jittered no-op tick so we never fall back to a fixed 5s custom beacon.
    private func startAnnounceJitter() {
        scheduleNextJitter()
    }

    private func scheduleNextJitter() {
        announceTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        let delay = Double.random(in: 3.0...10.0)
        timer.schedule(deadline: .now() + delay)
        timer.setEventHandler { [weak self] in
            self?.scheduleNextJitter()
        }
        timer.resume()
        announceTimer = timer
    }

    private func resolve(_ result: NWBrowser.Result) {
        let conn = NWConnection(to: result.endpoint, using: .udp)
        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            if case .ready = state {
                if case let .hostPort(host, port) = conn.currentPath?.remoteEndpoint {
                    self.remember(host: "\(host)", port: port.rawValue)
                }
            }
        }
        conn.start(queue: .global(qos: .utility))
        receive(on: conn)
    }

    private func receive(on conn: NWConnection) {
        conn.receiveMessage { [weak self] data, _, _, err in
            if let data, !data.isEmpty {
                self?.onPacket?(data)
                if case let .hostPort(host, port) = conn.currentPath?.remoteEndpoint {
                    self?.remember(host: "\(host)", port: port.rawValue)
                }
            }
            if err == nil { self?.receive(on: conn) }
        }
    }

    private func remember(host: String, port: UInt16) {
        lock.lock(); peers[host] = port; lock.unlock()
        onPeer?(host, port)
    }

    private func sendUnicast(_ packet: Data, host: String, port: UInt16) {
        let conn = NWConnection(
            host: NWEndpoint.Host(host),
            port: NWEndpoint.Port(rawValue: port) ?? NWEndpoint.Port(rawValue: Self.dataPort)!,
            using: .udp
        )
        conn.start(queue: .global(qos: .utility))
        conn.send(content: packet, completion: .contentProcessed { _ in
            conn.cancel()
        })
    }

    private static func randomInstanceName() -> String {
        var bytes = [UInt8](repeating: 0, count: 4)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}
