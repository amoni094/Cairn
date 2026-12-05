import Foundation
import Network

/// UDP multicast 224.0.0.251:5353 for discovery; unicast UDP once a peer IP is known.
final class WifiLanBearer {
    static let multicastHost = "224.0.0.251"
    static let multicastPort: UInt16 = 5353
    static let dataPort: UInt16 = 7788
    static let magic = Data("PM01".utf8)

    var onPacket: ((Data) -> Void)?
    var onPeer: ((String, UInt16) -> Void)?

    private var listener: NWListener?
    private var mcastConnection: NWConnection?
    private var peers: [String: UInt16] = [:]
    private let lock = NSLock()
    private var announceTimer: DispatchSourceTimer?
    private var meshId: Data = Data()

    func start(meshId: Data) {
        self.meshId = meshId
        startListener()
        startMulticast()
        startAnnounce()
    }

    func stop() {
        announceTimer?.cancel()
        announceTimer = nil
        listener?.cancel()
        mcastConnection?.cancel()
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
            listener = try NWListener(using: params, on: NWEndpoint.Port(rawValue: Self.dataPort)!)
            listener?.newConnectionHandler = { [weak self] conn in
                conn.start(queue: .global(qos: .utility))
                self?.receive(on: conn)
            }
            listener?.start(queue: .global(qos: .utility))
        } catch {
            // Port in use — still usable as client.
        }
    }

    private func startMulticast() {
        let host = NWEndpoint.Host(Self.multicastHost)
        let port = NWEndpoint.Port(rawValue: Self.multicastPort)!
        let params = NWParameters.udp
        params.allowLocalEndpointReuse = true
        mcastConnection = NWConnection(host: host, port: port, using: params)
        mcastConnection?.start(queue: .global(qos: .utility))
        receiveMcast()
    }

    private func startAnnounce() {
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now(), repeating: 5.0)
        timer.setEventHandler { [weak self] in self?.emitAnnounce() }
        timer.resume()
        announceTimer = timer
    }

    private func emitAnnounce() {
        var payload = Self.magic
        payload.append(meshId)
        var port = Self.dataPort.bigEndian
        payload.append(Data(bytes: &port, count: 2))
        mcastConnection?.send(content: payload, completion: .contentProcessed { _ in })
    }

    private func receiveMcast() {
        mcastConnection?.receiveMessage { [weak self] data, ctx, _, err in
            defer { self?.receiveMcast() }
            guard let self, let data, data.count >= 4 + 16 + 2, data.prefix(4) == Self.magic else { return }
            let id = data.subdata(in: 4..<20)
            if id == self.meshId { return }
            let port = (UInt16(data[20]) << 8) | UInt16(data[21])
            if let endpoint = ctx?.protocolMetadata, false {
                _ = endpoint
            }
            // Path is not always populated; peer IP is filled when a unicast arrives.
            self.onPeer?(id.map { String(format: "%02x", $0) }.joined(), port)
        }
    }

    private func receive(on conn: NWConnection) {
        conn.receiveMessage { [weak self] data, _, _, err in
            if let data, !data.isEmpty {
                if data.prefix(4) == Self.magic, data.count >= 22 {
                    let port = (UInt16(data[20]) << 8) | UInt16(data[21])
                    if case let .hostPort(host, _) = conn.currentPath?.remoteEndpoint {
                        self?.remember(host: "\(host)", port: port)
                    }
                } else {
                    self?.onPacket?(data)
                    if case let .hostPort(host, port) = conn.currentPath?.remoteEndpoint {
                        self?.remember(host: "\(host)", port: port.rawValue)
                    }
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
}
