import Foundation
import os.log

/// Probe loopback Tor SOCKS (9050 Orbot/system, 9150 Tor Browser). Never 1080.
///
/// Full Tor embedding (IPtProxy) is future work. This client only uses an
/// already-running Orbot/system Tor that NEPacketTunnelProvider can reach on
/// loopback. SOCKS5 + RFC 1929 username/password gives IsolateSOCKSAuth
/// circuit isolation (username unique ⇒ distinct circuit / exit).
final class TorClient {
    static let systemPort: UInt16 = 9050
    static let browserPort: UInt16 = 9150
    static let appInboundPort: UInt16 = 1080
    static let isolatePassword = "x"
    static let rendezvousIsolate = "rendezvous"

    private(set) var endpoint: (host: String, port: UInt16)?
    private let log = OSLog(subsystem: "com.privacymesh.ios.tunnel", category: "tor")
    private let lock = NSLock()

    var isAvailable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return endpoint != nil
    }

    @discardableResult
    func probe() -> Bool {
        let host = "127.0.0.1"
        for port in [Self.systemPort, Self.browserPort] where port != Self.appInboundPort {
            if Self.canConnect(host: host, port: port, timeoutMs: 2_000) {
                lock.lock()
                endpoint = (host, port)
                lock.unlock()
                return true
            }
        }
        lock.lock()
        endpoint = nil
        lock.unlock()
        os_log(.debug, log: log, "Tor not available")
        return false
    }

    /// SOCKS5 CONNECT with RFC 1929 isolate username. Returns false on failure.
    func send(payload: Data, destHost: String, destPort: UInt16, isolateId: String) -> Bool {
        if Self.isLanOrLoopback(destHost) {
            return Self.directSend(host: destHost, port: destPort, payload: payload)
        }
        guard let ep = { lock.lock(); defer { lock.unlock() }; return endpoint }() else {
            return false
        }
        return Self.socksSend(
            proxyHost: ep.host,
            proxyPort: ep.port,
            destHost: destHost,
            destPort: destPort,
            isolateId: isolateId,
            payload: payload
        )
    }

    func shouldRegisterRendezvous(profile: RoutingProfile) -> Bool {
        if profile == .maxPrivacy && !isAvailable {
            os_log(.debug, log: log, "MAX_PRIVACY skip rendezvous: Tor unavailable")
            return false
        }
        return true
    }

    func shouldAllowWanSend(profile: RoutingProfile, destHost: String) -> Bool {
        if Self.isLanOrLoopback(destHost) { return true }
        if profile == .maxPrivacy && !isAvailable {
            os_log(.debug, log: log, "MAX_PRIVACY WAN blocked: Tor unavailable")
            return false
        }
        return true
    }

    static func isLanOrLoopback(_ host: String) -> Bool {
        var h = host
        if h.hasPrefix("[") {
            if let end = h.firstIndex(of: "]") {
                h = String(h[h.index(after: h.startIndex)..<end])
            }
        }
        if h == "::1" || h.hasPrefix("fc") || h.hasPrefix("fd") { return true }
        let parts = h.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4 else { return false }
        let a = parts[0], b = parts[1]
        if a == 10 || a == 127 { return true }
        if a == 192 && b == 168 { return true }
        if a == 172 && (16...31).contains(b) { return true }
        if a == 169 && b == 254 { return true }
        return false
    }

    private static func canConnect(host: String, port: UInt16, timeoutMs: Int) -> Bool {
        var inp: InputStream?
        var outp: OutputStream?
        Stream.getStreamsToHost(withName: host, port: Int(port), inputStream: &inp, outputStream: &outp)
        guard let input = inp, let output = outp else { return false }
        input.open()
        output.open()
        let deadline = Date().addingTimeInterval(Double(timeoutMs) / 1000.0)
        while Date() < deadline {
            if output.streamStatus == .open || output.streamStatus == .writing { break }
            if output.streamStatus == .error { input.close(); output.close(); return false }
            Thread.sleep(forTimeInterval: 0.05)
        }
        let ok = output.streamStatus == .open || output.streamStatus == .writing
        input.close()
        output.close()
        return ok
    }

    private static func directSend(host: String, port: UInt16, payload: Data) -> Bool {
        var inp: InputStream?
        var outp: OutputStream?
        Stream.getStreamsToHost(withName: host, port: Int(port), inputStream: &inp, outputStream: &outp)
        guard let output = outp else { return false }
        inp?.open()
        output.open()
        defer { inp?.close(); output.close() }
        let n = payload.withUnsafeBytes { raw in
            output.write(raw.bindMemory(to: UInt8.self).baseAddress!, maxLength: payload.count)
        }
        return n == payload.count
    }

    private static func socksSend(
        proxyHost: String,
        proxyPort: UInt16,
        destHost: String,
        destPort: UInt16,
        isolateId: String,
        payload: Data
    ) -> Bool {
        var inp: InputStream?
        var outp: OutputStream?
        Stream.getStreamsToHost(withName: proxyHost, port: Int(proxyPort), inputStream: &inp, outputStream: &outp)
        guard let input = inp, let output = outp else { return false }
        input.open()
        output.open()
        defer { input.close(); output.close() }

        func writeBytes(_ bytes: [UInt8]) -> Bool {
            var written = 0
            while written < bytes.count {
                let n = output.write(bytes, maxLength: bytes.count - written)
                if n <= 0 { return false }
                written += n
            }
            return true
        }
        func readExact(_ count: Int) -> [UInt8]? {
            var buf = [UInt8](repeating: 0, count: count)
            var got = 0
            while got < count {
                let n = input.read(&buf[got], maxLength: count - got)
                if n <= 0 { return nil }
                got += n
            }
            return buf
        }

        // greeting: VER=5, NMETHODS=1, USER/PASS=2
        guard writeBytes([5, 1, 2]), let greet = readExact(2), greet[0] == 5, greet[1] == 2 else { return false }
        let user = Array(isolateId.utf8)
        let pass = Array(Self.isolatePassword.utf8)
        guard user.count <= 255, pass.count <= 255 else { return false }
        var auth: [UInt8] = [1, UInt8(user.count)]
        auth.append(contentsOf: user)
        auth.append(UInt8(pass.count))
        auth.append(contentsOf: pass)
        guard writeBytes(auth), let authResp = readExact(2), authResp[1] == 0 else { return false }

        let hostBytes = Array(destHost.utf8)
        guard hostBytes.count <= 255 else { return false }
        var req: [UInt8] = [5, 1, 0, 3, UInt8(hostBytes.count)]
        req.append(contentsOf: hostBytes)
        req.append(UInt8((Int(destPort) >> 8) & 0xff))
        req.append(UInt8(Int(destPort) & 0xff))
        guard writeBytes(req), let head = readExact(4), head[0] == 5, head[1] == 0 else { return false }
        switch head[3] {
        case 1:
            _ = readExact(6)
        case 3:
            guard let len = readExact(1) else { return false }
            _ = readExact(Int(len[0]) + 2)
        case 4:
            _ = readExact(18)
        default:
            return false
        }
        let n = payload.withUnsafeBytes { raw in
            output.write(raw.bindMemory(to: UInt8.self).baseAddress!, maxLength: payload.count)
        }
        return n == payload.count
    }
}
