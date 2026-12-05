import NetworkExtension
import os.log
#if SWIFT_PACKAGE
import PrivacyMeshCore
#endif

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let log = OSLog(subsystem: "com.privacymesh.ios.tunnel", category: "tun")
    private var daemon: MeshDaemon?
    private var reading = false
    private var powerObserver: NSObjectProtocol?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let profile = Self.profile(from: options)
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.13.0.1"], subnetMasks: ["255.255.0.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        settings.dnsSettings = NEDNSSettings(servers: ["10.13.0.1"])
        settings.mtu = NSNumber(value: profile.tunMtu)

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                completionHandler(error)
                return
            }
            guard let self else {
                completionHandler(NSError(domain: "PrivacyMesh", code: 1))
                return
            }
            let daemon = MeshDaemon()
            daemon.replay.warmup()
            daemon.onTunWrite = { [weak self] ipv4 in
                let pkt = NEPacket(data: ipv4, protocolFamily: sa_family_t(AF_INET))
                self?.packetFlow.writePacketObjects([pkt])
            }
            daemon.batterySaverMode = ProcessInfo.processInfo.isLowPowerModeEnabled
            daemon.start(profile: profile)
            if !daemon.shouldRegisterRendezvous() {
                os_log(.debug, log: self.log, "skip rendezvous register; MAX_PRIVACY without Tor")
            }
            self.daemon = daemon
            self.powerObserver = NotificationCenter.default.addObserver(
                forName: ProcessInfo.powerStateDidChangeNotification,
                object: nil,
                queue: nil
            ) { [weak self] _ in
                self?.daemon?.batterySaverMode = ProcessInfo.processInfo.isLowPowerModeEnabled
            }
            self.reading = true
            self.readLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        reading = false
        if let powerObserver {
            NotificationCenter.default.removeObserver(powerObserver)
            self.powerObserver = nil
        }
        daemon?.stop()
        daemon = nil
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        if let raw = String(data: messageData, encoding: .utf8),
           let profile = RoutingProfile(rawValue: raw) {
            daemon?.profile = profile
        }
        let status = daemon?.statusText ?? "stopped"
        completionHandler?(status.data(using: .utf8))
    }

    private func readLoop() {
        packetFlow.readPacketObjects { [weak self] packets in
            guard let self, self.reading else { return }
            for pkt in packets {
                // DNS handling is incomplete: queries to 10.13.0.1:53 get NXDOMAIN
                // so they do not leak to the system resolver.
                // TODO: Wire to mesh-aware resolver when available.
                if let reply = DnsNxdomainStub.replyIfQuery(pkt.data, dnsIPv4: DnsNxdomainStub.tunnelDns) {
                    let out = NEPacket(data: reply, protocolFamily: sa_family_t(AF_INET))
                    self.packetFlow.writePacketObjects([out])
                    continue
                }
                self.daemon?.ingestFromTun(pkt.data)
            }
            self.readLoop()
        }
    }

    private static func profile(from options: [String: NSObject]?) -> RoutingProfile {
        if let raw = options?["profile"] as? String, let p = RoutingProfile(rawValue: raw) {
            return p
        }
        return .balanced
    }
}

/// Minimal in-tunnel DNS stub. NXDOMAIN for every query to the tunnel DNS.
/// TODO: Wire to mesh-aware resolver when available.
private enum DnsNxdomainStub {
    static let tunnelDns = Data([10, 13, 0, 1])

    static func replyIfQuery(_ packet: Data, dnsIPv4: Data) -> Data? {
        guard dnsIPv4.count == 4 else { return nil }
        let ipLen = 20
        let udpLen = 8
        let dnsHdr = 12
        guard packet.count >= ipLen + udpLen + dnsHdr else { return nil }
        let bytes = [UInt8](packet)
        guard (bytes[0] >> 4) == 4, (bytes[0] & 0x0f) == 5 else { return nil }
        guard bytes[9] == 17 else { return nil }
        guard bytes[16] == dnsIPv4[0], bytes[17] == dnsIPv4[1],
              bytes[18] == dnsIPv4[2], bytes[19] == dnsIPv4[3] else { return nil }
        let dstPort = (Int(bytes[22]) << 8) | Int(bytes[23])
        guard dstPort == 53 else { return nil }
        let dns = Array(bytes[ipLen + udpLen ..< bytes.count])
        let qd = (Int(dns[4]) << 8) | Int(dns[5])
        guard let qEnd = questionEnd(dns, qdCount: qd) else { return nil }
        var dnsOut = Array(dns[0 ..< qEnd])
        dnsOut[2] = (dns[2] & 0x01) | 0x80
        dnsOut[3] = 0x03
        dnsOut[6] = 0; dnsOut[7] = 0
        dnsOut[8] = 0; dnsOut[9] = 0
        dnsOut[10] = 0; dnsOut[11] = 0
        var out = Array(bytes[0 ..< (ipLen + udpLen)]) + dnsOut
        out[8] = 64
        for i in 0 ..< 4 {
            out[12 + i] = bytes[16 + i]
            out[16 + i] = bytes[12 + i]
        }
        out[20] = bytes[22]; out[21] = bytes[23]
        out[22] = bytes[20]; out[23] = bytes[21]
        let ulen = udpLen + dnsOut.count
        out[24] = UInt8((ulen >> 8) & 0xff)
        out[25] = UInt8(ulen & 0xff)
        out[26] = 0; out[27] = 0
        let total = out.count
        out[2] = UInt8((total >> 8) & 0xff)
        out[3] = UInt8(total & 0xff)
        out[10] = 0; out[11] = 0
        var sum = 0
        var i = 0
        while i < ipLen {
            sum += (Int(out[i]) << 8) | Int(out[i + 1])
            i += 2
        }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        let csum = (~sum) & 0xffff
        out[10] = UInt8((csum >> 8) & 0xff)
        out[11] = UInt8(csum & 0xff)
        return Data(out)
    }

    private static func questionEnd(_ dns: [UInt8], qdCount: Int) -> Int? {
        guard qdCount >= 1 else { return nil }
        var i = 12
        for _ in 0 ..< qdCount {
            while i < dns.count {
                let len = Int(dns[i])
                if len == 0 {
                    i += 1
                    break
                } else if len & 0xc0 == 0xc0 {
                    i += 2
                    break
                } else {
                    i += 1 + len
                }
            }
            i += 4
            if i > dns.count { return nil }
        }
        return i
    }
}
