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
