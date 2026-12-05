import Combine
import Foundation
import NetworkExtension

@MainActor
final class VpnManager: ObservableObject {
    @Published var isConnected = false
    @Published var isConnecting = false
    @Published var statusText = "Idle"
    @Published var profile: RoutingProfile = .balanced
    @Published var lastError: String?

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?

    init() {
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.syncStatus() }
        }
    }

    deinit {
        if let observer { NotificationCenter.default.removeObserver(observer) }
    }

    func refresh() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            Task { @MainActor in
                guard let self else { return }
                if let error {
                    self.lastError = error.localizedDescription
                    return
                }
                self.manager = managers?.first
                self.syncStatus()
            }
        }
    }

    func connect() {
        lastError = nil
        ensureManager { [weak self] mgr in
            guard let self, let mgr else { return }
            do {
                let opts: [String: NSObject] = ["profile": self.profile.rawValue as NSString]
                try mgr.connection.startVPNTunnel(options: opts)
                self.isConnecting = true
                self.statusText = "Connecting"
            } catch {
                self.lastError = error.localizedDescription
            }
        }
    }

    func disconnect() {
        manager?.connection.stopVPNTunnel()
        isConnecting = false
        statusText = "Disconnecting"
    }

    /// Identity rotation breaks linkability to past announces but does not unlink
    /// old announces already recorded by passive observers.
    func rotateIdentity() {
        IdentityStore.rotateIdentity()
        if isConnected || isConnecting {
            disconnect()
            connect()
        }
        statusText = "Identity rotated"
    }

    private func ensureManager(then: @escaping (NETunnelProviderManager?) -> Void) {
        if let manager {
            then(manager)
            return
        }
        let mgr = NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = "com.privacymesh.ios.tunnel"
        proto.serverAddress = "PrivacyMesh"
        proto.providerConfiguration = ["profile": profile.rawValue]
        mgr.protocolConfiguration = proto
        mgr.localizedDescription = "PrivacyMesh"
        mgr.isEnabled = true
        mgr.saveToPreferences { [weak self] error in
            Task { @MainActor in
                if let error {
                    self?.lastError = error.localizedDescription
                    then(nil)
                    return
                }
                mgr.loadFromPreferences { err in
                    Task { @MainActor in
                        if let err { self?.lastError = err.localizedDescription }
                        self?.manager = mgr
                        then(mgr)
                    }
                }
            }
        }
    }

    private func syncStatus() {
        guard let status = manager?.connection.status else {
            isConnected = false
            isConnecting = false
            statusText = "Not configured"
            return
        }
        switch status {
        case .connected:
            isConnected = true
            isConnecting = false
            statusText = "Connected · \(profile.displayName)"
        case .connecting, .reasserting:
            isConnected = false
            isConnecting = true
            statusText = "Connecting"
        case .disconnecting:
            isConnected = false
            isConnecting = false
            statusText = "Disconnecting"
        default:
            isConnected = false
            isConnecting = false
            statusText = "Disconnected"
        }
    }
}
