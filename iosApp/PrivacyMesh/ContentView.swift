import SwiftUI

struct ContentView: View {
    @StateObject private var vpn = VpnManager()

    var body: some View {
        NavigationStack {
            VStack(spacing: 24) {
                Circle()
                    .fill(vpn.isConnected ? Color.green : Color.gray)
                    .frame(width: 120, height: 120)
                    .overlay(
                        Text(vpn.isConnected ? "On" : "Off")
                            .font(.title2.bold())
                            .foregroundStyle(.white)
                    )

                Text(vpn.statusText)
                    .font(.headline)
                    .multilineTextAlignment(.center)

                Toggle("Mesh tunnel", isOn: Binding(
                    get: { vpn.isConnected || vpn.isConnecting },
                    set: { on in
                        if on { vpn.connect() } else { vpn.disconnect() }
                    }
                ))
                .padding(.horizontal, 40)

                Picker("Profile", selection: $vpn.profile) {
                    ForEach(RoutingProfile.allCases) { p in
                        Text(p.displayName).tag(p)
                    }
                }
                .pickerStyle(.segmented)
                .disabled(vpn.isConnected)
                .padding(.horizontal)

                Text(vpn.lastError ?? "")
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .frame(minHeight: 20)

                Spacer()
            }
            .padding()
            .navigationTitle("PrivacyMesh")
            .onAppear { vpn.refresh() }
        }
    }
}
