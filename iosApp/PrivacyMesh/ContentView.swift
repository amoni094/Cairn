import SwiftUI

struct ContentView: View {
    @StateObject private var vpn = VpnManager()
    @State private var confirmRotate = false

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

                Button("Rotate Identity") { confirmRotate = true }
                    .padding(.horizontal, 40)

                Spacer()
            }
            .padding()
            .navigationTitle("PrivacyMesh")
            .onAppear { vpn.refresh() }
            .confirmationDialog(
                "Rotate Identity",
                isPresented: $confirmRotate,
                titleVisibility: .visible
            ) {
                Button("Continue", role: .destructive) { vpn.rotateIdentity() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This will generate a new mesh identity. Your contacts will need to re-discover you. Continue?")
            }
        }
    }
}
