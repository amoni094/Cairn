# PrivacyMesh iOS

Swift/CryptoKit reimplementation of the PrivacyMesh mix protocol for
`NEPacketTunnelProvider`. This is **not** a Kotlin Multiplatform port —
Network Extension requires a native Swift target. Wire format matches
`privacy-mesh-kmp` Kotlin core (`SphinxLayer.kt` and related).

## Requirements

- Xcode 15+
- iOS 16+
- Apple Developer account (paid) for a real device
- Provisioning profile with `com.apple.developer.networking.networkextension`
  (`packet-tunnel-provider`)

Simulator can compile the app and run `PrivacyMeshCore` unit tests. It
**cannot** run a packet tunnel.

## Layout

```
iosApp/
  Package.swift              SPM: PrivacyMeshCore + PrivacyMeshTunnel
  Sources/PrivacyMeshCore/   Sphinx v2, LXMF v2, X25519, HKDF, replay, announce
  Sources/PrivacyMeshTunnel/ NEPacketTunnelProvider, MeshDaemon, BLE, Wi-Fi LAN
  PrivacyMesh/               SwiftUI host app (NEVPNManager)
  Tests/PrivacyMeshCoreTests
  PrivacyMesh.xcodeproj
```

## Build for simulator

```sh
cd iosApp
make build
```

Crypto/bearer tests (no VPN):

```sh
make test
```

## Build for device

Requires a paid Apple Developer account. In Xcode:

1. Set your Team on both `PrivacyMesh` and `PrivacyMeshTunnel` targets.
2. Enable the Network Extension capability (`packet-tunnel-provider`) on both.
3. Replace `TEAM_ID_PLACEHOLDER` in `ExportOptions.plist`.
4. Product → Run on a physical iPhone.

`NEPacketTunnelProvider` does **not** work in Simulator. Test Sphinx/LXMF/announce
in unit tests; test the actual VPN on hardware.

## Ad-hoc distribution

```sh
make archive && make ipa
```

Share `build/PrivacyMesh.ipa` via AltStore, Sideloadly, or MDM.

## App Store / TestFlight

- App Store: standard Xcode submission. Network Extension review checks that
  the tunnel is a legitimate VPN.
- TestFlight: easiest real-device distribution without App Store review
  (still needs a Developer account).

## Entitlements

`PrivacyMesh.entitlements` — `packet-tunnel-provider`.

`PrivacyMeshTunnel.entitlements` — same plus `com.apple.security.network.client`
(and server, for the LAN UDP listener).

## BLE / Wi-Fi

- BLE service UUID is RFC-4122 name-based from SHA-256(`privacymesh-ble-v1`)
  (`a568675b-7b35-5a4d-83f7-bbc2e489f0bb`). 448-byte Sphinx packets are
  fragmented over GATT write-without-response.
- Wi-Fi LAN: UDP multicast `224.0.0.251:5353` for discovery, unicast UDP
  port `7788` for data.
- BLE and Wi-Fi APIs exist in Simulator for compile/unit tests only. A real
  mesh needs physical devices.

## Wire constants (must match Kotlin)

| Constant | Value |
|---|---|
| `WIRE_LEN` | 448 |
| `ALPHA_LEN` | 32 |
| `BETA_LEN` | 200 |
| `GAMMA_LEN` | 16 |
| `PAYLOAD_LEN` | 200 |
| `BLOCK_LEN` | 50 |
| `INNER_LEN` | 184 |
| `DEST_COVERED_LEN` | 168 |
| TUN IPv4 | `10.13.0.1/16` |
| MAX_PRIVACY MTU | 160 (`DEST_COVERED_LEN` − 8-byte `MeshTunnelFrame` header) |
| Tunnel magic | `0xC0DE` |
| Cover magic | `0xDEAD` |
| Loop probe | `0x4C50` (`LP`) |
| LXMF v2 | `0xA2`, buckets 32/64/96 |

HKDF labels: `sphinx-v2-enc`, `sphinx-v2-mac`, `sphinx-v2-payload`,
`sphinx-v2-payload-mac`, `sphinx-v2-blind`, `sphinx-v2-nonce`,
`sphinx-v2-replay`, `lxmf-sealed-v2`.

X25519 peel/wrap uses a software Montgomery ladder so hops i>0 can use an
unclamped accumulated scalar (CryptoKit always clamps). Low-order public
keys are rejected against the same 7-point libsodium blocklist as Kotlin.

## Profiles

`BALANCED`, `MAX_PRIVACY` (3-hop Sphinx + Poisson cover mean 5s + loop probes
every 60s), `INTERNET_DOWN_RELAY`, `SOS`.
