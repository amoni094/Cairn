# PrivacyMesh

**A privacy-preserving transport protocol. Route any application's traffic through
an encrypted, decentralised mesh — without depending on the internet, mobile
networks, or any infrastructure that can be compelled or backdoored.**

PrivacyMesh is not a messaging application. It is a protocol and transport layer,
analogous to a VPN, that any existing application can use as its network backend.

---

## What it does

PrivacyMesh creates an encrypted multi-hop tunnel between devices using whatever
physical links are available: Bluetooth, Wi-Fi Direct, local Wi-Fi, LoRa radio,
or internet/Tor as a last resort. Each hop only knows its two immediate neighbours;
no single node can see both sender and recipient.

On **Android** it registers as a system VPN — all traffic from every app on the
device is automatically routed through the mesh, with no changes required by those
apps.

On **Linux and macOS** it creates a TUN network interface (`pmesh0`). Any traffic
is intercepted and routed through the mesh. For users without root access, a SOCKS5
proxy on `127.0.0.1:1080` provides the same capability per-application.

On **Windows** the SOCKS5 proxy is available now; a full TUN adapter via Wintun is
planned for a future release.

Packets are wrapped in Sphinx onion-encrypted envelopes before they leave your
device. Each relay peels one layer, forwards the remainder, and learns nothing about
origin or destination beyond its two neighbours.

---

## The problem it solves

Every existing privacy tool — Signal, Tor, WireGuard — depends on servers or
network infrastructure sitting inside a jurisdiction. That infrastructure can be:

- compelled by secret court order to log metadata or hand over keys
- backdoored at the hardware or OS level by the manufacturer's home government
- simply switched off (internet shutdown, mobile network kill-switch)

PrivacyMesh removes that single point of control. There is no server to compel.
The infrastructure is the devices of the people using it, communicating over
radio waves and local wireless signals that are physically impossible to
centrally monitor at scale.

---

## How it differs from Tor

Tor is an excellent tool and PrivacyMesh uses it as one optional transport. But Tor
has structural limitations this project addresses:

**Tor relay nodes are mostly internet servers.** Running a Tor relay requires a
publicly routable IP address. That concentrates the relay population in datacentres
in a small number of countries. Governments with broad legal reach can observe a
meaningful fraction of Tor entry and exit traffic over time — traffic correlation
without breaking the cryptography.

**PrivacyMesh uses modalities that cannot be centrally controlled:**

| Transport | Range | Why it resists central surveillance |
|---|---|---|
| BLE (Bluetooth Low Energy) | ~10–50 m | Each hop is a personal device; no BLE backbone to tap |
| Wi-Fi Direct | ~100–200 m | Peer-to-peer; no access point in the path |
| Wi-Fi LAN | Local network | Inside a home/office; ISP sees encrypted blobs only |
| LoRa radio | 1–15 km | Licence-free sub-GHz band; no telco infrastructure |
| Tor / internet | Global | Used only when needed, as one hop among several |

A three-hop path might traverse BLE → Wi-Fi Direct → LoRa. No government agency
has a tap on your neighbour's Bluetooth stack. The short-range modalities are
physically impossible to centralise in the way that internet backbone links are.

**PrivacyMesh works when the internet and mobile networks are down.**

BLE, Wi-Fi Direct, and LoRa routes require no internet connection and no mobile
signal. As long as a chain of devices exists between sender and recipient, traffic
can transit. Tor cannot address this scenario at all.

---

## Routing profiles

| Profile | Behaviour |
|---|---|
| **Balanced** (default) | Prefers ordinary internet/mobile paths where available. The app relays for other nodes silently. Falls back to short-range modalities automatically when internet is unavailable. |
| **Max Privacy** | Forces entry and exit hops to use non-internet bearers (BLE, Wi-Fi Direct, LoRa). Internet/Tor may appear in middle hops only. Maximises resistance to traffic correlation. |
| **Internet Down Relay** | Activates when internet and mobile are both detected as unavailable. Routes exclusively over local wireless and radio bearers. |
| **SOS** (Android only) | Emergency beacon burst over all available bearers simultaneously. |

---

## Platform support

| Platform | Tunnel method | Root required | SOCKS5 fallback |
|---|---|---|---|
| Android | System VPN (`VpnService`) | No | No (VPN covers all apps) |
| Linux | TUN device (`pmesh0`) | Yes | Yes — port 1080 |
| macOS | TUN device (`utunN`) | Yes | Yes — port 1080 |
| Windows | TUN device via Wintun (`wintun.dll`) | Yes (admin) | Yes — port 1080 |

Minimum Android API: 26. JVM minimum: JDK 17.

---

## Build

Requires JDK 21 (Temurin recommended) and Android SDK for the Android target.

```
# Android APK
./gradlew :androidApp:assembleDebug

# Desktop JVM
./gradlew :desktopApp:run

# Protocol core tests (25 tests: Sphinx, Curve25519, ChaCha20, HKDF, HMAC)
./gradlew :core:jvmTest

# Tunnel layer tests (5 tests: IP packet parsing, NAT session table)
./gradlew :tunnelCore:jvmTest
```

---

## Module structure

```
privacy-mesh-kmp/
├── core/           Protocol layer: Sphinx onion crypto, Curve25519, ChaCha20,
│                   HKDF, bearer management, routing engine, LXMF envelope.
│                   Platform-independent. No UI.
│
├── tunnelCore/     Tunnel abstraction: IPv4 packet parser, NAT session table,
│                   MeshTunnelEngine (tun↔mesh bridge), SOCKS5 server skeleton,
│                   TunnelConfig. Depends on :core.
│
├── androidApp/     Android: VpnService (routes all device traffic), VPN UI,
│                   SOS beacon, settings and routing profile selection.
│
└── desktopApp/     JVM: TUN device (Linux/macOS via JNA, Windows stub),
                    SOCKS5 proxy server (port 1080), tunnel status UI.
```

`:core` and `:tunnelCore` never depend on `:androidApp` or `:desktopApp`.

---

## Status and limitations

This is **beta / experimental** software. Do not rely on it as your sole means of
communication in a life-safety situation.

- LoRa hardware support requires a physical LoRa module; device drivers are
  platform-specific and not yet included.
- Reticulum network stack integration (RF bearers) is experimental.
- Windows TUN uses Wintun (`wintun.dll`). The DLL is not bundled — obtain it from
  https://www.wintun.net/ (MIT licence) and place it in the app directory or PATH.
  Administrator privileges are required to create the adapter.
- Desktop SQLite is not encrypted in Phase 1 — protect the data directory with
  full-disk encryption and 0600 permissions.
- A backdoored OS, compromised JVM, or unlocked stolen device can unwrap keys.
  Keystore/PKCS12 raises the bar against filesystem theft; it does not protect
  against a malicious kernel or OEM backdoor.

---

## Relay defaults

Mesh relay defaults **on** — the app relays traffic for other mesh nodes by default,
which is what makes the network useful. Tor relay, Tor bridge, rendezvous mailbox,
and internet relay default **off** because they carry meaningfully different risk
profiles and require an explicit decision to enable. All five can be toggled in Settings.
