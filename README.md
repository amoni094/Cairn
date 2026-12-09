# Cairn

**A privacy-preserving transport protocol. Route any application's traffic through an encrypted, decentralised mesh — without depending on the internet, mobile networks, or any infrastructure that can be compelled or backdoored.**

Cairn is not a messaging application. It is a protocol and transport layer, analogous to a VPN, that any existing application can use as its network backend.

---

## What it does and why it exists

Existing privacy tools — Signal, Tor, WireGuard — all depend on servers or network infrastructure that sits inside a jurisdiction. That infrastructure can be compelled by secret court order, backdoored at the hardware or OS level, or simply switched off during an internet shutdown or mobile network kill-switch.

Cairn removes that single point of control. There is no server to compel. The infrastructure is the devices of the people using it, communicating over Bluetooth, Wi-Fi Direct, local Wi-Fi, LoRa radio, and Tor — physical signals that cannot be centrally monitored at scale.

**On Android** it registers as a system VPN. Every app's traffic is automatically routed through the mesh with no changes required by those apps.

**On Linux and macOS** it creates a TUN network interface (`cairn0`). Without root, a SOCKS5 proxy on `127.0.0.1:1080` provides per-application coverage.

**On Windows** it creates a TUN adapter via Wintun when run as Administrator. The SOCKS5 proxy is available without admin for per-app use.

**On iOS** a native Swift `NEPacketTunnelProvider` (not a Kotlin Multiplatform target) can run as a system VPN on a physical device. See [iosApp/README-ios.md](iosApp/README-ios.md).

**When the internet and mobile networks are down** — same-LAN nodes find each other automatically via mDNS / NSD. Nearby devices connect via Wi-Fi Direct or BLE without a router. LoRa is a shipped bearer on Android (USB OTG, RYLR998 AT) and desktop (USB serial AT module or SPI SX1276/SX1278). iOS has no LoRa yet. As long as a chain of devices exists between sender and recipient, traffic can transit.

---

## How routing works

### Sphinx onion encryption

In **Max Privacy**, each mix packet is wrapped in a [Sphinx](https://cypherpunks.ca/~iang/pubs/Sphinx_Oakland09.pdf) onion-encrypted envelope before it leaves your device. Each relay node peels exactly one layer, learns only the address of the next hop, and forwards the remainder. No single mix hop can see both the sender and the recipient.

Sphinx is **not** used on Balanced or Internet-down relay: those profiles send sealed LXMF / relay CONNECT without the 3-hop mix wrap (`RoutingProfile.usesSphinx` is true only for `MAX_PRIVACY`).

The Sphinx v2 layer uses Curve25519 (X25519) key agreement, ChaCha20 as a SPRP (XOR, not ChaCha20-Poly1305 AEAD) plus HMAC-SHA-256 truncated tags, HKDF domain-separated labels (`sphinx-v2-*`), and a replay cache to prevent packet replay. Inner Sphinx blobs are 448 bytes; outer frames are length-prefixed and padded to 450 / 514 / 578 bytes.

### Bearers

Packets are carried over whichever physical links are actually wired on that platform. `BearerType` includes all of the rows below; **implemented drivers** differ by app:

| Bearer | Range | Implementation |
|---|---|---|
| BLE (Bluetooth Low Energy) | ~10–50 m | Android `BleBearerManager`; iOS `BleBearer.swift`. Not on desktop. |
| Wi-Fi Direct | ~100–200 m | Android only (`WifiDirectBearerManager`). |
| Wi-Fi LAN (mDNS / NSD) | Local network | Android NSD; iOS UDP multicast + unicast; desktop TCP LAN bearer (discovery via multicast; data plane currently loopback-only). |
| LoRa radio | 1–15 km | Android USB OTG (`mik3y/usb-serial-for-android`, RYLR998 AT: auto-detect, permission, `AT+ADDRESS`/`NETWORKID`/`BAND`/`CRFOP`). Desktop auto-detects `ttyUSB`/`ttyACM` AT **or** `/dev/spidev0.0` (SX1276/SX1278, JNA ioctl, `RegVersion` check). Sphinx `WIRE_LEN` 448 B is fragmented into 100-byte binary chunks (200 hex chars per `AT+SEND`, within RYLR998's 240-byte ASCII Data limit). `BearerType.LORA` penalty 0.1. RAK811 AT dialect and iOS are not supported. No Settings UI for serial port path. |
| Tor | Global | Android, desktop, and iOS probe local SOCKS on 9050 then 9150 (never this app's inbound `:1080`). |

Balanced fail-over order in `BearerManager.send` is Tor → internet → Wi-Fi LAN → BLE → Wi-Fi Direct (not RF-first). Max Privacy still requires RF mix peers for Sphinx paths and will not fall back to clear internet if Tor is down for a WAN destination.

### Routing profiles

Defined in `core/.../RoutingProfile.kt` (Swift mirror in `iosApp/Sources/CairnCore/RoutingSupport.swift`):

| Profile | Behaviour |
|---|---|
| **Max Privacy** (default on Android and desktop) | 3-hop Sphinx mix (`mixHops = 3`). Path selection only among MIX_CAPABLE **RF** peers (`PathSelector`). Cover traffic mean 2 s. Tor is allowed; WAN send fail-closes if Tor is down. Mix set floor is 20 distinct mix nodes. |
| **Balanced** (iOS UI default) | Mix layer off (`usesSphinx = false`). Sealed LXMF content; ISP can still see that you use the app. Cover mean 5 s. Tor allowed. Relays for others when mesh-relay is enabled. |
| **Internet-down relay** | User-selected — **not** auto-activated when WAN drops. Mix off, Tor off. Reachability via an INTERNET_CAPABLE peer then one CONNECT hop. The relay sees mesh ID and destination host:port. Cover mean 10 s. Reachability tool, not an anonymity tool. |

### Identity and mix traffic

Announce packets use epoch-blinded Curve25519 identities — the on-wire public key rotates every epoch so a passive observer cannot link announces across epochs to the same node. Mix-capable nodes inject Loopix-style dummy partner traffic (LXMF-layer decoys) to prevent timing correlation even when real traffic volume is low. Cover traffic rate and dummy partner interval are tunable per routing profile (`INTERNET_DOWN_RELAY` does not accumulate dummy credits).

### Peer discovery and rendezvous

- **Same LAN:** automatic via mDNS / NSD on Android; multicast on iOS and desktop.
- **Nearby (no LAN):** BLE (Android, iOS) and Wi-Fi Direct (Android) discover physically adjacent nodes.
- **WAN (different LANs, not in radio range):** an optional rendezvous server (`POST /peers`, authenticated `GET /peers`) lets nodes register and find each other. The `:rendezvousServer` module is a self-hostable Ktor service. Peer records and tokens expire after 10 minutes (`PeerStore.TTL_MS`). Set `RoutingProfile.rendezvousUrl` to point clients at your instance. iOS does not implement HTTP rendezvous yet.

```bash
# Self-host the rendezvous server
./gradlew :rendezvousServer:shadowJar
cd rendezvousServer
docker compose up --build -d
```

The rendezvous server is optional — LAN and RF discovery work without it.

---

## Installation

### Android

> Minimum: Android 8.0 (API 26)

1. Download **`Cairn-0.1.0.apk`** from the [latest GitHub Release](https://github.com/amoni094/Cairn/releases/latest).
2. Enable **Install from unknown sources** in Settings → Security.
3. Tap the APK to install.
4. Open Cairn → tap **Connect** → allow the VPN prompt → choose a routing profile.

F-Droid listing is in progress (see [`metadata/`](metadata/)).

### Linux (Debian/Ubuntu)

> Requires JDK 17+ to run bytecode; **JDK 21** to build (`desktopApp` / `rendezvousServer` use `jvmToolchain(21)`). [Temurin](https://adoptium.net/) recommended.

```bash
# Download from GitHub Releases
sudo dpkg -i cairn_0.1.0_amd64.deb

# From a release tree that includes packaging/bin/cairn:
sudo bash packaging/linux/install.sh      # interactive; builds setuid cairn-tun-helper
sudo bash packaging/linux/install.sh -y   # unattended / CI

# Run
cairn
```

A `packaging/linux/cairn.service` unit is installed by `install.sh` (`sudo systemctl enable --now cairn`). That unit currently passes `--headless`, which the Compose `main()` does not implement — use the GUI app, or treat the unit as a packaging stub.

Download: [GitHub Releases](https://github.com/amoni094/Cairn/releases/latest)

### macOS

> Requires macOS 12+. A JRE is bundled by the Compose native distribution.

1. Download **`Cairn-0.1.0.dmg`** from the [latest GitHub Release](https://github.com/amoni094/Cairn/releases/latest).
2. Drag to Applications.
3. First launch: allow the app in **System Settings → Privacy & Security**.
4. TUN device creation requires entering your password once (macOS privilege prompt).

`packaging/macos/com.cairn.plist` is a LaunchDaemon template (also passes `--headless`, same caveat as Linux).

### Windows

> Requires Windows 10+. Administrator privileges required for TUN mode.

1. Download **`Cairn-0.1.0-Setup.exe`** (NSIS; `packaging/windows/cairn.nsi`) or the Compose **`.msi`** (`./gradlew :desktopApp:packageMsi`) from the [latest GitHub Release](https://github.com/amoni094/Cairn/releases/latest).
2. Run the installer as Administrator. The [Wintun](https://www.wintun.net/) driver is bundled — no separate download needed.
3. Cairn appears in the Start Menu and Desktop after install.

SOCKS5 listens on `127.0.0.1:1080` whenever the desktop tunnel manager starts (there is no `--socks5-only` flag). Configure your browser or app to use that proxy if you are not using TUN.

As a background service (admin), from the install directory:

```
install-service.bat
```

(`packaging/windows/install-service.bat` expects `cairn-service.exe` next to the script.)

### iOS

> iOS 16+, Xcode 15+. Not a KMP target — Swift/CryptoKit reimplementation matching the Kotlin Sphinx v2 wire format.

There is no TestFlight/App Store binary in this tree. Build from `iosApp/`:

```bash
cd iosApp
make build    # simulator
make test     # CairnCore unit tests (no VPN)
```

A real packet tunnel requires a paid Apple Developer account, Network Extension (`packet-tunnel-provider`) entitlements, and a **physical iPhone**. Simulator can compile and run `CairnCore` tests; it cannot run `NEPacketTunnelProvider`. Details: [iosApp/README-ios.md](iosApp/README-ios.md).

### Build from source

Requires [JDK 21](https://adoptium.net/) and [Android SDK](https://developer.android.com/studio) (for the Android target). iOS additionally needs Xcode.

```bash
# Android APK
./gradlew :androidApp:assembleDebug

# Desktop JVM
./gradlew :desktopApp:run

# Windows MSI (run on Windows with WiX toolset)
./gradlew :desktopApp:packageMsi

# Protocol core tests
./gradlew :core:jvmTest

# Tunnel layer tests
./gradlew :tunnelCore:jvmTest

# iOS (macOS host)
cd iosApp && make test
```

---

## Setting up a LoRa relay node

A LoRa relay is intended to extend the mesh over kilometres with no towers or internet. Phones on BLE or Wi-Fi Direct only reach about 100–200 m.

**Status:** LoRa is a shipped bearer on Android and desktop (`BearerType.LORA`, path-scoring penalty 0.1). There is still no Settings UI for the serial port path, no bundled firmware, and no iOS driver. RAK811 uses a different AT dialect and is not supported. The notes below are the hardware setup for the shipped drivers, not an in-app configuration screen.

Hardware: a sub-GHz LoRa module (Heltec LoRa 32 or LilyGO T-Beam, about AU$25–50) plus any always-on host — Raspberry Pi 4, an old Android phone, or a laptop. Phones cannot do LoRa natively (Android uses USB OTG to an external module).

```bash
# Desktop auto-detects ttyUSB/ttyACM (macOS is typically /dev/cu.usbserial-*) or SPI /dev/spidev0.0
device=/dev/ttyUSB0
baud=115200
```

Place it high, with clear line of sight. Use 915 MHz in Australia and the US, 868 MHz in the EU.

---

## Status and limitations

This is **beta / experimental** software. Do not rely on it as your sole means of communication in a life-safety situation.

- **LoRa:** shipped on Android (USB OTG, RYLR998 AT) and desktop (USB serial AT or SPI SX1276/SX1278). Sphinx packets are fragmented to fit RYLR998. No iOS driver, no Settings UI serial-port path, no bundled firmware, no RAK811.
- **iOS:** `iosApp/` has SwiftUI host, `NEPacketTunnelProvider`, BLE, Wi-Fi LAN, and local Tor SOCKS. No Wi-Fi Direct, no LoRa yet, no HTTP rendezvous. Tunnel does not run in Simulator.
- **Desktop LAN:** mDNS-style discovery exists; the TCP data path binds loopback and does not yet send to discovered LAN IPs.
- **Windows TUN:** uses [Wintun](https://www.wintun.net/) (MIT, WireGuard LLC). Release installers bundle the DLL; source builds need `wintun.dll` in the app directory, on PATH, or at `desktopApp/src/main/resources/win32-x86-64/wintun.dll`.
- **WAN rendezvous:** `GET /peers` requires a bearer token issued by `POST /peers`. The service is still untrusted infrastructure (no end-to-end authentication of peer records). Self-host it; do not treat a public instance as trusted. iOS does not call it yet.
- **Endpoint security:** Sphinx routing hides who is communicating with whom at the mix layer (Max Privacy only). It does not protect decrypted content on a compromised endpoint. Applications built on Cairn should implement their own endpoint security (hardware-backed keys, ephemeral plaintext, no disk caching).
- **Database encryption:** the desktop app database is encrypted at rest using SQLCipher with a key stored in the OS keychain (macOS Keychain, Linux libsecret, Windows Credential Manager). If the keychain is unavailable, a `0600 master.key` file under `~/.config/cairn/` is used instead (weaker; enable the OS keychain where possible).

---

## Module structure

```
privacy-mesh-kmp/          (Gradle rootProject.name = "cairn")
├── core/             Protocol layer: Sphinx v2, Curve25519, ChaCha20, HKDF,
│                     bearer management, routing engine, LXMF envelope.
│                     Platform-independent. No UI.
├── tunnelCore/       Tunnel abstraction: IPv4 packet parser, NAT session table,
│                     MeshTunnelEngine (tun↔mesh bridge), SOCKS5 CONNECT server.
├── androidApp/       Android: VpnService, VPN UI, settings.
│                     Bearers: BLE, Wi-Fi Direct, Wi-Fi LAN, Tor, LoRa (USB OTG / RYLR998).
├── desktopApp/       JVM: TUN (Linux/macOS via JNA, Windows Wintun),
│                     SOCKS5 proxy (port 1080), tunnel status UI.
│                     Bearers: TCP LAN, Tor, LoRa (ttyUSB/ttyACM AT or SPI SX1276/SX1278).
├── iosApp/           Swift: CairnCore + CairnTunnel (NEPacketTunnelProvider),
│                     SwiftUI host, Package.swift, Cairn.xcodeproj.
│                     Bearers: BLE, Wi-Fi LAN, Tor. No LoRa yet. See iosApp/README-ios.md.
└── rendezvousServer/ Ktor HTTP rendezvous service for WAN peer discovery.
```

`:core` and `:tunnelCore` never depend on `:androidApp` or `:desktopApp`. `iosApp/` is a separate Xcode/SPM tree, not a Gradle module.
