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

**When the internet and mobile networks are down** — same-LAN nodes find each other automatically via mDNS. Nearby devices connect via Wi-Fi Direct or BLE without a router. LoRa-equipped nodes can relay over kilometres with no infrastructure at all. As long as a chain of devices exists between sender and recipient, traffic can transit.

---

## How routing works

### Sphinx onion encryption

Every packet is wrapped in a [Sphinx](https://cypherpunks.ca/~iang/pubs/Sphinx_Oakland09.pdf) onion-encrypted envelope before it leaves your device. Each relay node peels exactly one layer of encryption, learns only the address of the next hop, and forwards the remainder. No single node can see both the sender and the recipient.

The Sphinx layer uses Curve25519 key agreement, ChaCha20-Poly1305 encryption, HKDF domain-separated key derivation, and a replay cache (nonce window) to prevent packet replay. Payload size is bucketed (448/512/576 bytes) to prevent length-based fingerprinting.

### Bearers

Sphinx packets are carried over whichever physical links are available, in preference order:

| Bearer | Range | Notes |
|---|---|---|
| BLE (Bluetooth Low Energy) | ~10–50 m | No pairing; no BLE backbone to intercept |
| Wi-Fi Direct | ~100–200 m | Peer-to-peer; no access point in the path |
| Wi-Fi LAN (mDNS) | Local network | Automatic discovery; ISP sees only encrypted blobs |
| LoRa radio | 1–15 km | Licence-free sub-GHz; no telco infrastructure; hardware required |
| Tor | Global | Used as a last resort or for WAN hops in Max Privacy mode |

A three-hop path might traverse BLE → Wi-Fi Direct → LoRa. No government agency has a tap on your neighbour's Bluetooth stack.

### Routing profiles

| Profile | Behaviour |
|---|---|
| **Balanced** (default) | Prefers ordinary internet/mobile paths. Relays silently for other nodes. Falls back to short-range bearers automatically when internet is unavailable. |
| **Max Privacy** | Forces entry and exit hops to use non-internet bearers (BLE, Wi-Fi Direct, LoRa). Internet/Tor may appear in middle hops only. Maximises resistance to traffic correlation. |
| **Internet Down Relay** | Activates when internet and mobile are both detected as unavailable. Routes exclusively over local wireless and LoRa bearers. |

### Identity and mix traffic

Announce packets use epoch-blinded Curve25519 identities — the on-wire public key rotates every epoch so a passive observer cannot link announces across epochs to the same node. Mix-capable nodes inject Loopix-style dummy partner traffic (LXMF-layer decoys) to prevent timing correlation even when real traffic volume is low. Cover traffic rate and dummy partner interval are tunable per routing profile.

### Peer discovery and rendezvous

- **Same LAN:** automatic via mDNS — no configuration needed.
- **Nearby (no LAN):** BLE and Wi-Fi Direct discover physically adjacent nodes automatically.
- **WAN (different LANs, not in radio range):** an optional rendezvous server (`POST/GET /peers`) lets nodes register and find each other. The `:rendezvousServer` module is a self-hostable Ktor service. Peer records expire after 10 minutes. Set `RoutingProfile.rendezvousUrl` to point clients at your instance.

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

1. Download **`Cairn-0.1.0.apk`** from the [latest GitHub Release](https://github.com/amoni094/privacy-mesh-kmp/releases/latest).
2. Enable **Install from unknown sources** in Settings → Security.
3. Tap the APK to install.
4. Open Cairn → tap **Connect** → allow the VPN prompt → choose a routing profile.

F-Droid listing is in progress (see [`metadata/`](metadata/)).

### Linux (Debian/Ubuntu)

> Requires JDK 17+. JDK 21 ([Temurin](https://adoptium.net/)) recommended.

```bash
# Download from GitHub Releases
sudo dpkg -i cairn_0.1.0_amd64.deb

# One-time: install the setuid TUN helper
sudo cairn-install-helper

# Run (no sudo needed after helper install)
cairn

# Or as a background service
sudo systemctl enable --now cairn
```

From source:
```bash
sudo bash packaging/linux/install.sh      # interactive
sudo bash packaging/linux/install.sh -y   # unattended / CI
```

Download: [GitHub Releases](https://github.com/amoni094/privacy-mesh-kmp/releases/latest)

### macOS

> Requires macOS 12+. JDK 17+ bundled in the DMG.

1. Download **`Cairn-0.1.0.dmg`** from the [latest GitHub Release](https://github.com/amoni094/privacy-mesh-kmp/releases/latest).
2. Drag to Applications.
3. First launch: allow the app in **System Settings → Privacy & Security**.
4. TUN device creation requires entering your password once (macOS privilege prompt).

As a background service:
```bash
sudo cp packaging/macos/com.privacymesh.plist /Library/LaunchDaemons/
sudo launchctl load /Library/LaunchDaemons/com.privacymesh.plist
```

### Windows

> Requires Windows 10+. Administrator privileges required for TUN mode.

1. Download **`Cairn-0.1.0-Setup.exe`** (or **`.msi`**) from the [latest GitHub Release](https://github.com/amoni094/privacy-mesh-kmp/releases/latest).
2. Run the installer as Administrator. The [Wintun](https://www.wintun.net/) driver is bundled — no separate download needed.
3. Cairn appears in the Start Menu and Desktop after install.

SOCKS5-only mode (no admin required):
```
cairn.exe --socks5-only
```
Configure your browser or app to use proxy `127.0.0.1:1080`.

As a background service (admin):
```
install-service.bat   # from the install directory
```

### Build from source

Requires [JDK 21](https://adoptium.net/) and [Android SDK](https://developer.android.com/studio) (for the Android target).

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
```

---

## Setting up a LoRa relay node

A LoRa relay extends the mesh over kilometres with no towers or internet. Phones on BLE or Wi-Fi Direct only reach about 100–200 m; an always-on LoRa node links those clusters across town or countryside.

Hardware: a sub-GHz LoRa module (Heltec LoRa 32 or LilyGO T-Beam, about AU$25–50) plus any always-on host — Raspberry Pi 4, an old Android phone, or a laptop. Phones cannot do LoRa natively; a module is always required for this range.

Install the Cairn desktop app on the host, attach the module over USB, and point the LoRa bearer at the serial device. Enable the Internet-Down Relay routing profile so the node forwards traffic from nearby BLE / Wi-Fi Direct phones.

```bash
# Linux serial device (macOS is typically /dev/cu.usbserial-*)
# Cairn Settings → Bearers → LoRa
device=/dev/ttyUSB0
baud=115200
```

Place it high, with clear line of sight. Use 915 MHz in Australia and the US, 868 MHz in the EU.

---

## Status and limitations

This is **beta / experimental** software. Do not rely on it as your sole means of communication in a life-safety situation.

- **LoRa:** hardware support requires a physical LoRa module; platform drivers are not yet bundled.
- **Windows TUN:** uses [Wintun](https://www.wintun.net/) (MIT, WireGuard LLC). Release installers bundle the DLL; source builds need `wintun.dll` in the app directory, on PATH, or at `desktopApp/src/main/resources/win32-x86-64/wintun.dll`.
- **WAN rendezvous:** the public rendezvous list is unauthenticated. Self-host the rendezvous server; do not treat a public instance as trusted infrastructure.
- **Endpoint security:** Sphinx routing hides who is communicating with whom at the network layer. It does not protect decrypted content on a compromised endpoint. Applications built on Cairn should implement their own endpoint security (hardware-backed keys, ephemeral plaintext, no disk caching).
- **Database encryption:** the desktop app database is encrypted at rest using SQLCipher with a key stored in the OS keychain (macOS Keychain, Linux libsecret, Windows Credential Manager). If the keychain is unavailable, a `0600 master.key` file under `~/.config/cairn/` is used instead (weaker; enable the OS keychain where possible).

---

## Module structure

```
cairn-kmp/
├── core/             Protocol layer: Sphinx, Curve25519, ChaCha20, HKDF,
│                     bearer management, routing engine, LXMF envelope.
│                     Platform-independent. No UI.
├── tunnelCore/       Tunnel abstraction: IPv4 packet parser, NAT session table,
│                     MeshTunnelEngine (tun↔mesh bridge), SOCKS5 server skeleton.
├── androidApp/       Android: VpnService, VPN UI, settings.
├── desktopApp/       JVM: TUN device (Linux/macOS via JNA, Windows Wintun),
│                     SOCKS5 proxy server (port 1080), tunnel status UI.
└── rendezvousServer/ Ktor HTTP rendezvous service for WAN peer discovery.
```

`:core` and `:tunnelCore` never depend on `:androidApp` or `:desktopApp`.
