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

On **Windows** it creates a TUN adapter via Wintun when run as Administrator.
Without admin, a SOCKS5 proxy on `127.0.0.1:1080` provides the same capability
per-application.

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

## Installation

**Android:**
- Download `PrivacyMesh-0.1.0.apk` from the latest GitHub Release
- Enable "Install from unknown sources" in Android Settings > Security
- Tap the APK to install
- Or: F-Droid (once listed — see metadata/)
- Minimum: Android 8.0 (API 26)

**Quick start:**
1. Open PrivacyMesh
2. Tap Connect — Android will prompt to allow the VPN
3. Select a routing profile (Balanced for everyday use, Max Privacy for sensitive work)
4. The status bar shows the mesh connection state and hop count

**Linux:**
- Download `privacymesh_0.1.0_amd64.deb` from GitHub Releases
- `sudo dpkg -i privacymesh_0.1.0_amd64.deb`
- First run: `sudo privacymesh-install-helper` (installs setuid TUN helper, one-time)
- Then: `privacymesh` (no sudo needed after helper install)
- Or as a background service: `sudo systemctl enable --now privacymesh`
- From a source/release tree: `sudo bash packaging/linux/install.sh` (prompts before the setuid TUN helper build)
- Unattended/CI: `sudo bash packaging/linux/install.sh -y` (also auto-accepts when stdin is not a terminal)

**macOS:**
- Download `PrivacyMesh-0.1.0.dmg` from GitHub Releases
- Drag to Applications
- First run requires allowing the app in System Settings > Privacy & Security
- TUN device creation requires entering your password once (macOS privilege prompt)
- Or as a background service: `sudo cp packaging/macos/com.privacymesh.plist /Library/LaunchDaemons/ && sudo launchctl load /Library/LaunchDaemons/com.privacymesh.plist`

**Windows:**
- Download `PrivacyMesh-0.1.0-Setup.exe` from GitHub Releases
- Run the installer (requires Administrator — needed to install the TUN driver)
- Or: download the portable `PrivacyMesh-0.1.0.msi`
- Wintun driver is bundled; no separate download needed
- After install: PrivacyMesh appears in Start Menu and Desktop
- For the TUN VPN: runs with admin privileges (prompted on first connect)
- For SOCKS5 proxy only (no admin): run `privacymesh.exe --socks5-only`; configure your browser/app to use proxy `127.0.0.1:1080`
- As a background service (admin): run `install-service.bat` from the install directory

---

## Build

Requires JDK 21 (Temurin recommended) and Android SDK for the Android target.

```
# Android APK
./gradlew :androidApp:assembleDebug

# Desktop JVM
./gradlew :desktopApp:run

# Windows MSI (jpackage; run on Windows with WiX)
./gradlew :desktopApp:packageMsi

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
└── desktopApp/     JVM: TUN device (Linux/macOS via JNA, Windows Wintun),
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
- Windows TUN uses Wintun (`wintun.dll`, MIT, WireGuard LLC). Release installers
  bundle the DLL; source builds need the binary from https://www.wintun.net/
  in the app directory, on PATH, or at
  `desktopApp/src/main/resources/win32-x86-64/wintun.dll`. Administrator
  privileges are required to create the adapter. See `packaging/windows/`.
- The desktop app database is encrypted at rest using SQLCipher with a key stored
  in the OS keychain (macOS Keychain, Linux libsecret, Windows Credential
  Manager). If the keychain is unavailable, a 0600 `master.key` file under
  `~/.config/privacymesh/` is used instead (weaker; enable the OS keychain).
- A backdoored OS, compromised JVM, or unlocked stolen device can unwrap keys.
  Keystore/PKCS12 raises the bar against filesystem theft; it does not protect
  against a malicious kernel or OEM backdoor.
- WAN peer discovery uses an optional public rendezvous server (`RoutingProfile.rendezvousUrl`).
  The list is unauthenticated (meshIds are pseudonymous). Self-host it; do not
  treat a public instance as trusted infrastructure.

---

## Threat model and endpoint guidance

PrivacyMesh's security guarantees live at the network layer. Sphinx routing
hides who is communicating with whom — a relay node that is fully compromised
cannot read message content or learn sender/recipient identity. It only knows
it relayed ciphertext at a given moment.

Against a nation-state adversary (Pegasus-class exploits, full OS compromise),
a phone cannot be trusted as a secure endpoint. Decrypted content on a
compromised phone is readable.

A compromised phone is still a useful and safe relay node. It forwards
Sphinx-wrapped packets it cannot decrypt. Network-layer privacy guarantees
hold regardless of endpoint compromise.

Recommended setup: install PrivacyMesh on both phone and PC. Use the phone as
a relay node — it extends mesh coverage over BLE, WiFi Direct, and LoRa without
internet. For sensitive communication, use the desktop client on a PC you have
more confidence in.

Degraded mode (phone as endpoint): if the network is down and the phone is the
only available device, using it as an endpoint is acceptable when availability
matters more than content confidentiality — for example, coordinating during
an outage where the adversary is infrastructure failure rather than a targeted
attacker.

The protocol makes no assumptions about endpoint trustworthiness. Applications
built on PrivacyMesh should implement their own endpoint security
(hardware-backed keys, ephemeral display, no plaintext on disk) according to
their threat model.

---

## Relay defaults

Mesh relay defaults **on** — the app relays traffic for other mesh nodes by default,
which is what makes the network useful. Tor relay, Tor bridge, rendezvous mailbox,
and internet relay default **off** because they carry meaningfully different risk
profiles and require an explicit decision to enable. All five can be toggled in Settings.

---

## Maximising privacy

Install PrivacyMesh on both phone and PC. Use the PC as the endpoint for sensitive
communication; treat the phone as a relay node only.

Set the routing profile to **MAX_PRIVACY** on the PC. That enforces 3-hop Sphinx
routing through non-AU RF mix nodes and is the strongest protection the engine
offers. **BALANCED** is appropriate when you want privacy without MAX_PRIVACY
latency, or when enough mix nodes are not yet reachable. **INTERNET_DOWN_RELAY**
is for disaster or outage scenarios where availability matters more than privacy —
it relaxes hop requirements so traffic can still move.

Do not use the phone as an endpoint against a nation-state adversary. A compromised
phone leaks decrypted content. The phone's relay function is safe regardless of
compromise: a relay only ever sees Sphinx-wrapped ciphertext it cannot decrypt.

Strongest practical setup: PC running MAX_PRIVACY; phone on the same LAN or via
BLE / Wi-Fi Direct as a relay only; no sensitive input on the phone.

Avoid `BearerType.TOR_AU` hops (AU-jurisdiction Tor exits). The routing engine
already hard-rejects them; be aware of this if you configure advanced routing
tables.

The protocol makes no guarantees about endpoint security. Applications built on
PrivacyMesh should use hardware-backed keys, ephemeral plaintext, and no disk
caching of decrypted content.

---

## When the internet or mobile network goes down

**Same LAN (router still powered, no internet)**

If the router has power, devices on the same Wi-Fi network find each other
automatically via mDNS (the WifiLan bearer). No configuration is needed.
PrivacyMesh nodes on the same network mesh together and can relay traffic between
each other. The router does not need to run PrivacyMesh — it is only a packet
forwarder.

**Phone to PC directly (no router, no internet)**

Wi-Fi Direct: PrivacyMesh uses `WifiP2pManager` on Android to establish a
peer-to-peer Wi-Fi connection between phone and PC. One device becomes a soft AP;
the other connects. No router, no internet, roughly 30–50 m indoors. This is
automatic — no manual pairing beyond both devices running PrivacyMesh.

BLE: shorter range (~10 m) for low-bandwidth relay with no connection setup.
Useful when Wi-Fi Direct is unavailable.

**Extended mesh (neighbourhood / building scale)**

Each PrivacyMesh node relays for others. If a neighbour also runs PrivacyMesh,
your node can relay through theirs and vice versa, extending coverage beyond your
LAN without internet. More nodes in the area means a more resilient mesh.

LoRa (hardware required): longer range (kilometres) at very low bandwidth.
Requires a physical LoRa radio module. Useful when BLE / Wi-Fi range is not
enough. The LoRa bearer is experimental — see [Status and limitations](#status-and-limitations).

**Router as a permanent relay node**

Consumer routers running OpenWrt can run a PrivacyMesh node as a persistent
background process, acting as an always-on relay for the LAN. This is not
supported on stock TP-Link / ASUS firmware. A native (non-JVM) port of the
PrivacyMesh core is required for memory-constrained routers — planned, not yet
available. For now a low-power PC or Raspberry Pi running the desktop app serves
the same purpose.

---

## Running PrivacyMesh on a home router

**What works today (no router software needed)**

An existing TP-Link, ASUS, or other consumer router works as the LAN fabric with
no modification. Devices on the same Wi-Fi network discover each other via mDNS
automatically. The router only forwards packets; it does not need to know about
PrivacyMesh.

**OpenWrt routers (TP-Link Archer series, some ASUS)**

Many TP-Link Archer and ASUS routers support OpenWrt. With OpenWrt flashed, the
router can run a future native PrivacyMesh binary as a persistent relay node.
Check [OpenWrt hardware compatibility](https://openwrt.org/toh/start) before
purchasing. A native port targeting MIPS/ARM is planned; the current JVM desktop
binary is too large for typical router RAM (128–256 MB).

**Recommended alternative today: Raspberry Pi or similar SBC**

A Raspberry Pi 4 (or any low-power ARM Linux SBC) running the PrivacyMesh desktop
app is a permanent always-on relay with no router firmware change. Connect it to
the LAN, run the desktop binary, and it relays for all PrivacyMesh nodes on the
network. Cost is roughly AU$80–120.

**What a router node provides that a phone does not**

- Always on — does not depend on a phone being present or charged
- Stable LAN IP — consistent mDNS anchor for other nodes
- No battery constraint — can run high-bandwidth relay profiles without draining
  a device
- Wired backhaul — if the router has a wired uplink to another router or building,
  that link is available as a bearer

---

## Peer discovery and rendezvous

mDNS discovery is link-local — it does not cross router boundaries. BLE and WiFi Direct discover physically nearby nodes. For nodes on different LANs that are not in radio range, point clients at a rendezvous server.

### Self-host the rendezvous server

The `:rendezvousServer` module is a minimal Ktor JVM HTTP service (`POST/GET /peers`, `GET /health`). Peer records expire after 10 minutes. There is no authentication.

```bash
# from repo root
./gradlew :rendezvousServer:shadowJar
cd rendezvousServer
docker compose up --build -d
```

Or without Docker:

```bash
./gradlew :rendezvousServer:run
# listens on PORT (default 8080)
```

Tag pushes publish `ghcr.io/<org>/privacy-mesh-kmp/rendezvous:<tag>` from `.github/workflows/release.yml`.

### Point clients at it

Set `RoutingProfile.rendezvousUrl` to the server base URL before the daemon starts (null, the default, disables WAN bootstrap):

```kotlin
RoutingProfile.MAX_PRIVACY.rendezvousUrl = "https://rendezvous.example.com"
```

On start the daemon registers `meshId` plus current listen addresses, then every 5 minutes re-registers (TTL refresh) and `GET /peers?exclude=<meshId>`, ingesting results into `MixCapableTracker`. LAN and RF discovery still work with the URL left null.

Users who want to relay for others outside their LAN without rendezvous: run the desktop app on a machine with a public IP or behind port forwarding, share the address manually with peers.
