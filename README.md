# PrivacyMesh

**Private communication that doesn't depend on the internet, mobile networks, or any
infrastructure that can be compelled, surveilled, or backdoored.**

---

## What it does

PrivacyMesh is a messenger that routes your messages through a multi-hop encrypted
network built from whatever transport links are physically available — Bluetooth,
Wi-Fi Direct, local Wi-Fi, LoRa radio, or internet/Tor as a last resort. Each hop
only knows the previous and next node; no single node sees both sender and recipient.

Messages are wrapped in onion-encrypted packets (Sphinx) before they leave your
device. Each relay peels one layer, forwards the remainder, and learns nothing about
the origin or destination of the message beyond its own two neighbours.

---

## The problem it solves

Every existing private messenger — Signal, WhatsApp, even Tor-based tools — relies on
servers or network infrastructure that sits inside a jurisdiction. That infrastructure
can be:

- served a secret court order requiring metadata logging or key handover
- backdoored at the hardware or OS level by the manufacturer's home government
- simply switched off (internet shutdown, mobile network kill-switch)

PrivacyMesh removes that single point of control. There is no server to compel. The
"infrastructure" is the phones and devices of the people using it, communicating over
radio waves and local wireless signals that physically cannot be centrally monitored.

---

## How it differs from Tor

Tor is an excellent tool and PrivacyMesh uses it as one optional transport. But Tor
has structural limitations this project is designed to address:

**Tor's exit and relay nodes are mostly internet servers.**
Running a Tor relay requires a publicly routable IP address and meaningful bandwidth.
That concentrates the relay population in datacentres owned by a small number of
hosting providers in a small number of countries. Governments with broad legal reach
(or signals intelligence capability) can, over time, observe a meaningful fraction of
Tor traffic at the entry and exit points even without breaking the cryptography — a
technique called traffic correlation.

**PrivacyMesh uses modalities that cannot be centrally controlled.**

| Transport | Practical range | Why it's hard to surveil centrally |
|---|---|---|
| BLE (Bluetooth Low Energy) | ~10–50 m | Each hop is a personal device; there is no BLE backbone to tap |
| Wi-Fi Direct | ~100–200 m | Peer-to-peer; no access point in the path |
| Wi-Fi LAN | Local network | Inside a home/office; ISP sees encrypted blobs, not content |
| LoRa radio | 1–15 km | Licence-free sub-GHz band; no telco infrastructure involved |
| Tor / internet | Global | Used only when needed, as one hop among several |

A three-hop PrivacyMesh path might traverse BLE → Wi-Fi Direct → LoRa. No government
agency has a tap on your neighbour's Bluetooth stack. The short-range modalities are
physically impossible to centralise in the way that internet backbone links are.

**PrivacyMesh works when the internet and mobile networks are down.**

BLE, Wi-Fi Direct, and LoRa routes require no internet connection and no mobile
signal. As long as a chain of devices exists between sender and recipient, messages
can transit. This is the scenario Tor cannot address at all: a city-wide internet
blackout, a mobile network kill-switch, or a remote location with no coverage.

---

## Routing profiles

| Profile | What it does |
|---|---|
| **Balanced** (default) | Prefers ordinary internet/mobile paths where available. The app stays installed as a silent relay node, strengthening the mesh for others. Falls back to short-range modalities automatically when internet is unavailable. |
| **Max Privacy** | Forces entry and exit hops to use non-internet bearers (BLE, Wi-Fi Direct, LoRa). Internet/Tor may appear in middle hops. Maximises resistance to traffic correlation. |
| **Internet Down Relay** | Activates when internet and mobile are both detected as unavailable. Routes exclusively over local wireless and radio bearers. |
| **SOS** | Emergency beacon burst over all available bearers simultaneously. Encodes GPS and distress payload; does not require the recipient to be online. |

---

## Status and limitations

This is **beta / experimental** software. Do not rely on it as your sole means of
communication in a life-safety situation. Specific limitations:

- LoRa hardware support requires a physical LoRa module; the software layer is
  implemented but device drivers are platform-specific.
- Reticulum network stack integration (used for RF bearers) is experimental.
- Desktop SQLite is not encrypted in Phase 1 — protect the data directory with full
  disk encryption and 0600 permissions.
- A backdoored OS, compromised JVM, or unlocked stolen device can unwrap keys.
  Keystore/PKCS12 raises the bar against filesystem theft; it does not protect against
  a malicious kernel or OEM backdoor.

---

## Build

Requires JDK 21 (Temurin recommended) and Android SDK for the Android target.

```
# Android APK
./gradlew :androidApp:assembleDebug

# Desktop JVM
./gradlew :desktopApp:run

# Core unit tests (25 tests, includes Sphinx round-trip)
./gradlew :core:jvmTest
```

---

## Module structure

```
            +-------------+
            |    core     |  commonMain: Sphinx onion crypto, HKDF, ChaCha20,
            |             |  Curve25519, routing engine, messaging, DB interfaces
            |  androidMain|  Android Keystore + Room/SQLCipher
            |    jvmMain  |  PKCS12 + sqlite-jdbc
            +------+------+
                   ^
          +--------+--------+
          |                 |
   +------+------+   +------+------+
   | androidApp  |   | desktopApp  |
   | Hilt+Compose|   | Koin+Compose|
   | BLE/WiFi/FGS|   | TCP LAN/Tor |
   +-------------+   +-------------+
```

Core never depends on androidApp or desktopApp.

---

## Platform support

| Platform | Min version | Bearers | SOS | Key storage | Database |
|---|---|---|---|---|---|
| Android | API 26+ | BLE, Wi-Fi Direct, Wi-Fi LAN, Tor | Yes | Android Keystore AES-256-GCM | Room + SQLCipher 4.5.4 |
| Linux JVM | JDK 17+ | TCP/UDP LAN, Tor | No | PKCS12 `~/.config/privacymesh/` | sqlite-jdbc (0600) |
| macOS JVM | JDK 17+ | same as Linux | No | same PKCS12 | same |
| Windows JVM | JDK 17+ | same as Linux | No | PKCS12 (no POSIX perms) | sqlite-jdbc |

---

## Relay defaults

Mesh relay, Tor relay/bridge, mailbox, and internet relay all default **off**.
The app never relays traffic on your behalf without explicit opt-in.
