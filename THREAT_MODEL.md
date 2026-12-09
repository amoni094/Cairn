# Threat Model

Cairn is **beta / experimental**. Do not rely on it as your sole means of communication in a life-safety situation.

## 1. Overview

Cairn is a serverless privacy-preserving transport protocol (Kotlin Multiplatform + a parallel Swift iOS stack). It is not a messaging application. It is a protocol and transport layer, analogous to a VPN, that applications can use as a network backend.

There is no central Cairn infrastructure to compel. Devices communicate over Bluetooth Low Energy, Wi-Fi Direct, local Wi-Fi, LoRa radio (USB-serial AT and Linux SPI/SX1276), and Tor.

**What it protects (Max Privacy only, at the mix layer):**

- Packet *content* of Sphinx-wrapped mix traffic from intermediate hops (each hop peels one layer).
- *Who-to-whom association* at the mix layer: no single non-colluding mix hop can see both sender and recipient. This claim holds only with ≥3 distinct hops. On KMP it also requires the 20-node RF floor to have gated the send. Colluding first and last hops, or a user-configured `hopCount=1` path, break this property (see T-I6).
- Cross-epoch linking of on-wire announce public keys via epoch-blinded Curve25519 identities (the public key rotates every epoch).

**What it explicitly does not protect:**

- Decrypted content on a compromised endpoint. Sphinx routing hides who is communicating with whom at the mix layer (Max Privacy only). It does not protect decrypted content on a compromised endpoint. Applications built on Cairn should implement their own endpoint security (hardware-backed keys, ephemeral plaintext, no disk caching).
- Application-layer authentication, integrity, or confidentiality of the apps whose traffic is tunneled.
- Association or mix unlinkability on **Balanced** or **Internet-down relay**: Sphinx is **not** used on those profiles. `RoutingProfile.usesSphinx` is true only for `MAX_PRIVACY`. On Android, non-Sphinx TUN frames captured by the VpnService are dropped (not meshed or leaked). On desktop, non-Sphinx TUN frames are sent as unwrapped `MeshTunnelFrame` only on non-MAX_PRIVACY profiles (intentional; sealed-LXMF applies to the messaging path, not to VPN-captured traffic). On iOS, the same intentional profile-conditional behaviour applies on the send side; the inbound path lacks Sphinx verification (open gap, see §9).
- Reachability metadata on **Internet-down relay**: the relay sees mesh ID and destination host:port. Reachability tool, not an anonymity tool.
- The fact that you use the app on **Balanced**: sealed LXMF content; ISP can still see that you use the app.
- Peer-record authenticity at a rendezvous server: no end-to-end authentication of peer records. Self-host it; do not treat a public instance as trusted.
- LoRa radio paths: `BearerType.LORA` with USB-serial AT command driver (RYLR998) on Android via USB OTG; USB-serial or SPI (SX1276/SX1278) on desktop Linux. Fragments Sphinx WIRE_LEN 448 B into 100-byte binary (200 hex char) on-air chunks. RAK811 AT dialect not yet implemented.

## 2. Assets

| Asset | Why it matters |
|---|---|
| **User identity** | Long-term node identity and epoch-blinded Curve25519 announce keys. Linking these across time or bearers deanonymizes a user. |
| **Traffic content** | Inner Sphinx blobs (448 bytes) and, after peel/exit, tunneled application bytes. Compromise of inner plaintext is total content failure for that flow. |
| **Traffic metadata** | Who talks to whom, when, over which bearer, at what rate. Mix-layer Sphinx plus Loopix-style dummy partner traffic exist to reduce this; they do not eliminate local RF observation of *participation*. |
| **Endpoint state** | SQLCipher database, OS-keychain (or fallback) master key, VPN/TUN session table, mix replay cache, routing-profile choice, rendezvous tokens. Endpoint state is outside Sphinx’s protection. |

## 3. Trust boundaries

Each platform adapter is a trust boundary: code on one side of the OS VPN/TUN API sees cleartext IP packets; code on the other side sees mesh frames.

| Boundary | Cleartext side | Mesh side | Notes |
|---|---|---|---|
| **Android `VpnService`** | Apps’ IPv4 traffic captured by the system VPN | BLE, Wi-Fi Direct, Wi-Fi LAN (NSD), Tor (SOCKS 9050 then 9150) | Full-tunnel; Max Privacy wraps in Sphinx. Balanced and Internet-down relay **drop** captured TUN frames rather than mesh or leak them. DNS is NXDOMAIN to an in-tunnel stub — not resolved on mesh or leaked to the system resolver. |
| **Linux/macOS TUN** | Host stack via TUN interface `cairn0`; SOCKS5 on `127.0.0.1:1080` without root | Desktop TCP LAN bearer, Tor | TUN creation needs privilege (Linux setuid helper / macOS prompt). SOCKS5 is per-application coverage without root. |
| **Windows Wintun** | Host stack via Wintun adapter when run as Administrator; SOCKS5 without admin | Desktop TCP LAN bearer, Tor | Release installers bundle Wintun. Source builds need `wintun.dll` in the app directory, on PATH, or at `desktopApp/src/main/resources/win32-x86-64/wintun.dll`. |
| **iOS `NEPacketTunnelProvider`** | Device VPN traffic on a physical device | BLE, Wi-Fi LAN (UDP multicast + unicast), local Tor SOCKS | Native Swift, not a KMP target. No Wi-Fi Direct, no HTTP rendezvous. Tunnel does not run in Simulator. |
| **Rendezvous server** | HTTP `POST /peers` / authenticated `GET /peers` | Peer records and tokens, 10-minute TTL (`PeerStore.TTL_MS`) | Optional, self-hostable Ktor service. Untrusted infrastructure: no end-to-end authentication of peer records. iOS does not call it yet. LAN and RF discovery work without it. |

Desktop LAN: mDNS discovery is active; `TcpBearerManager` defaults to `lanSendEnabled=false` (loopback-only send). LAN send is gated behind a flag requiring a full mutual-auth handshake; mDNS peer admission validates the sessionNonce beacon before admitting an IP to the peer map.

## 4. Threat actors

| Actor | Position | Goal |
|---|---|---|
| **Passive global observer** | Can watch some WAN/Tor/ISP vantage points; **cannot** observe all RF links simultaneously at scale (see Assumptions) | Traffic analysis, app fingerprinting, rendezvous enumeration |
| **Active local attacker** | RF/LAN proximity (BLE, Wi-Fi Direct, mDNS/NSD, local TCP) | Sniff, inject, MITM, enumerate mesh participants, DoS nearby nodes |
| **Compromised relay node** | Honest-but-curious or malicious mix/relay in a path | Learn next hop (Sphinx allows this by design); on non-mix profiles, read relay-visible metadata |
| **Compromised rendezvous server** | Operator or compelled host of `POST`/`GET /peers` | Log registrations, serve poisoned peer records, enumerate clients |
| **OS/firmware adversary** | Compelled or backdoored OS, baseband, or VPN stack | Read TUN/VPN plaintext, keychain, or radio state below the app |
| **Endpoint compromise** | Malware or physical access on the device running Cairn | Read decrypted content, identity keys, DB, and live traffic — **out of scope for Sphinx** |

## 5. Threat enumeration (STRIDE)

| ID | Threat | Component | Mitigation | Residual risk |
|---|---|---|---|---|
| T-S1 | Spoof mix/peer identity on the wire | Announce / identity | Epoch-blinded Curve25519; on-wire public key rotates every epoch | Observer who sees a live epoch key can still impersonate that node *within the epoch* if they obtain the corresponding private key |
| T-S2 | Spoof rendezvous peer records | Rendezvous `POST`/`GET /peers` | `GET /peers` requires a bearer token from `POST /peers`; 10-minute TTL | No end-to-end authentication of peer records; a malicious or compelled server can still feed false peers to token holders |
| T-T1 | Tamper with Sphinx packet in transit | Sphinx v2 mix | HMAC-SHA-256 truncated tags; replay cache | ChaCha20 is used as a SPRP (XOR mode), **not** ChaCha20-Poly1305 AEAD — a known mix-layer design choice; truncated HMAC is not full AEAD |
| T-T2 | Tamper with sealed LXMF / CONNECT on non-mix profiles | Balanced / Internet-down relay | Sealed LXMF on Balanced; no Sphinx wrap | Mix layer off; relays and path observers see more than on Max Privacy |
| T-R1 | Deny sending / replay old mix packets | Sphinx v2 | Replay cache | Cache exhaustion / flood can force drops (see §6) |
| T-I1 | Disclose who-to-whom at a mix hop | Sphinx 3-hop (Max Privacy) | Each hop peels one layer; learns only the next hop | First hop still sees the sender on the bearer (MAC / BLE address / TCP source); last hop sees the exit destination |
| T-I6 | Disclose who-to-whom via colluding first+last hops or hopCount=1 | Sphinx path (Max Privacy) | None — Sphinx does not protect against colluding entry/exit | A user-configured `hopCount=1` path makes the single hop both entry and exit; colluding first and last hops recover the same association. The who-to-whom claim applies only against a single non-colluding hop with ≥3 distinct nodes |
| T-I2 | Disclose that the user runs Cairn | Balanced; bearers; ISP | None on Balanced by design | ISP can still see that you use the app |
| T-I3 | Disclose mesh ID and dest host:port | Internet-down relay | None — profile is a reachability tool | Relay sees mesh ID and destination host:port |
| T-I4a | Disclose desktop DB / identity at rest | Desktop SQLCipher + keychain | SQLCipher; 32-byte key in macOS Keychain / libsecret / Credential Manager | File fallback (`0600 master.key` under `~/.config/cairn/`) only when `CAIRN_ALLOW_FILE_MASTER=1`; any same-uid process can read it; KeyManager deletes it after a successful keychain store |
| T-I4b | Disclose Android DB / identity at rest | Android Keystore-wrapped blobs | Identity and mix blobs wrapped by Android Keystore (`AES/GCM/NoPadding`); app-private storage | Keystore compromise or backup extraction exposes blobs |
| T-I4c | Disclose iOS DB / identity seed at rest | iOS Keychain | Identity seed in iOS Keychain | iOS backup exclusion required; Keychain access control must be set to `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` or stricter |
| T-I5 | Enumerate LAN peers | Wi-Fi LAN mDNS/NSD | Optional; LAN discovery is local | Any LAN observer can enumerate advertised nodes |
| T-D1 | Mix flood / CPU DoS on peel | Sphinx mix nodes | Replay cache; mix set floor 20 on Max Privacy | Flood still consumes X25519 peel work; see §6 |
| T-D2 | Tor unavailable for WAN | Max Privacy WAN | WAN send fail-closes if Tor is down | Availability loss; no clear-internet fallback for that WAN destination |
| T-I7 | Inject packets into iOS VPN via unauthenticated inbound frame | iOS `MeshDaemon.handleInbound()` | KMP `InboundPacketHandler` drops non-Sphinx/non-announce frames | iOS accepts `MeshTunnelFrame` magic `0xC0DE` and writes IPv4 into `NEPacketTunnelProvider` without Sphinx verification; a local RF/LAN attacker can inject packets into the device VPN. KMP is fail-closed; iOS is not (open gap). |
| T-I8 | Target or enumerate nodes via self-asserted jurisdiction field | Announce packet jurisdiction field | `PathSelector` rejects AU (self-asserted) and, on Max Privacy, null/blank jurisdiction | Jurisdiction is unauthenticated announce metadata; claiming a different ISO code or sending blank (iOS) bypasses the gate. A local observer or mix directory can use the field for targeting. |
| T-E2 | Abuse local SOCKS5 | Desktop `127.0.0.1:1080` | Loopback bind | Any local process can send through the mesh via SOCKS5 once the tunnel manager is up |

## 6. Protocol-level threats (Sphinx)

Sphinx v2: Curve25519 (X25519) key agreement, ChaCha20 as a SPRP (XOR — **not** AEAD), HMAC-SHA-256 truncated tags, HKDF domain-separated labels (`sphinx-v2-*`), replay cache. Inner blobs are 448 bytes; outer frames are length-prefixed and padded to 450 / 514 / 578 bytes. Max Privacy uses a 3-hop mix. Mix set floor is 20 distinct mix nodes (RF peers only).

| Threat | What happens | Mitigation in Cairn | Residual risk |
|---|---|---|---|
| **Replay** | An observer re-injects a captured outer frame so a hop peels twice or a payload is delivered twice | Replay cache | A full cache, crash, or key-lifetime mismatch can accept a replay or drop honest packets |
| **Mix flood / DoS** | Attacker sends unique Sphinx frames to force X25519 + ChaCha20 work | Replay cache: DH is computed first, replay tag derived, then `seen` check; if unseen, processHop (ChaCha20/HMAC) runs and checkAndRemember follows | DH cost paid on every frame before the replay filter can act; peel cost (ChaCha20/HMAC) paid only on first-seen frames |
| **Sybil on mix set** | Attacker floods MIX_CAPABLE RF announces so PathSelector picks attacker hops | Mix floor 20 distinct RF mix nodes; RF-only mix paths | 20 is a floor, not a proof of honest majority. A local RF-rich adversary can still occupy many slots |
| **Timing correlation** | Observer matches send and receive times | Loopix-style dummy partner traffic at the LXMF layer; cover traffic mean **2 s** (Max Privacy). Mix relays always emit at 2 s regardless of UI profile | Cover is statistical. A local RF observer still sees that a device is transmitting. Non-relay clients on Balanced (5 s) or Internet-down relay (10 s) are fingerprintable by inter-emit interval. Loop-to-self probes (every ~60 s, additive to cover slots) are not fully folded into cover and represent a secondary timing channel. |
| **Anonymity-set collapse** | Fewer than 20 distinct mix nodes, or the same small set used every path | Mix set floor 20; fail to select rather than mix through a tiny set | If the local RF neighbourhood is small, Max Privacy **does not** become “anonymous with 3 hops”; it waits or fails closed. Padding to 450/514/578 does not enlarge the *node* set |

ChaCha20 as SPRP (XOR mode) is **not** ChaCha20-Poly1305 AEAD. Confidentiality of inner payload against a hop that should not see it depends on the onion SPRP + hop HMAC construction, not on an AEAD nonce/tag pair. This is a known mix-layer design choice.

## 7. Bearer-specific threats

| Bearer | Range / impl | Threat | Residual |
|---|---|---|---|
| **BLE** | ~10–50 m; Android `BleBearerManager`; iOS `BleBearer.swift`; not on desktop | Passive sniffing of advertisements and GATT; local confirmation that a device runs Cairn | Encryption of payload does not hide RF participation. Desktop has no BLE path |
| **Wi-Fi Direct** | ~100–200 m; Android only | Group-owner / P2P MITM, peer impersonation, traffic observation on the P2P LAN | iOS has no Wi-Fi Direct. Trust is proximity, not authenticated pairing described here |
| **Wi-Fi LAN (mDNS / NSD)** | Local network; Android NSD; iOS UDP multicast + unicast; desktop TCP LAN | mDNS/NSD enumeration of `_`service names and peer addresses | Desktop data plane currently **loopback-only** — discovered peers are not reachable yet, which limits LAN data-plane attack surface and also limits LAN usefulness |
| **Tor** | Global; probe local SOCKS **9050 then 9150** (never this app’s inbound `:1080`) | Bridge/guard blocking; local Tor down | Max Privacy: WAN send **fail-closes** if Tor is down. Balanced: Tor allowed (fail-over order Tor → internet → Wi-Fi LAN → BLE → Wi-Fi Direct). Internet-down relay: Tor **off** |
| LoRa | 1–15 km | USB-serial AT (RYLR998/RAK811) on Android; USB-serial or SPI (SX1276/SX1278) on desktop Linux | `BearerType.LORA`. Sphinx frames fragmented to 220-byte on-air chunks. LoRa-only paths score best on compellability (0.1). |

## 8. Routing profile threat matrix

| | **Max Privacy** (default on Android and desktop) | **Balanced** (iOS UI default) | **Internet-down relay** |
|---|---|---|---|
| **Mix / Sphinx** | On: 3-hop Sphinx, RF mix peers only, mix floor 20 | **Off** (`usesSphinx = false`) | **Off** |
| **Tor** | Allowed; WAN fail-closes if Tor is down | Allowed | **Off** |
| **Cover mean** | 2 s | 5 s | 10 s |
| **Dummy partner credits** | Loopix-style dummy partner traffic (LXMF-layer decoys) | Cover mean 5 s | Does **not** accumulate dummy credits |
| **Protects content from intermediate mix hops** | Yes, via Sphinx peel | Sealed LXMF only — not a 3-hop mix | No mix wrap |
| **Protects who-to-whom at mix layer** | Yes (no single hop sees both ends) | **No** | **No** |
| **Hides app use from ISP** | Tor for WAN when up; fail-closed if not | **No** — ISP can still see that you use the app | **No** — not an anonymity tool |
| **Relay sees** | Next Sphinx hop only | Sealed LXMF / relay role if mesh-relay enabled | **Mesh ID and destination host:port** |
| **Does not protect** | Compromised endpoint; first-hop bearer identity; mix-set &lt; 20; local RF “this device transmits” | Mix unlinkability; ISP app fingerprint | Anonymity of any kind; this profile is user-selected — **not** auto-activated when WAN drops |

Balanced fail-over order in `BearerManager.send` is Tor → internet → Wi-Fi LAN → BLE → Wi-Fi Direct (**not** RF-first). Max Privacy still requires RF mix peers for Sphinx paths and will not fall back to clear internet if Tor is down for a WAN destination.

## 9. Out of scope

- **Endpoint compromise.** Sphinx does not protect decrypted content on a compromised endpoint.
- **Application-layer security.** Hardware-backed keys, ephemeral plaintext, and no disk caching are the responsibility of applications built on Cairn, not of `:core` / `:tunnelCore`.
- **LoRa.** Shipped: USB-serial AT (RYLR998) on Android via USB OTG; USB-serial or Linux SPI (SX1276/SX1278) on desktop. Sphinx WIRE_LEN 448 B fragmented to 100-byte binary (200 hex char) on-air chunks with sequence-numbered reassembly and 10 s timeout. RAK811 AT dialect not yet implemented.
- **iOS HTTP rendezvous and Wi-Fi Direct.** Not implemented.
- **Desktop LAN data plane to discovered peers.** `TcpBearerManager` defaults to `lanSendEnabled=false` (loopback-only). The flag infrastructure exists; enabling it requires a working mutual-auth handshake between peers before the session token is exchanged. mDNS peer admission now validates the sessionNonce — only nodes that can replay the beacon nonce are added to the peer map. MAX_PRIVACY always routes loopback regardless of this flag.
- **Life-safety sole comms.** Beta / experimental.
- **iOS non-Sphinx TUN egress confidentiality.** iOS inbound-to-TUN path (`handleInbound`) accepts `MeshTunnelFrame` magic `0xC0DE` and writes IPv4 to `NEPacketTunnelProvider` without Sphinx verification. This is an open implementation gap — the intended behaviour matches KMP `InboundPacketHandler`: drop non-Sphinx inbound.

## 10. Assumptions

1. **RF observation is not globally simultaneous at scale.** Physical signals (BLE, Wi-Fi Direct, local Wi-Fi, LoRa) cannot be centrally monitored at scale. A local or regional RF adversary is in scope; a passive observer of *all* RF links at once is not assumed.
2. **OS keychain is trusted** when available (macOS Keychain, Linux libsecret, Windows Credential Manager). The `0600 master.key` fallback under `~/.config/cairn/` is weaker and is **not** covered by that assumption.
3. **Cover traffic mean intervals are tunable** per routing profile (Max Privacy 2 s, Balanced 5 s, Internet-down relay 10 s). Changing them changes the timing-analysis vs battery/bandwidth tradeoff; it does not create a new anonymity proof.
4. **Rendezvous is self-hosted and untrusted.** Peer records expire after 10 minutes. There is no end-to-end authentication of peer records.
5. **Tor, when used, is a local SOCKS** on 9050 then 9150, not Cairn’s inbound `:1080`.
6. **The OS VPN/TUN permission boundary holds** against other unsandboxed apps, but not against an OS/firmware adversary.
