# Cairn security design

Cairn is a serverless privacy transport: a KMP (plus iOS Swift) mesh that wraps application traffic in Sphinx v2 onions and carries them over RF and optional WAN bearers. This document states what the protocol is designed to provide, what it does not provide, and where the construction is still an open cryptographic or operational question. It is not a guarantee of anonymity, confidentiality, or availability.

Related code: `core/.../crypto/SphinxLayer.kt`, `RoutingProfile.kt`, `ReplayCache.kt`, `KeyManager`, `DummyPartnerEmitter`, `:rendezvousServer`.

---

## 1. Design goals

In priority order. A lower goal must not be satisfied by weakening a higher one.

1. **Anonymity at the mix layer (Max Privacy only).** A 3-hop Sphinx mix among RF nodes is the only profile that aims to hide who communicates with whom from any single mix hop. No hop should learn both sender and recipient. Mix-set floor: 20 distinct MIX_CAPABLE RF nodes. This is a mix-layer property, not an application-layer or ISP-layer property.

2. **Transport-layer confidentiality (all profiles).** Traffic that Cairn actually captures and sends must leave the device as ciphertext Cairn is responsible for — Sphinx onions on Max Privacy, sealed LXMF / session material on other profiles. Neighbouring RF peers must not see inner TUN payloads. This is confidentiality of the transport, not of a compromised endpoint.

3. **Availability without infrastructure (RF bearers).** BLE, Wi-Fi Direct, LAN multicast, and LoRa (USB-serial AT modules and Linux SPI/SX1276) keep a path alive when WAN and cellular are down. There is no server that can be compelled to switch the mesh off.

4. **Forward secrecy.** Sphinx hop keys are ephemeral X25519 (per-packet alpha). Mix public keys rotate on a ~4 h epoch. Identity announce keys are epoch-blinded so a passive observer cannot link on-wire public keys across epochs. Compromise of a mix private key must not decrypt past onions wrapped to previous mix keys.

5. **Deniability.** Mix nodes forward ciphertext they cannot read. Cover and dummy-partner traffic exist so that “this node sent a Sphinx blob” is not evidence of a real conversation. This is traffic deniability at the mix/RF layer, not cryptographic deniability of application content, and not legal deniability.

---

## 2. Non-goals

- **Application-layer security.** Cairn is a VPN/transport. FLAG_SECURE, hardware-backed app keys, ephemeral display, duress PIN, and content wipe belong in applications on top of Cairn, not in `:core` or `:tunnelCore`.
- **Endpoint security on a compromised device.** A Pegasus-class OS compromise reads decrypted plaintext on that device. A compromised phone remains a useful *relay*: it forwards Sphinx ciphertext it cannot peel beyond its hop. Do not treat the phone as a trusted endpoint for sensitive content.
- **Non-Sphinx VPN/TUN egress.** Mix wrap applies only when `usesSphinx = true` (Max Privacy). Android drops non-Sphinx TUN frames rather than forwarding them. Desktop wraps with `SphinxEgress` on `MAX_PRIVACY` and sends unwrapped `MeshTunnelFrame` only when `usesSphinx = false` — intended Balanced / Internet-down relay behaviour, not a gap. iOS `MeshDaemon.sendFrame` follows the same send-side policy (Sphinx wrap on Max Privacy; unwrapped `MeshTunnelFrame` otherwise). Android and desktop are correct.
- **LoRa.** Shipped as of this release: USB-serial AT command modules (RYLR998) on Android via USB OTG, and USB-serial or Linux SPI (SX1276/SX1278) on desktop. Fragments Sphinx WIRE_LEN 448 B into 100-byte binary chunks (200 hex chars per AT+SEND, well under RYLR998's 240-byte ASCII limit). RAK811 uses a different AT dialect and is not currently supported.
- **iOS unauthenticated inbound-to-TUN.** iOS `MeshDaemon.handleInbound()` accepts `MeshTunnelFrame` magic `0xC0DE` and writes IPv4 into `NEPacketTunnelProvider` without Sphinx verification. KMP `InboundPacketHandler` is fail-closed (drops non-Sphinx/non-announce). The intended policy for iOS is the same as KMP: drop non-Sphinx inbound. Until fixed this is an open gap.
- **Anonymity on Balanced or Internet-down relay.** Those profiles set `usesSphinx = false`. Balanced: the ISP can see that you use the app. Internet-down relay: the INTERNET_CAPABLE relay sees mesh ID and destination host:port. They are reachability / content-seal profiles, not mix anonymity.

---

## 3. Cryptographic primitives

| Primitive | Algorithm | Purpose | Notes |
|---|---|---|---|
| Hop DH | X25519 (Curve25519) | Per-hop shared secret from packet `alpha` and mix private key | Low-order `alpha` and identity/low-order shared secrets are rejected. Mix public keys are clamped X25519. |
| Mix SPRP | ChaCha20 (RFC 7539) XOR | Length-preserving re-encryption of `beta` and inner payload | **Not** ChaCha20-Poly1305 AEAD. Mix nodes must permute the onion without recovering inner plaintext. See §4. |
| Hop MAC (gamma) | HMAC-SHA-256, truncated to 16 bytes | Authenticates `(alpha \|\| beta)` at this hop | 128-bit truncation. Open question: see §11. |
| Payload EtM | HMAC-SHA-256, truncated to 16 bytes | Detects payload bitflips before forward | Carried in each hop’s beta as `nextPayloadTag`. No all-zero skip. |
| KDF | HKDF-SHA-256 | Domain-separated hop keys | Labels: `sphinx-v2-enc`, `sphinx-v2-mac`, `sphinx-v2-payload`, `sphinx-v2-payload-mac`, `sphinx-v2-blind`, `sphinx-v2-nonce`, `sphinx-v2-replay`. Nonce is KDF(`s_i`, `sphinx-v2-nonce`), never a sender counter. |
| Replay tag | HKDF-SHA-256 (`sphinx-v2-replay`, 32 bytes) | Bind peel to this hop’s DH | Stored in SQLCipher-backed `ReplayCache`. |
| Announce identity | Epoch-blinded Ed25519 / Curve25519 | Unlinkable daily routing id | On-wire public key rotates per UTC-day epoch. Long-term `signPk` is not on the v3 wire. |
| Mix key | X25519, rotated ~4 h | Sphinx mix public in announces | Replay cache wiped on rotation. |
| Inner app seal (non-mix / LXMF) | X25519 + AEAD (LXMF v2) | Content seal when Sphinx is off or inside the onion | Independent of the mix SPRP. |
| DB at rest | SQLCipher v4 | Encrypt local DB including replay tags | 32-byte raw key (`PRAGMA key = x'<hex>'`); PBKDF2 skipped because the key is already high-entropy. |
| DB key storage | OS keychain | Hold master / wrap key | macOS Keychain, Linux libsecret, Windows Credential Manager; Android Keystore wrap. Fallback: `0600 master.key` under `~/.config/cairn/` (see §5, §10). |

---

## 4. Sphinx v2 protocol design

### Envelope

Fixed inner blob **448 bytes** (`WIRE_LEN`):

```
alpha (32)  ||  beta (196)  ||  gamma (16)  ||  payload (204)
```

- `alpha`: ephemeral X25519 public (group element).
- `beta`: `BLOCK_LEN * (HOPS + 1)` with `HOPS = 3`, `BLOCK_LEN = 49` = dest(16) + next-gamma(16) + delay bucket(1) + nextPayloadTag(16). No `hopsFromExit` / position field.
- `gamma`: 16-byte truncated HMAC over `(alpha || beta)`.
- `payload`: 188-byte inner ciphertext + 16-byte payload MAC (`INNER_LEN = 188`, `PAYLOAD_TAG_LEN = 16`).

Outer bearer frames are length-prefixed and padded to one of **450 / 514 / 578** bytes (`2 + 448 + {0, 64, 128}`). Padding is random; it hides Sphinx vs slightly larger blobs from a size oracle, not from a classifier that already knows Cairn’s three sizes.

### SPRP rationale (ChaCha20 XOR, not AEAD)

Classic Sphinx requires a *length-preserving* permutation of the remaining onion at each hop. The mix:

1. Computes `s_i = X25519(mix_priv, alpha)`.
2. Checks `gamma`.
3. XORs ChaCha20 keystream over `beta` and the inner payload.
4. Blinds `alpha` for the next hop.
5. Shifts `beta` left by one hop block and fills the tail from the same PRG.

The mix must **re-encrypt without decrypting content**. An AEAD (ChaCha20-Poly1305, AES-GCM) binds a tag to a single key and nonce. After a hop peels, the next hop’s key is different; there is no honest way to “re-seal” the same ciphertext under the next hop’s key without either (a) holding the inner plaintext, or (b) inventing a non-standard AEAD that is no longer AEAD. XOR-SPRP keeps the packet a fixed 448 bytes and lets every hop apply a local permutation. Integrity is *not* provided by ChaCha20; it is provided by truncated HMAC on the header (`gamma`) and on the payload (`nextPayloadTag`).

ChaCha20-as-SPRP is a modelling assumption, not a theorem. See §11.

### Hop processing

The caller contract around `processHop` is: (1) derive DH replay tag from `alpha` only → (2) `ReplayCache.seen` check → drop if seen → (3) `processHop` (verifies gamma, runs ChaCha20/HMAC) → (4) `checkAndRemember` → drop on race or full cache. `processHop` itself does not touch the cache; that is the caller's responsibility. DH cost is paid on every inbound frame before the replay filter can act; ChaCha20/HMAC peel cost is paid only on frames that pass the seen-check.

`processHop(nodePrivate, packet)`:

1. Reject low-order `alpha`.
2. DH; reject identity / low-order shared secret.
3. Derive hop keys via HKDF `sphinx-v2-*`.
4. Verify `gamma` (constant-time). Mismatch → drop.
5. XOR-decrypt `beta`; read dest hash, next gamma, delay bucket, next payload tag.
6. Verify payload MAC over the inner ciphertext. Mismatch → drop (no zero-tag bypass).
7. XOR payload for the next hop; write the next tag at the payload tail.
8. Blind `alpha`; reconstruct next `beta` (Danezis shift + PRG tail).
9. Emit replay tag `HKDF(ss, sphinx-v2-replay)`. **Note:** the cache check and store are done by the caller (before and after `processHop`), not inside this function. See caller contract above.
10. Exit vs relay is inferred from dest-MAC match (`isExit`), never from a hop-count field. Exit forwards the **raw peeled inner**, not a re-encoded Sphinx packet. Intermediate hops forward the remaining onion.

Delay: Max Privacy samples a Loopix exponential delay (`loopixMu = 0.2` → mean 5 s) onto 0–255 buckets of 500 ms (cap 30 s). Other profiles use bucket 0.

### Replay prevention

Tags persist in SQLCipher and a Bloom fast path. Membership is across epochs in the store; the mix epoch is recorded with the tag. **Fail-closed at capacity:** `EVICT_THRESHOLD = 400_000`, `MAX_REPLAY_TAGS = 500_000`. The cache does **not** LRU-evict: forgetting a tag re-enables replay of a captured packet. Wipe happens on mix-key or identity rotation (~4 h mix rotation). Until rotation, an attacker who fills the cache with unique valid onions can black-hole inbound mix traffic. Time-windowed tag expiry is not implemented (§11).

---

## 5. Key management

### Epoch-blinded identities

Announce v3 puts an epoch public key on the wire, not the long-term `signPk`. The epoch key is derived from the identity seed for the current UTC day so a passive observer cannot link announces across days without the long-term key. Routing `epochMeshId = SHA-256(epochPk)[0:16]`. TOFU / conversations must key on long-term identity, not the daily mesh id.

### Key rotation

| Key | Lifetime | Effect of rotation |
|---|---|---|
| Mix X25519 | ~4 h (`MIX_ROTATE_MS`) | New mix public in announces; replay cache wiped; in-flight onions to the old mix key fail closed |
| Epoch identity | UTC day | New on-wire `epochPk` / `epochMeshId` |
| Identity seed | Until user rotates | Rotating identity also rotates the mix key; contacts must re-discover |

### OS keychain storage

Desktop: 32-byte master in macOS Keychain / libsecret / Credential Manager (`com.cairn.desktop`). PKCS#12 keystore entries (identity seed, mix key, DB passphrase) are wrapped with that master. Android: wrap key in Android Keystore (`AES/GCM/NoPadding`); identity/mix blobs on app-private storage.

### SQLCipher database key derivation

`KeyManager.databasePassphrase()` returns 32 non-zero random bytes (refuses the all-zero key). JVM applies them as a SQLCipher v4 **raw key** (`PRAGMA key = "x'<hex>'"`), so SQLCipher’s PBKDF2 is skipped on purpose: stretching a 256-bit random key adds delay without adding entropy. Android Room + SQLCipher uses the same 32-byte passphrase.

**Fallback:** if the OS keychain is unavailable, KeyManager refuses an unprotected `master.key` unless `CAIRN_ALLOW_FILE_MASTER=1`. Then a `0600` file `~/.config/cairn/master.key` is used. That file is readable by any process running as the user; it is weaker than the keychain. Prefer enabling the OS secret service.

---

## 6. Bearer security model

Cairn’s confidentiality claim is the **Sphinx (or inner seal) envelope**, not the radio.

| Bearer | Native link confidentiality | What Cairn adds | What Cairn does **not** provide at this layer |
|---|---|---|---|
| BLE | OS GATT link-layer encryption is **not** a Cairn control. Pairing state is untrusted and often absent. | Sphinx envelope (Max Privacy) or inner seal; GATT fragmentation for 448-byte blobs | Cairn does **not** provide or rely on BLE link-layer encryption; pairing is untrusted. Confidentiality is the Sphinx/inner envelope only. BLE advertisements fingerprint participation. |
| Wi-Fi Direct | Group-owner soft-AP; OS PSK if the stack negotiated one | Same envelope | **Wi-Fi Direct link security is not a Cairn guarantee.** A GO or a radio neighbour may see frame sizes/timing. Do not assume WPA on the P2P group equals mix confidentiality. |
| Wi-Fi LAN / mDNS | LAN is a shared broadcast domain | Envelope on the data plane | mDNS/`_privacymesh._tcp` (or equivalent) fingerprints nodes. mDNS peer admission validates the session nonce before adding an IP to the peer map (prevents rogue hosts injecting into send targets). Desktop `TcpBearerManager` defaults to loopback-only send (`lanSendEnabled=false`); LAN send requires a flag and a mutual-auth handshake. MAX_PRIVACY always routes loopback regardless. |
| Tor | Circuit encryption to the guard | SOCKS isolation (`IsolateSOCKSAuth`); Max Privacy fail-closes WAN if Tor is down | Tor does not provide mix anonymity among RF peers. Guard sees that a Tor client exists. |
| Internet TCP | TLS only if the app provided it — Cairn does not | Envelope when wrapping; otherwise do not capture | Clearnet first hop sees IP. Balanced allows this; Max Privacy must not fall back to clear internet. |
| LoRa | USB-serial AT (RYLR998) on Android via USB OTG; USB-serial or SPI (SX1276/SX1278) on desktop Linux | 1–15 km; Sphinx frames fragmented to 100-byte binary (200 hex char) on-air chunks | **Shipped.** RAK811 not yet supported. |

Regardless of bearer, Max Privacy still wraps in Sphinx. A profile that installs a full-tunnel route but broadcasts raw IPv4 over RF is out of spec: wrap or do not capture.

---

## 7. Routing profile security properties

| Profile | Mix hops | Anonymity | Confidentiality | Availability | Notes |
|---|---|---|---|---|---|
| **Max Privacy** | 3 (`usesSphinx = true`) | Mix-layer unlinkability **if** ≥ 20 distinct honest RF mix nodes | Sphinx onion + payload MAC; TUN MTU reduced to fit one inner | RF mesh; Tor allowed for WAN; **fail-closed** if Tor is down for WAN | Cover mean 2 s. Dummy partners on. Default on Android/desktop. Does not claim GPA anonymity below the mix floor, nor first-hop bearer unlinkability. |
| **Balanced** | none (`usesSphinx = false`) | **None at mix layer.** ISP can see you use the app | Sealed LXMF / inner content; not sender–recipient hiding | Tor preferred; clearnet INTERNET_TCP allowed if Tor is down | Cover mean 5 s. Split-tunnel: only traffic sent through the mesh uses the mesh. |
| **Internet-down relay** | none | **None.** Reachability tool | Inner may be sealed; **relay sees mesh ID + destination host:port** | One INTERNET_CAPABLE peer + CONNECT hop; Tor off | Cover mean 10 s. User-selected; **not** auto-enabled when WAN drops. No dummy-partner credits. |

`minMixSetSize`: Max Privacy 20 (enforced by `PathSelector` — queues rather than sends below floor); Balanced 3 and Internet-down relay 5 are defined but `PathSelector` only consults these values on `MAX_PRIVACY`; they do not gate sends on other profiles. Path *count* is not a substitute for distinct node-set size.

---

## 8. Cover traffic design

Loopix-style **slotting**, not an extra Poisson process on top of real traffic:

1. If a real send is queued → emit it (replaces the dummy).
2. Else if a dummy-partner LXMF is ready → emit that.
3. Else emit a Sphinx dummy with `COVER_MAGIC` inner (dropped silently at delivery).

Mean Poisson intervals (`coverIntervalMs`): **2 s** Max Privacy (and mix relays, regardless of UI profile — rate does not leak whether a mix relay is on a Max Privacy or Balanced client), **5 s** Balanced non-relay, **10 s** Internet-down relay non-relay. Battery saver doubles the mean. Non-relay clients on Balanced and Internet-down relay retain their configured interval and are fingerprintable by inter-emit time by a local RF observer. Mix relays always emit at 2 s.

**Loop-to-self probes:** `LoopProbeDispatcher` sends a Sphinx loop packet on its own ~60 s timer, independent of `CoverTrafficEmitter` slotting. These are additive Sphinx volume (inner nonce, not `COVER_MAGIC`/LXMF), acknowledged via a pending-nonce table. They use delay buckets and are indistinguishable from regular onions at hops, but the 60 s periodicity is a secondary timing channel outside the cover rate model. The no-send-rate-bump claim from slot replacement does not cover loop probes.

**Dummy partners:** valid LXMF v2 (`0xA2`) sealed to a throwaway X25519 public, destined at a real announced peer that is not the real recipient. Recipient GCM-fails and drops. Hides the conversation graph at the exit hop. Credits: +3 per real send, cap 24, expire 15 min; not accumulated on Internet-down relay. Intended for Max Privacy.

**What this resists (locally, when the mix set is large enough):**

- A local RF observer using *send-event rate bumps* to distinguish real messages from idle (real traffic replaces a slot).
- An exit mix using *inner type / dest* to map who talks to whom (dummy LXMF looks like real LXMF until GCM fails at the recipient).
- Trivial packet-size distinction among Sphinx blobs (fixed 448 + three outer pads).

**What this does not resist:**

- Global passive adversary with mix set ≪ 20 honest RF nodes.
- First-hop bearer identity (BLE MAC, Wi-Fi MAC, TCP source IP). Sphinx does not blind the transmission’s radio/IP source.
- Long-term classification of Cairn’s three frame sizes, BLE UUIDs, or mDNS names.
- Endpoint compromise, or a mix that is also the user’s first hop and the physical observer.
- Cover at INFO log level (timing oracle); emitters must stay at TRACE.

---

## 9. Rendezvous server trust model

Optional WAN bootstrap (`POST /peers`, authenticated `GET /peers`). LAN/RF discovery does not need it. iOS does not implement HTTP rendezvous yet.

**What it learns:** at registration, the client IP (hopefully RFC1918-filtered) and the mesh id / announce blob it was sent. Tokens last **10 minutes** (`PeerStore.TTL_MS`). Server stamps insert time itself (client `ts` is not the TTL).

**What it cannot learn:** Sphinx-encrypted payload. It is not on the mix path. Mix capability must not be listed here (`isMixCapable = false` for rendezvous entries); this is presence, not a mix directory.

**What it does not do:** **no end-to-end authentication of peer records.** A malicious or compelled server can lie about IPs, enumerate participants who registered, and equivocate per client.

**Threat: Sybil / enumeration.** Anyone who can `POST` can fill the table (10k cap / LRU on some bootstrap paths). Anyone with a bearer token can `GET /peers` (rate-limited) and map who is trying to find WAN peers.

**Mitigation: self-host.** Point `RoutingProfile.rendezvousUrl` at an instance you control. Do not treat a public instance as trusted infrastructure. Max Privacy should use Tor for rendezvous and skip the loop if Tor is down.

---

## 10. Operational security guidance

**Keychain vs fallback key.** Use the OS keychain. `~/.config/cairn/master.key` mode 0600 is an emergency fallback behind `CAIRN_ALLOW_FILE_MASTER=1`. Any malware as your uid reads it. Migrate back to the keychain when it is available (KeyManager deletes the file after a successful keychain store).

**Profile selection.**

- Sensitive traffic, RF neighbours you do not trust: **Max Privacy**, and wait until the mix set is actually ≥ 20 RF nodes. If the UI lets you send below that floor, treat it as a bug, not a mode.
- Convenience on a network you already expose yourself to: **Balanced**. Assume the ISP sees Cairn.
- Disaster / WAN kill-switch, you accept a helper seeing dest host:port: **Internet-down relay**, explicitly selected.

**Rendezvous self-hosting.** Run `:rendezvousServer` on infrastructure you accept being compelled. Filter RFC1918 on both client and server. Do not log per-request peer counts.

**What Internet-down relay does NOT provide.** No mix, no Tor, no sender anonymity, no hide of destination host:port from the relay, no claim against a network observer on the helper’s WAN. It is a reachability tool.

Phone as always-on **relay**, PC as **endpoint** for content you care about, is the intended deployment. Degraded (phone as endpoint) is for availability, not for nation-state endpoint threat.

---

## 11. Known cryptographic limitations and open questions

These are honest gaps, not a roadmap commitment.

**ChaCha20 SPRP domain.** Sphinx’s proof talks about a strong pseudorandom permutation (historically AES in a wide-block / SPRP construction). Cairn uses ChaCha20 keystream XOR as a length-preserving permutation of `beta` and payload. XOR with a PRF is not the same object as an SPRP: it is invertible with the key (intended) but does not permute blocks independently of a stream offset, and multi-user / related-key analysis of this exact Sphinx embedding is not a published proof. Integrity relies on HMAC, not on the stream cipher. Replacing XOR with a true wide-block SPRP would be a wire break.

**HMAC-SHA-256 truncation length.** `gamma` and payload tags are **16 bytes** (128 bits). Targeted forgery of a specific 16-byte HMAC tag requires ~2^128 verification attempts. Collision *among observed tags* drops to ~2^64 (birthday bound on 128-bit values) — these are distinct: birthday does not reduce forgery work, it bounds the probability that two honest tags collide under independent inputs. 128-bit tags are common practice; they remain a truncation. Extending to 32 bytes would grow `BLOCK_LEN` and shrink payload or grow `WIRE_LEN`. Not done.

**Jurisdiction field.** Announce packets carry a self-asserted ISO jurisdiction code. `PathSelector` rejects AU (self-claimed) and, on Max Privacy, null/blank jurisdiction. This is unauthenticated policy, not cryptographic proof of origin. Any node can claim any ISO code or omit the field (iOS sends empty). A local observer or mix directory can use the field for targeting even without validating it.

**Replay cache window.** Capacity fail-closed until the next **~4 h** mix rotation is a replay-vs-DoS tradeoff, not a sliding time window. There is no implemented “tags older than T expire.” Filling 400k unique onions DoSes the mix until rotation. LRU eviction would be worse (enables replay). A correct design is epoch-bound tags with time-windowed expiry *inside* the current mix epoch without forgetting live tags; that is open.

**Anonymity set size floor vs real-world deployments.** The protocol refuses (or should refuse) Max Privacy send below **20 distinct RF mix nodes**. Early meshes, apartments, and disaster pockets will often be smaller. In those deployments Max Privacy does **not** become “somewhat anonymous”; the mix-layer claim simply does not apply. Path-count heuristics (`C(n,3)`) are not an anonymity set. Do not advertise GPA resistance, ISP-level anonymity, or TOLA/APK-channel resistance as properties of this design.

**Also not closed:** first-hop bearer identity; BLE/mDNS/Wi-Fi fingerprints of participation; unauthenticated rendezvous records; ChaCha20 nonce domain if HKDF labels were ever reused (they must not be); software X25519 fallback (disabled unless explicitly allowed — fail closed without libsodium).

Cairn can be a careful mix transport. It cannot make a two-node mesh anonymous, a compromised phone confidential, or a helper relay ignorant of `host:port`.
