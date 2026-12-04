# Privacy Mesh (Kotlin Multiplatform)

End-to-end encrypted mesh messenger. Shared protocol/crypto lives in `:core`.
Android UI/services live in `:androidApp`. Desktop JVM UI lives in `:desktopApp`.

## Module graph

```
            +-------------+
            |    core     |  commonMain (crypto, sphinx, lxmf, routing)
            |  androidMain|  Keystore + Room/SQLCipher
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

## Platform support

| Platform | Requirement | Bearers | SOS | Identity store | Database |
| --- | --- | --- | --- | --- | --- |
| Android | API 26+ | BLE, Wi-Fi Direct, Wi-Fi LAN, Tor stub | Yes | Android Keystore AES-256-GCM | Room + SQLCipher 4.5.4 |
| Linux JVM | JDK 17+ | TCP/UDP LAN :4242, Tor control port | No | PKCS12 `~/.config/privacymesh/keystore.p12` mode 0600 | sqlite-jdbc (plaintext file, 0600) |
| macOS JVM | JDK 17+ | same as Linux | No | same PKCS12 | same |
| Windows JVM | JDK 17+ | same as Linux | No | PKCS12 (no POSIX 0600) | sqlite-jdbc |

## Build

Android:

```
./gradlew :androidApp:assembleDebug
```

Desktop:

```
./gradlew :desktopApp:run
```

Shared tests:

```
./gradlew :core:jvmTest
```

## Platform differences

- SOS (000 dialer, emergency beacon burst) is Android-only.
- BLE and Wi-Fi Direct exist only in androidApp.
- Desktop uses TCP LAN (port 4242) plus optional Tor control port 9051.
- Android wraps identity seed in Keystore; desktop uses a PKCS12 file whose
  password is a 32-byte `master.key` (OS keychain is Phase 2).
- Desktop SQLite is **not** SQLCipher in Phase 1 — `PRAGMA key` is issued but
  ignored by `sqlite-jdbc`. Protect the file with 0600 and disk encryption.

## Threat-model caveat

A backdoored OS, compromised JVM, or unlocked stolen device can unwrap keys.
Keystore/PKCS12 raises the bar against casual filesystem theft; it is not
protection against a malicious kernel, OEM backdoor, or debugger on a
running process. Do not log mesh IDs, keys, or plaintext.

## Contribution roles

Mesh relay, Tor relay/bridge, mailbox, and internet relay default **OFF**.
