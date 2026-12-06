import CryptoKit
import Foundation

/// HKDF-SHA256 (RFC 5869) and HMAC-SHA256 matching Kotlin `HkdfSha256`.
enum HkdfHelper {
    static let hashLen = 32

    /// Extract: PRK = HMAC-SHA256(salt, ikm). Empty salt becomes HashLen zeros.
    static func extract(salt: Data, ikm: Data) -> Data {
        let s = salt.isEmpty ? Data(count: hashLen) : salt
        return hmacSha256(key: s, data: ikm)
    }

    /// Expand OKM of `length` bytes from PRK and info.
    static func expand(prk: Data, info: Data, length: Int) -> Data {
        precondition(length > 0 && length <= 255 * hashLen)
        var out = Data()
        out.reserveCapacity(length)
        var t = Data()
        var counter: UInt8 = 1
        while out.count < length {
            var block = Data()
            block.append(t)
            block.append(info)
            block.append(counter)
            t = hmacSha256(key: prk, data: block)
            out.append(t)
            counter &+= 1
        }
        return out.prefix(length)
    }

    static func derive(ikm: Data, info: Data, length: Int = 32, salt: Data = Data()) -> Data {
        let prk = extract(salt: salt, ikm: ikm)
        return expand(prk: prk, info: info, length: length)
    }

    static func derive(ikm: Data, info: String, length: Int = 32, salt: Data = Data()) -> Data {
        derive(ikm: ikm, info: Data(info.utf8), length: length, salt: salt)
    }

    static func hmacSha256(key: Data, data: Data) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
        return Data(mac)
    }
}
