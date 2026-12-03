// shortcut: CommonCrypto ties this package to Apple platforms; swap in a pure-Swift AES if Linux CI is ever needed.
import CommonCrypto

/// AES-128-ECB without padding; input must be a multiple of 16 bytes.
enum AESECB {
    static func encrypt(_ data: [UInt8], key: [UInt8]) throws -> [UInt8] { try crypt(CCOperation(kCCEncrypt), data, key) }
    static func decrypt(_ data: [UInt8], key: [UInt8]) throws -> [UInt8] { try crypt(CCOperation(kCCDecrypt), data, key) }

    private static func crypt(_ op: CCOperation, _ data: [UInt8], _ key: [UInt8]) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: data.count)
        var moved = 0
        let status = CCCrypt(op, CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
                             key, key.count, nil, data, data.count, &out, data.count, &moved)
        guard status == kCCSuccess, key.count == 16 else { throw ProtocolError.crypto(status: status) }
        return out
    }
}
