/// Huami auth handshake on endpoint 0x0082 (unencrypted), see plan.md.
/// 1. send `hello`  2. feed the device challenge to `respond`, send the reply  3. `checkResult` on the final message.
public struct Auth: Sendable {
    public static let endpoint: UInt16 = 0x0082

    public struct Session: Equatable, Sendable {
        /// Goes into ChunkEncoder/ChunkDecoder `sessionKey`.
        public let key: [UInt8]
        /// Goes into ChunkEncoder `sequence`.
        public let sequence: UInt32
    }

    public let authKey: [UInt8]
    let keys: ECDH.KeyPair

    /// `authKeyHex`: 32 hex characters, optionally prefixed with 0x.
    public init(authKeyHex: String, keys: ECDH.KeyPair = ECDH.generateKeyPair()) throws {
        var hex = authKeyHex.filter { !$0.isWhitespace }
        if hex.lowercased().hasPrefix("0x") { hex.removeFirst(2) }
        let chars = Array(hex)
        guard chars.count == 32, chars.allSatisfy(\.isHexDigit) else { throw ProtocolError.invalidAuthKey }
        try self.init(authKey: stride(from: 0, to: 32, by: 2).map { UInt8(String(chars[$0...$0 + 1]), radix: 16)! }, keys: keys)
    }

    /// `authKey`: the 16 raw key bytes.
    public init(authKey: [UInt8], keys: ECDH.KeyPair = ECDH.generateKeyPair()) throws {
        guard authKey.count == 16 else { throw ProtocolError.invalidAuthKey }
        self.authKey = authKey
        self.keys = keys
    }

    public var hello: [UInt8] { [0x04, 0x02, 0x00, 0x02] + keys.publicKey }

    /// Takes `[0x10, 0x04, 0x01] + random16 + devicePub48`.
    public func respond(to challenge: [UInt8]) throws -> (reply: [UInt8], session: Session) {
        guard challenge.count >= 3, challenge[0] == 0x10, challenge[1] == 0x04 else { throw ProtocolError.malformed }
        guard challenge[2] == 0x01 else { throw ProtocolError.authFailed(status: challenge[2]) }
        guard challenge.count >= 67 else { throw ProtocolError.malformed }
        let random = Array(challenge[3..<19])
        guard let shared = ECDH.sharedSecret(privateKey: keys.privateKey, peerPublicKey: Array(challenge[19..<67])) else {
            throw ProtocolError.invalidPeerKey
        }
        let session = Session(key: zip(shared[8..<24], authKey).map { $0 ^ $1 },
                              sequence: shared.readLE(UInt32.self, at: 0))
        let reply = [0x05] + (try AESECB.encrypt(random, key: authKey)) + (try AESECB.encrypt(random, key: session.key))
        return (reply, session)
    }

    /// Takes `[0x10, 0x05, status]`; throws unless status is 0x01.
    public static func checkResult(_ message: [UInt8]) throws {
        guard message.count >= 3, message[0] == 0x10, message[1] == 0x05 else { throw ProtocolError.malformed }
        switch message[2] {
        case 0x01: return
        case 0x25: throw ProtocolError.wrongAuthKey
        case let status: throw ProtocolError.authFailed(status: status)
        }
    }
}

/// Services list on endpoint 0x0000 (unencrypted): tells which endpoints need encryption.
public enum Services {
    public static let endpoint: UInt16 = 0x0000
    public static let request: [UInt8] = [0x03]

    /// Parses `[0x04, n:u16le, n x (endpoint:u16le, encrypted:u8)]` into endpoint -> encrypted.
    public static func parse(_ p: [UInt8]) throws -> [UInt16: Bool] {
        guard p.count >= 3, p[0] == 0x04 else { throw ProtocolError.malformed }
        let n = Int(p.readLE(UInt16.self, at: 1))
        guard p.count >= 3 + n * 3 else { throw ProtocolError.malformed }
        return Dictionary((0..<n).map { (p.readLE(UInt16.self, at: 3 + $0 * 3), p[5 + $0 * 3] != 0) },
                          uniquingKeysWith: { $1 })
    }
}
