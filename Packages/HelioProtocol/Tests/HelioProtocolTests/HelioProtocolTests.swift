import Testing
@testable import HelioProtocol

func hex(_ s: String) -> [UInt8] {
    let c = Array(s)
    return stride(from: 0, to: c.count, by: 2).map { UInt8(String(c[$0...$0 + 1]), radix: 16)! }
}

@Test func crcKnownVector() {
    #expect(crc32(Array("123456789".utf8)) == 0xCBF4_3926)
}

@Test func aesFips197Vector() throws {
    let key = hex("000102030405060708090a0b0c0d0e0f")
    let ct = try AESECB.encrypt(hex("00112233445566778899aabbccddeeff"), key: key)
    #expect(ct == hex("69c4e0d86a7b0430d8cdb78070b4c55a"))
    #expect(try AESECB.decrypt(ct, key: key) == hex("00112233445566778899aabbccddeeff"))
    #expect(throws: ProtocolError.self) { try AESECB.encrypt([1, 2, 3], key: key) }
}

@Test func generatorIsOnCurveWithNistOrder() {
    let g: ECDH.Point = (ECDH.baseX, ECDH.baseY)
    #expect(ECDH.onCurve(g))
    let o = ECDH.multiply(g, by: ECDH.order)
    #expect(ECDH.isZero(o.x) && ECDH.isZero(o.y))
}

@Test func ecdhIsSymmetric() throws {
    let a = ECDH.generateKeyPair(), b = ECDH.generateKeyPair()
    let ab = try #require(ECDH.sharedSecret(privateKey: a.privateKey, peerPublicKey: b.publicKey))
    let ba = try #require(ECDH.sharedSecret(privateKey: b.privateKey, peerPublicKey: a.publicKey))
    #expect(ab == ba && ab.count == 48)
    #expect(ECDH.sharedSecret(privateKey: a.privateKey, peerPublicKey: [UInt8](repeating: 1, count: 48)) == nil)
}

@Test func ecdhRejectsSmallPrivateKey() {
    #expect(ECDH.keyPair(privateKey: [1] + [UInt8](repeating: 0, count: 23)) == nil)
}

@Test func chunkRoundTripPlain() throws {
    var enc = ChunkEncoder(), dec = ChunkDecoder()
    let data = (0..<52).map { UInt8($0) }
    let chunks = try enc.encode(data, type: 0x0082, encrypted: false, maxChunk: 20)
    #expect(Array(chunks[0].prefix(11)) == [0x03, 0x01, 0x00, 0x00, 0x00, 52, 0, 0, 0, 0x82, 0x00])
    #expect(chunks.count == 4) // 9 + 15 + 15 + 13
    #expect(chunks.allSatisfy { $0.count <= 20 })
    #expect(chunks[1][1] == 0x00 && chunks[3][1] == 0x06 && chunks[3][4] == 3)
    #expect(enc.handle == 1)

    var out: ChunkDecoder.Message?
    for c in chunks { out = try dec.feed(c) }
    #expect(out == .init(type: 0x0082, payload: data, ack: [0x04, 0x00, 0x00, 0x01, 0x03]))
}

@Test func chunkRoundTripEncrypted() throws {
    let key = (1...16).map { UInt8($0) }
    var enc = ChunkEncoder()
    enc.sessionKey = key
    enc.sequence = 7
    _ = try enc.encode([1], type: 1, encrypted: false, maxChunk: 20) // handle 1 makes the XOR key non-trivial
    let data = [UInt8](repeating: 0xAB, count: 30)
    let chunks = try enc.encode(data, type: 0x004B, encrypted: true, maxChunk: 20)

    #expect(chunks.allSatisfy { $0[1] & 0x08 != 0 && $0[3] == 1 })
    #expect(chunks[0].readLE(UInt32.self, at: 5) == 30)
    #expect(enc.sequence == 8)
    let body = chunks.enumerated().flatMap { $1.dropFirst($0 == 0 ? 11 : 5) }
    var plain = data
    plain.appendLE(UInt32(7))
    plain.appendLE(crc32(plain))
    #expect(try AESECB.decrypt(body, key: key.map { $0 ^ 1 }) == plain + [UInt8](repeating: 0, count: 10))

    var dec = ChunkDecoder()
    dec.sessionKey = key
    var out: ChunkDecoder.Message?
    for c in chunks { out = try dec.feed(c) }
    #expect(out?.payload == data && out?.type == 0x004B)
}

@Test func decoderIgnoresDeviceAcksAndStrays() throws {
    var dec = ChunkDecoder()
    #expect(try dec.feed([0x04, 0x00, 0x00, 0x01, 0x00]) == nil)
    #expect(try dec.feed([0x03, 0x02, 0x00, 0x09, 0x01, 0xFF]) == nil)
}

@Test func authHandshake() throws {
    let auth = try Auth(authKeyHex: " 0x00112233445566778899AABBCCDDEEFF ")
    #expect(auth.authKey == hex("00112233445566778899aabbccddeeff"))
    #expect(Array(auth.hello.prefix(4)) == [0x04, 0x02, 0x00, 0x02] && auth.hello.count == 52)

    let device = ECDH.generateKeyPair()
    let random = [UInt8](repeating: 0x5A, count: 16)
    let (reply, session) = try auth.respond(to: [0x10, 0x04, 0x01] + random + device.publicKey)

    let shared = try #require(ECDH.sharedSecret(privateKey: device.privateKey, peerPublicKey: Array(auth.hello[4...])))
    let deviceKey = zip(shared[8..<24], auth.authKey).map { $0 ^ $1 }
    #expect(session == .init(key: deviceKey, sequence: shared.readLE(UInt32.self, at: 0)))
    #expect(reply == [0x05] + (try AESECB.encrypt(random, key: auth.authKey)) + (try AESECB.encrypt(random, key: deviceKey)))

    try Auth.checkResult([0x10, 0x05, 0x01])
    #expect(throws: ProtocolError.wrongAuthKey) { try Auth.checkResult([0x10, 0x05, 0x25]) }
    #expect(throws: ProtocolError.authFailed(status: 0x25)) { try auth.respond(to: [0x10, 0x04, 0x25]) }
}

@Test func authKeyValidation() {
    for bad in ["", "0x1234", String(repeating: "g", count: 32), "+f" + String(repeating: "0", count: 30)] {
        #expect(throws: ProtocolError.invalidAuthKey) { try Auth(authKeyHex: bad) }
    }
}

@Test func servicesList() throws {
    #expect(try Services.parse([0x04, 0x02, 0x00, 0x82, 0x00, 0x00, 0x4B, 0x00, 0x01]) == [0x0082: false, 0x004B: true])
    #expect(throws: ProtocolError.malformed) { try Services.parse([0x04, 0x02, 0x00, 0x82]) }
}

