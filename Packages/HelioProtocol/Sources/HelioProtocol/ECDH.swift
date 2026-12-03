/// ECDH over NIST B-163, ported from kokke/tiny-ECDH-c (public domain).
/// Field elements and scalars are 6 little-endian UInt32 words; keys are those words as little-endian bytes.
public enum ECDH {
    public struct KeyPair: Sendable {
        /// 24 bytes, already clamped (bits >= 162 cleared).
        public let privateKey: [UInt8]
        /// 48 bytes: x || y.
        public let publicKey: [UInt8]
    }

    typealias Elem = [UInt32]
    typealias Point = (x: Elem, y: Elem)

    static let wordCount = 6
    static let curveDegree = 163
    static let polynomial: Elem = [0x0000_00C9, 0, 0, 0, 0, 0x0000_0008]
    static let coeffB: Elem = [0x4A32_05FD, 0x512F_7874, 0x1481_EB10, 0xB8C9_53CA, 0x0A60_1907, 0x0000_0002]
    static let baseX: Elem = [0xE834_3E36, 0xD499_4637, 0xA099_1168, 0x86A2_D57E, 0xF0EB_A162, 0x0000_0003]
    static let baseY: Elem = [0x7973_24F1, 0xB11C_5C0C, 0xA2CD_D545, 0x71A0_094F, 0xD51F_BC6C, 0x0000_0000]
    static let order: Elem = [0xA423_4C33, 0x77E7_0C12, 0x0002_92FE, 0, 0, 0x0000_0004]
    static let zero: Elem = [0, 0, 0, 0, 0, 0]
    static let one: Elem = [1, 0, 0, 0, 0, 0]

    /// nil when `privateKey` is too small (degree < 81); retry with fresh randomness.
    public static func keyPair(privateKey: [UInt8]) -> KeyPair? {
        guard privateKey.count == 24 else { return nil }
        var k = words(privateKey, at: 0)
        guard degree(k) >= curveDegree / 2 else { return nil }
        for i in (degree(order) - 1)..<(wordCount * 32) { k[i / 32] &= ~(UInt32(1) << (i % 32)) }
        let p = multiply((baseX, baseY), by: k)
        return KeyPair(privateKey: bytes(k), publicKey: bytes(p.x) + bytes(p.y))
    }

    public static func generateKeyPair() -> KeyPair {
        var rng = SystemRandomNumberGenerator()
        while true {
            let priv = (0..<24).map { _ in UInt8.random(in: .min ... .max, using: &rng) }
            if let pair = keyPair(privateKey: priv) { return pair }
        }
    }

    /// 48-byte shared point x || y, or nil if the peer key is not a valid curve point.
    public static func sharedSecret(privateKey: [UInt8], peerPublicKey: [UInt8]) -> [UInt8]? {
        guard privateKey.count == 24, peerPublicKey.count == 48 else { return nil }
        let peer: Point = (words(peerPublicKey, at: 0), words(peerPublicKey, at: 24))
        guard !(isZero(peer.x) && isZero(peer.y)), onCurve(peer) else { return nil }
        let s = multiply(peer, by: words(privateKey, at: 0))
        return bytes(s.x) + bytes(s.y)
    }

    // MARK: - bit vectors

    static func words(_ b: [UInt8], at offset: Int) -> Elem {
        (0..<wordCount).map { b.readLE(UInt32.self, at: offset + $0 * 4) }
    }

    static func bytes(_ x: Elem) -> [UInt8] {
        var out: [UInt8] = []
        for w in x { out.appendLE(w) }
        return out
    }

    static func isZero(_ x: Elem) -> Bool { x == zero }
    static func bit(_ x: Elem, _ i: Int) -> Bool { (x[i / 32] >> (i % 32)) & 1 != 0 }

    /// Index of the highest set bit + 1 (0 for zero).
    static func degree(_ x: Elem) -> Int {
        for w in stride(from: wordCount - 1, through: 0, by: -1) where x[w] != 0 {
            return w * 32 + 32 - x[w].leadingZeroBitCount
        }
        return 0
    }

    static func shiftLeft(_ y: Elem, _ n: Int) -> Elem {
        var x = zero
        let ws = n / 32, bs = n % 32
        for i in stride(from: ws, to: wordCount, by: 1) { x[i] = y[i - ws] }
        if bs != 0 {
            for i in stride(from: wordCount - 1, to: 0, by: -1) { x[i] = (x[i] << bs) | (x[i - 1] >> (32 - bs)) }
            x[0] <<= bs
        }
        return x
    }

    // MARK: - GF(2^163)

    static func add(_ x: Elem, _ y: Elem) -> Elem { zip(x, y).map { $0 ^ $1 } }

    static func mul(_ x: Elem, _ y: Elem) -> Elem {
        var tmp = x
        var z = bit(y, 0) ? x : zero
        for i in 1..<curveDegree {
            tmp = shiftLeft(tmp, 1)
            if bit(tmp, curveDegree) { tmp = add(tmp, polynomial) }
            if bit(y, i) { z = add(z, tmp) }
        }
        return z
    }

    /// x must be non-zero.
    static func inv(_ x: Elem) -> Elem {
        var u = x, v = polynomial, g = zero, z = one
        while u != one {
            var i = degree(u) - degree(v)
            if i < 0 {
                swap(&u, &v)
                swap(&g, &z)
                i = -i
            }
            u = add(u, shiftLeft(v, i))
            z = add(z, shiftLeft(g, i))
        }
        return z
    }

    // MARK: - curve y^2 + xy = x^3 + x^2 + b  (a = 1)

    static func double(_ p: Point) -> Point {
        if isZero(p.x) { return (zero, zero) }
        var l = add(mul(inv(p.x), p.y), p.x)
        let y = mul(p.x, p.x)
        var x = mul(l, l)
        l[0] ^= 1
        x = add(x, l)
        return (x, add(y, mul(l, x)))
    }

    static func add(_ p: Point, _ q: Point) -> Point {
        if isZero(q.x) && isZero(q.y) { return p }
        if isZero(p.x) && isZero(p.y) { return q }
        if p.x == q.x { return p.y == q.y ? double(p) : (zero, zero) }
        let b = add(p.x, q.x)
        let c = mul(inv(b), add(p.y, q.y))
        var d = add(add(mul(c, c), c), b)
        d[0] ^= 1
        let a = add(mul(add(p.x, d), c), d)
        return (d, add(p.y, a))
    }

    static func multiply(_ p: Point, by k: Elem) -> Point {
        var r: Point = (zero, zero)
        for i in stride(from: degree(k) - 1, through: 0, by: -1) {
            r = double(r)
            if bit(k, i) { r = add(r, p) }
        }
        return r
    }

    static func onCurve(_ p: Point) -> Bool {
        if isZero(p.x) && isZero(p.y) { return true }
        let x2 = mul(p.x, p.x)
        let lhs = add(add(add(x2, mul(x2, p.x)), coeffB), mul(p.y, p.y))
        return lhs == mul(p.x, p.y)
    }
}
