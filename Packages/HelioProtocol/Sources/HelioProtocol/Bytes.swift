public enum ProtocolError: Error, Equatable {
    case malformed
    case notAuthenticated
    case invalidAuthKey
    case invalidPeerKey
    case wrongAuthKey
    case authFailed(status: UInt8)
    case crypto(status: Int32)
    case fetchFailed(status: UInt8)
    case packetLost
    case crcMismatch
}

extension Array where Element == UInt8 {
    mutating func appendLE<T: FixedWidthInteger>(_ value: T) {
        Swift.withUnsafeBytes(of: value.littleEndian) { append(contentsOf: $0) }
    }

    func readLE<T: FixedWidthInteger>(_: T.Type, at offset: Int) -> T {
        (0..<MemoryLayout<T>.size).reduce(T.zero) { $0 | T(truncatingIfNeeded: self[offset + $1]) << (8 * $1) }
    }
}

/// CRC-32 (IEEE), same as zlib and java.util.zip.CRC32.
func crc32(_ bytes: [UInt8]) -> UInt32 {
    var crc: UInt32 = 0xFFFF_FFFF
    for byte in bytes {
        crc ^= UInt32(byte)
        for _ in 0..<8 { crc = (crc >> 1) ^ (0xEDB8_8320 & (0 &- (crc & 1))) }
    }
    return ~crc
}
