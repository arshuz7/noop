// Zepp OS "2021 chunked" transport (extended flags), see plan.md.
// Chunk header: [0x03, flags, 0x00, handle, count]; the first chunk adds length:u32le, type:u16le.
// flags: 0x01 first, 0x02 last, 0x04 needs ack, 0x08 encrypted.

/// Phone -> device: splits one message into WRITE chunks.
public struct ChunkEncoder: Sendable {
    public var sessionKey: [UInt8]?
    public var sequence: UInt32 = 0
    public private(set) var handle: UInt8 = 0

    public init() {}

    /// `maxChunk` is the largest write the link allows (MTU - 3; on iOS `maximumWriteValueLength`).
    public mutating func encode(_ data: [UInt8], type: UInt16, encrypted: Bool, maxChunk: Int) throws -> [[UInt8]] {
        precondition(maxChunk > 11, "MTU too small for a first chunk")
        var body = data
        var baseFlags: UInt8 = 0
        if encrypted {
            guard let key = sessionKey else { throw ProtocolError.notAuthenticated }
            var plain = data
            plain.appendLE(sequence)
            plain.appendLE(crc32(plain))
            plain += [UInt8](repeating: 0, count: (16 - plain.count % 16) % 16)
            body = try AESECB.encrypt(plain, key: key.map { $0 ^ handle })
            sequence &+= 1
            baseFlags = 0x08
        }

        var chunks: [[UInt8]] = []
        var offset = 0
        repeat {
            let first = chunks.isEmpty
            let n = min(maxChunk - (first ? 11 : 5), body.count - offset)
            var flags = baseFlags | (first ? 0x01 : 0)
            if offset + n == body.count { flags |= 0x02 | 0x04 }
            var chunk: [UInt8] = [0x03, flags, 0x00, handle, UInt8(truncatingIfNeeded: chunks.count)]
            if first {
                chunk.appendLE(UInt32(data.count)) // unencrypted length
                chunk.appendLE(type)
            }
            chunk += body[offset..<offset + n]
            chunks.append(chunk)
            offset += n
        } while offset < body.count
        handle &+= 1
        return chunks
    }
}

/// Device -> phone: reassembles READ notifications into messages.
public struct ChunkDecoder: Sendable {
    public struct Message: Equatable, Sendable {
        public let type: UInt16
        public let payload: [UInt8]
        /// Write this to the READ characteristic when non-nil.
        public let ack: [UInt8]?
    }

    public var sessionKey: [UInt8]?
    private var buffer: [UInt8] = []
    private var type: UInt16 = 0
    private var length = 0
    private var handle: UInt8?

    public init() {}

    /// Returns a message once its last chunk arrives. Device acks of our writes (0x04 ...) return nil.
    public mutating func feed(_ chunk: [UInt8]) throws -> Message? {
        guard chunk.count >= 5, chunk[0] == 0x03 else { return nil }
        let flags = chunk[1], h = chunk[3], count = chunk[4]
        var start = 5
        if flags & 0x01 != 0 {
            guard chunk.count >= 11 else { throw ProtocolError.malformed }
            length = Int(chunk.readLE(UInt32.self, at: 5))
            type = chunk.readLE(UInt16.self, at: 9)
            handle = h
            buffer = []
            start = 11
        } else if handle != h {
            return nil // stray chunk without its first chunk
        }
        buffer += chunk[start...]
        guard flags & 0x02 != 0 else { return nil }

        handle = nil
        var payload = buffer
        if flags & 0x08 != 0 {
            guard let key = sessionKey else { throw ProtocolError.notAuthenticated }
            payload = try AESECB.decrypt(payload, key: key.map { $0 ^ h })
        }
        guard payload.count >= length else { throw ProtocolError.malformed }
        return Message(type: type, payload: Array(payload.prefix(length)),
                       ack: flags & 0x04 != 0 ? [0x04, 0x00, h, 0x01, count] : nil)
    }
}
