import Foundation

/// History types whose record layout is known (see plan.md). Sleep (0x48), SpO2 and workouts are not decoded yet.
public enum HistoryType: UInt8, CaseIterable, Sendable {
    case activity = 0x01
    case stress = 0x13
    case restingHeartRate = 0x3A
    case maxHeartRate = 0x3D
    case hrv = 0x49
}

/// One history transfer for one type. Transport-agnostic: control messages go to activity control (0x0004),
/// or through the chunked transport on `endpoint` when the services list has it; data arrives on 0x0005.
///
/// Flow: send `request` -> feed control replies to `handleControl` and data notifications to `handleData`,
/// sending every `.send` it returns, until `.finished`.
public struct HistoryFetch: Sendable {
    public static let endpoint: UInt16 = 0x004B

    public enum Event: Equatable, Sendable {
        case send([UInt8])
        /// Transfer done and acked. `data` is empty when the device had nothing newer.
        case finished(start: Date, data: [UInt8])
    }

    public let type: HistoryType
    /// Ack with "keep on device" (0x09) rather than "drop" (0x01). Default keeps data until parsers are proven on a real strap.
    public let keepOnDevice: Bool
    private var start: Date?
    private var data: [UInt8] = []
    private var nextCounter: UInt8 = 0

    public init(type: HistoryType, keepOnDevice: Bool = true) {
        self.type = type
        self.keepOnDevice = keepOnDevice
    }

    /// `[0x01, type, year:u16le, month, day, hour, minute, second=0, tzQuarterHours:i8]` in `timeZone` local time.
    public func request(since: Date, timeZone: TimeZone = .current) -> [UInt8] {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        let c = calendar.dateComponents([.year, .month, .day, .hour, .minute], from: since)
        var out: [UInt8] = [0x01, type.rawValue]
        out.appendLE(UInt16(c.year!))
        out += [UInt8(c.month!), UInt8(c.day!), UInt8(c.hour!), UInt8(c.minute!), 0,
                UInt8(bitPattern: Int8(timeZone.secondsFromGMT(for: since) / 900))]
        return out
    }

    /// Handles a `[0x10, op, status, ...]` reply. `timeZone` is only used if the start date carries no offset.
    public mutating func handleControl(_ m: [UInt8], timeZone: TimeZone = .current) throws -> Event {
        guard m.count >= 3, m[0] == 0x10 else { throw ProtocolError.malformed }
        switch m[1] {
        case 0x01: // [0x10, 0x01, 0x01, expectedLen:u32le, year:u16le, mon, day, h, m, s, tz?]
            guard m[2] == 0x01 else { throw ProtocolError.fetchFailed(status: m[2]) }
            guard m.count >= 14, let date = Self.date(m, at: 7, fallback: timeZone) else { throw ProtocolError.malformed }
            start = date
            return .send(m.readLE(UInt32.self, at: 3) == 0 ? [0x03, 0x09] : [0x02])
        case 0x02: // [0x10, 0x02, 0x01, crc32:u32le?]
            guard m[2] == 0x01 else { throw ProtocolError.fetchFailed(status: m[2]) }
            if m.count >= 7, m.readLE(UInt32.self, at: 3) != crc32(data) { throw ProtocolError.crcMismatch }
            return .send([0x03, keepOnDevice ? 0x09 : 0x01])
        case 0x03:
            guard let start else { throw ProtocolError.malformed }
            return .finished(start: start, data: data)
        default:
            throw ProtocolError.malformed
        }
    }

    /// Handles a `[counter:u8, payload...]` notification from activity data (0x0005).
    public mutating func handleData(_ packet: [UInt8]) throws {
        guard let counter = packet.first else { return }
        guard counter == nextCounter else { throw ProtocolError.packetLost }
        nextCounter &+= 1
        data += packet.dropFirst()
    }

    /// `year:u16le, month, day, hour, minute, second, tzQuarterHours:i8?` starting at `i`.
    static func date(_ b: [UInt8], at i: Int, fallback: TimeZone) -> Date? {
        var c = DateComponents()
        c.year = Int(b.readLE(UInt16.self, at: i))
        c.month = Int(b[i + 2])
        c.day = Int(b[i + 3])
        c.hour = Int(b[i + 4])
        c.minute = Int(b[i + 5])
        c.second = Int(b[i + 6])
        c.timeZone = b.count > i + 7 ? TimeZone(secondsFromGMT: Int(Int8(bitPattern: b[i + 7])) * 900) : fallback
        return Calendar(identifier: .gregorian).date(from: c)
    }
}
