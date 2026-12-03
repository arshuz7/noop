import Foundation

public struct TimedValue: Equatable, Sendable {
    public let time: Date
    public let value: Int
}

/// One minute of the activity stream (type 0x01).
public struct ActivityMinute: Equatable, Sendable {
    public let time: Date
    public let kind: UInt8
    public let intensity: Int
    public let steps: Int
    /// nil when the strap stored no reading (0 or 0xFF).
    public let heartRate: Int?
    public let sleep: UInt8
    public let deepSleep: UInt8
    public let remSleep: UInt8
}

/// Decoders for a finished `HistoryFetch` buffer. Trailing partial records are dropped.
public enum HistoryRecords {
    /// 0x01: 8 bytes per minute from `start`: kind, intensity, steps, hr, unknown, sleep, deepSleep, remSleep.
    public static func activity(_ data: [UInt8], start: Date) -> [ActivityMinute] {
        stride(from: 0, to: data.count - 7, by: 8).map { (i: Int) -> ActivityMinute in
            let hr: UInt8 = data[i + 3]
            return ActivityMinute(time: start.addingTimeInterval(Double(i / 8) * 60), kind: data[i],
                                  intensity: Int(data[i + 1]), steps: Int(data[i + 2]),
                                  heartRate: hr == 0 || hr == 0xFF ? nil : Int(hr),
                                  sleep: data[i + 5], deepSleep: data[i + 6], remSleep: data[i + 7])
        }
    }

    /// 0x13: 1 byte per minute from `start`, 0xFF = no reading (skipped).
    public static func stress(_ data: [UInt8], start: Date) -> [TimedValue] {
        data.enumerated().compactMap { i, v in
            v == 0xFF ? nil : TimedValue(time: start.addingTimeInterval(Double(i) * 60), value: Int(v))
        }
    }

    /// 0x3A resting HR, 0x3D max HR, 0x49 HRV: 6-byte records, ts:u32le (Unix seconds) at 0, value u8 at 5.
    /// Values 0 and 0xFF mean no reading and are skipped.
    public static func timestamped(_ data: [UInt8]) -> [TimedValue] {
        stride(from: 0, to: data.count - 5, by: 6).compactMap { i in
            let v = data[i + 5]
            guard v != 0, v != 0xFF else { return nil }
            return TimedValue(time: Date(timeIntervalSince1970: Double(data.readLE(UInt32.self, at: i))), value: Int(v))
        }
    }
}
