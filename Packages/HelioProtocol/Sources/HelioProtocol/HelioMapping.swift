import Foundation
import WhoopProtocol

/// Maps a finished history buffer onto NOOP's `Streams`, so it persists through the same `StreamStore.insert`
/// path as every other source (rows de-duplicate on (deviceId, ts[, kind]), so re-fetched overlap is harmless).
/// Per-minute HR goes to the measured `hr` stream; everything else is carried as raw events. Steps are NOT
/// written to `steps`: that stream is a cumulative WHOOP counter, and a per-minute count is not one.
public enum HelioMapping {
    public static let activityEventKind = "HELIO_ACTIVITY"
    public static func eventKind(_ type: HistoryType) -> String {
        switch type {
        case .activity: return activityEventKind
        case .stress: return "HELIO_STRESS"
        case .restingHeartRate: return "HELIO_RESTING_HR"
        case .maxHeartRate: return "HELIO_MAX_HR"
        case .hrv: return "HELIO_HRV"
        }
    }

    public static func streams(type: HistoryType, data: [UInt8], start: Date) -> Streams {
        var out = Streams()
        switch type {
        case .activity:
            for m in HistoryRecords.activity(data, start: start) {
                let ts = Int(m.time.timeIntervalSince1970)
                if let hr = m.heartRate, (30...220).contains(hr) { out.hr.append(HRSample(ts: ts, bpm: hr)) }
                out.events.append(WhoopEvent(ts: ts, kind: activityEventKind, payload: [
                    "kind": .int(Int(m.kind)), "intensity": .int(m.intensity), "steps": .int(m.steps),
                    "sleep": .int(Int(m.sleep)), "deepSleep": .int(Int(m.deepSleep)), "remSleep": .int(Int(m.remSleep)),
                ]))
            }
        case .stress:
            out.events = HistoryRecords.stress(data, start: start).map(event(type))
        case .restingHeartRate, .maxHeartRate, .hrv:
            out.events = HistoryRecords.timestamped(data).map(event(type))
        }
        return out
    }

    /// Where the next fetch of `type` should start, or nil when the buffer held no complete record.
    /// Requests are minute-granular, so the next start is the minute after the last record.
    public static func nextSince(type: HistoryType, data: [UInt8], start: Date) -> Date? {
        switch type {
        case .activity:
            let minutes = data.count / 8
            return minutes == 0 ? nil : start.addingTimeInterval(Double(minutes) * 60)
        case .stress:
            return data.isEmpty ? nil : start.addingTimeInterval(Double(data.count) * 60)
        case .restingHeartRate, .maxHeartRate, .hrv:
            let n = data.count / 6
            guard n > 0 else { return nil }
            return Date(timeIntervalSince1970: Double(data.readLE(UInt32.self, at: (n - 1) * 6)) + 60)
        }
    }

    private static func event(_ type: HistoryType) -> (TimedValue) -> WhoopEvent {
        { WhoopEvent(ts: Int($0.time.timeIntervalSince1970), kind: eventKind(type), payload: ["value": .int($0.value)]) }
    }
}
