import Foundation
import Testing
@testable import HelioProtocol
import WhoopProtocol

private let ist = TimeZone(secondsFromGMT: 19800)! // +05:30 = 22 quarter-hours
private let startUTC = ISO8601DateFormatter().date(from: "2026-12-03T04:45:00Z")! // 10:15 IST
// [0x10, 0x01, 0x01, expectedLen:u32le, 2026, 12, 3, 10, 15, 0, tz 22]
private func startReply(length: UInt32) -> [UInt8] {
    var m: [UInt8] = [0x10, 0x01, 0x01]
    m.appendLE(length)
    return m + [0xEA, 0x07, 12, 3, 10, 15, 0, 22]
}

@Test func requestEncodesLocalTimeAndOffset() {
    let since = startUTC.addingTimeInterval(42) // seconds are dropped
    #expect(HistoryFetch(type: .activity).request(since: since, timeZone: ist) == [0x01, 0x01, 0xEA, 0x07, 12, 3, 10, 15, 0, 22])
    #expect(HistoryFetch(type: .hrv).request(since: since, timeZone: TimeZone(secondsFromGMT: -18000)!).last == UInt8(bitPattern: -20))
}

@Test func fullTransfer() throws {
    var f = HistoryFetch(type: .activity)
    #expect(try f.handleControl(startReply(length: 16)) == .send([0x02]))
    try f.handleData([0x00] + [UInt8](repeating: 1, count: 8))
    try f.handleData([0x01] + [UInt8](repeating: 2, count: 8))
    let data = [UInt8](repeating: 1, count: 8) + [UInt8](repeating: 2, count: 8)
    var done: [UInt8] = [0x10, 0x02, 0x01]
    done.appendLE(crc32(data))
    #expect(try f.handleControl(done) == .send([0x03, 0x09]))
    #expect(try f.handleControl([0x10, 0x03, 0x01]) == .finished(start: startUTC, data: data))
}

@Test func emptyTransferAcksKeep() throws {
    var f = HistoryFetch(type: .stress, keepOnDevice: false)
    #expect(try f.handleControl(startReply(length: 0)) == .send([0x03, 0x09]))
    #expect(try f.handleControl([0x10, 0x03, 0x01]) == .finished(start: startUTC, data: []))
}

@Test func transferFailures() throws {
    var f = HistoryFetch(type: .activity, keepOnDevice: false)
    #expect(throws: ProtocolError.fetchFailed(status: 0x04)) { try f.handleControl([0x10, 0x01, 0x04]) }
    _ = try f.handleControl(startReply(length: 4))
    try f.handleData([0x00, 1, 2])
    #expect(throws: ProtocolError.packetLost) { try f.handleData([0x02, 3, 4]) }
    #expect(throws: ProtocolError.crcMismatch) { try f.handleControl([0x10, 0x02, 0x01, 0, 0, 0, 0]) }
    #expect(try f.handleControl([0x10, 0x02, 0x01]) == .send([0x03, 0x01])) // no CRC sent: nothing to verify
}

@Test func activityRecords() {
    let rows = HistoryRecords.activity([1, 20, 30, 72, 9, 0, 0, 0, 2, 0, 0, 0xFF, 9, 1, 2, 3, 7], start: startUTC)
    #expect(rows.count == 2)
    #expect(rows[0] == ActivityMinute(time: startUTC, kind: 1, intensity: 20, steps: 30, heartRate: 72, sleep: 0, deepSleep: 0, remSleep: 0))
    #expect(rows[1].time == startUTC.addingTimeInterval(60) && rows[1].heartRate == nil && rows[1].remSleep == 3)
}

@Test func stressAndTimestampedRecords() {
    #expect(HistoryRecords.stress([30, 0xFF, 85], start: startUTC).map(\.value) == [30, 85])
    #expect(HistoryRecords.stress([30, 0xFF, 85], start: startUTC).last?.time == startUTC.addingTimeInterval(120))
    var raw: [UInt8] = []
    raw.appendLE(UInt32(1_764_740_000)); raw += [22, 55]
    raw.appendLE(UInt32(1_764_743_600)); raw += [22, 0]
    raw += [1, 2, 3]
    #expect(HistoryRecords.timestamped(raw) == [TimedValue(time: Date(timeIntervalSince1970: 1_764_740_000), value: 55)])
}

@Test func mappingActivityToStreams() {
    let data: [UInt8] = [1, 20, 30, 72, 9, 0, 0, 0, 2, 0, 0, 0xFF, 9, 1, 2, 3]
    let s = HelioMapping.streams(type: .activity, data: data, start: startUTC)
    let t0 = Int(startUTC.timeIntervalSince1970)
    #expect(s.hr.map(\.ts) == [t0] && s.hr.map(\.bpm) == [72]) // 0xFF minute has no HR
    #expect(s.events.count == 2 && s.events[1].payload["remSleep"] == .int(3) && s.events[0].kind == "HELIO_ACTIVITY")
    #expect(s.steps.isEmpty)
    #expect(HelioMapping.nextSince(type: .activity, data: data, start: startUTC) == startUTC.addingTimeInterval(120))
    #expect(HelioMapping.nextSince(type: .activity, data: [], start: startUTC) == nil)
}

@Test func mappingTimestampedToEvents() {
    var raw: [UInt8] = []
    raw.appendLE(UInt32(1_764_740_000)); raw += [22, 48]
    let s = HelioMapping.streams(type: .hrv, data: raw, start: startUTC)
    #expect(s.events.map(\.kind) == ["HELIO_HRV"] && s.events[0].ts == 1_764_740_000 && s.events[0].payload == ["value": .int(48)])
    #expect(HelioMapping.nextSince(type: .hrv, data: raw, start: startUTC) == Date(timeIntervalSince1970: 1_764_740_060))
    #expect(HelioMapping.streams(type: .stress, data: [40, 0xFF], start: startUTC).events.count == 1)
}

@Test func authFromRawKeyBytes() throws {
    #expect(try Auth(authKey: [UInt8](repeating: 7, count: 16)).authKey.count == 16)
    #expect(throws: ProtocolError.invalidAuthKey) { try Auth(authKey: [1, 2, 3]) }
}
