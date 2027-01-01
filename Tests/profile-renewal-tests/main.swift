import Foundation

typealias Policy = StrataProfileRenewalPolicy
typealias Version = Policy.Version

func run() {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let a = "0D000000-0000-4000-8000-000000000001"
    let b = "0D000000-0000-4000-8000-000000000002"
    let c = "0D000000-0000-4000-8000-000000000003"
    let app = "TEST123456.example.reader"
    let bare = "example.reader"
    let leaf = Data([0x30, 0x03, 0x02, 0x01, 0x01])
    let otherLeaf = Data([0x30, 0x03, 0x02, 0x01, 0x02])
    let udid = "00008112-AB1234567890CDEF"
    let legacy = String(repeating: "bc", count: 20)
    var checks = 0
    func expect(_ result: Bool, _ message: String, line: UInt = #line) {
        checks += 1
        if !result { fatalError("FAIL line \(line): \(message)") }
    }
    func version(_ uuid: String, _ seconds: Double) -> Version {
        Version(uuid: uuid, expiry: now.addingTimeInterval(seconds))
    }
    expect(Policy.isExactPortalProfile(bundleID: bare, team: "TEST123456", appID: app, profileTeam: "TEST123456"), "exact ownership before using portal ID")
    for (id, entTeam) in [("TEST123456.example.other", "TEST123456"), ("TEST123456.example.*", "TEST123456"), (app, "OTHER99999"), (app, nil)] as [(String, String?)] {
        expect(!Policy.isExactPortalProfile(bundleID: bare, team: "TEST123456", appID: id, profileTeam: entTeam), "refuse mutation on wrong or unproven app/team binding")
    }
    let full = now.addingTimeInterval(7 * 86_400)
    expect(!Policy.needsReplacement(expiry: full, now: now, baseline: nil, force: false), "fresh install: don't replace fresh profile")
    expect(!Policy.needsReplacement(expiry: full, now: now, baseline: full.addingTimeInterval(-61), force: false), "advanced profile: one request only")
    expect(Policy.needsReplacement(expiry: full, now: now, baseline: full.addingTimeInterval(-60), force: false), "60-second boundary forces replacement from first response")
    expect(Policy.needsReplacement(expiry: full, now: now, baseline: full, force: false), "no advance triggers replacement without re-fetch")
    expect(Policy.needsReplacement(expiry: now.addingTimeInterval(6 * 86_400), now: now, baseline: nil, force: false), "old profile still refreshed")
    expect(Policy.needsReplacement(expiry: full, now: now, baseline: nil, force: true), "capability or device change forces replacement")
    let previous = version(a, 100)
    let candidate = version(b, 1000)
    func decide(team: String = "TEST123456", bundle: String = bare, signed: String = app,
                candidateApp: String = app, deviceOK: Bool = true, certOK: Bool = true,
                entitlementOK: Bool = true, before: Version = previous, live: Version = previous,
                next: Version = candidate) -> Policy.Decision {
        Policy.evaluate(teamID: team, bundleID: bundle, signedAppID: signed, candidateAppID: candidateApp,
                        deviceMatches: deviceOK, certificateMatches: certOK, entitlementsMatch: entitlementOK,
                        previous: before, current: live, candidate: next, now: now)
    }

    expect(Policy.listsDevices([udid], in: [udid]), "modern UDID, direct")
    expect(Policy.listsDevices([udid], in: ["00008112ab1234567890cdef"]), "modern UDID, compact/case-insensitive")
    expect(Policy.listsDevices([legacy], in: [legacy.uppercased()]), "legacy UDID")
    expect(Policy.listsDevices([udid, legacy], in: [legacy, udid]), "both possible devices are covered")
    expect(!Policy.listsDevices([udid, legacy], in: [udid]), "one of two unknown devices may be missing")
    expect(!Policy.listsDevices([], in: [udid]), "no device proof does not count as membership")
    expect(!Policy.listsDevices([udid], in: []), "profile without device list")
    expect(!Policy.listsDevices([""], in: [""]), "blank ID is not proof")
    expect(!Policy.listsDevices(["arbitrary-text"], in: ["arbitrary-text"]), "arbitrary strings are not device IDs")
    expect(!Policy.listsDevices(["-00008112ab1234567890cdef"], in: [udid]), "misplaced separators are not aliases")
    expect(!Policy.listsDevices([udid], in: [legacy]), "other phone only")
    expect(Policy.listsCertificate(leaf, in: [otherLeaf, leaf]), "exact leaf is listed")
    expect(!Policy.listsCertificate(leaf, in: [otherLeaf]), "different leaf")
    expect(!Policy.listsCertificate(leaf, in: []), "unlisted leaf")
    expect(!Policy.listsCertificate(Data(), in: [Data()]), "missing leaf is never a match")

    expect(decide() == .install, "new later matching profile")
    expect(decide(next: version(b, 160)) == .reject, "exactly 60 seconds is insufficient")
    expect(decide(next: version(b, 159.999)) == .reject, "under 60 seconds")
    expect(decide(next: version(b, 160.001)) == .install, "just over 60 seconds")
    expect(decide(next: version(b, 100)) == .reject, "different UUID, unchanged expiry")
    expect(decide(before: version(a, -1000), live: version(a, -1000)) == .install, "expired original is repairable")
    expect(decide(before: version(a, -500), live: version(a, -500), next: version(b, 0)) == .reject, "candidate expired exactly now")
    expect(decide(before: version(a, -500), live: version(a, -500), next: version(b, -1)) == .reject, "expired candidate")
    expect(decide(next: version(a, 1000)) == .reject, "old UUID with modified expiry is not a renewal")
    expect(decide(live: version(c, 600)) == .install, "still newer after an intervening profile")
    expect(decide(live: version(c, 940)) == .reject, "exactly 60 seconds over live baseline")
    expect(decide(live: version(c, 939.999)) == .install, "over 60 seconds beyond both baselines")
    expect(decide(live: version(c, 1200)) == .reject, "rollback over a newer live profile")
    expect(decide(before: version(a, 1200), live: version(c, 100)) == .reject, "later pinned baseline prevents rollback")
    expect(decide(live: candidate) == .alreadyInstalled, "retry reads back the exact candidate")
    expect(decide(live: version(b.lowercased(), 1000)) == .alreadyInstalled, "UUID case alone may differ")
    expect(decide(live: version(c, 1000)) == .reject, "matching expiry alone is not a verified retry")
    expect(decide(live: version(b, 990)) == .reject, "matching UUID alone is not a verified retry")
    expect(decide(live: version(a, 110)) == .reject, "conflicting observations of original UUID")
    expect(decide(before: version(a, 940), live: candidate) == .reject, "retry still needs genuine advancement")
    expect(decide(before: candidate, live: candidate) == .reject, "no proof of any advancement")
    expect(decide(live: version("not-a-uuid", 200)) == .reject, "unusable current observation")
    expect(decide(before: version("", 100)) == .reject, "no previous observation")
    expect(decide(next: version("not-a-uuid", 1000)) == .reject, "unusable candidate identity")
    expect(decide(before: version(a, -.infinity)) == .reject, "nonfinite pinned expiry")
    expect(decide(live: version(c, -.infinity)) == .reject, "nonfinite live expiry")
    expect(decide(next: version(b, .infinity)) == .reject, "nonfinite candidate expiry")

    // Both normal install and idempotent success must bind the same app, signing identity and device.
    for live in [previous, candidate] {
        expect(decide(team: "OTHER99999", live: live) == .reject, "current team differs")
        expect(decide(bundle: "example.other", live: live) == .reject, "current bundle differs")
        expect(decide(signed: "OTHER99999.example.reader", live: live) == .reject, "actual signed team differs")
        expect(decide(candidateApp: "OTHER99999.example.reader", live: live) == .reject, "candidate team differs")
        expect(decide(candidateApp: "TEST123456.example.reader.widget", live: live) == .reject, "prefix/suffix mismatch")
        expect(decide(candidateApp: "TEST123456.example.Reader", live: live) == .reject, "bundle case mismatch")
        expect(decide(candidateApp: "TEST123456.example.*", live: live) == .reject, "wildcard profile")
        expect(decide(bundle: "example.*", signed: "TEST123456.example.*", candidateApp: "TEST123456.example.*", live: live) == .reject, "matching wildcards do not prove exact app")
        expect(decide(bundle: "example..reader", signed: "TEST123456.example..reader", candidateApp: "TEST123456.example..reader", live: live) == .reject, "malformed composite")
        expect(decide(team: "", signed: "." + bare, candidateApp: "." + bare, live: live) == .reject, "unknown team")
        expect(decide(team: "SHORT", signed: "SHORT." + bare, candidateApp: "SHORT." + bare, live: live) == .reject, "malformed team even if copied into all inputs")
        expect(decide(team: "test123456", signed: "test123456." + bare, candidateApp: "test123456." + bare, live: live) == .reject, "lowercase team is not an Apple team identifier")
        expect(decide(deviceOK: Policy.listsDevices([udid], in: [legacy]), live: live) == .reject, "missing required device")
        expect(decide(certOK: Policy.listsCertificate(leaf, in: [otherLeaf]), live: live) == .reject, "verified signer not admitted")
        expect(decide(entitlementOK: false, live: live) == .reject, "profile drops a signed entitlement")
    }
    print("Profile-only renewal: \(checks) checks passed")
}

run()
