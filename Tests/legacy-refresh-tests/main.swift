import Foundation

let team = "ABCDE12345", host = "com.example.strata", app = "com.example.game"
let rawUDID = "01234567-0123456789ABCDEF", leaf = Data([1, 2]), other = Data([3, 4])
func eligible(_ id: String = app, _ profile: String = team + "." + app,
              _ signed: String = team + "." + app, verifiedLeaf: Data? = leaf,
              allowed: [Data] = [leaf], paired: String? = rawUDID,
              devices: Set<String> = [rawUDID], currentTeam: String = team) -> Bool {
    StrataLegacyRefreshPolicy.canEnroll(bundleID: id, team: currentTeam, profileAppID: profile,
        signedAppID: signed, verifiedLeaf: verifiedLeaf, allowedCertificates: allowed,
        pairedDeviceID: paired, profileDevices: devices, hostID: host)
}
var checks = 0
func check(_ value: Bool) { checks += 1; precondition(value) }
check(eligible())
check(eligible(allowed: [other, leaf]))
check(!eligible(verifiedLeaf: nil)) // a profile with just one certificate still proves no signer
check(!eligible(verifiedLeaf: Data(), allowed: [Data()]))
check(!eligible(verifiedLeaf: other))
check(!eligible(allowed: []))
check(!eligible(devices: []))
check(!eligible(paired: nil))
check(!eligible(paired: "", devices: [""]))
check(!eligible(paired: "bogus", devices: ["bogus"]))
check(!eligible(devices: ["00000000-1111111111111111"]))
check(eligible(devices: [rawUDID.replacingOccurrences(of: "-", with: "").lowercased()]))
check(!eligible(app, "OTHER." + app))
check(!eligible(app, team + "." + app, team + ".com.example.other"))
check(!eligible(currentTeam: ""))
for id in [host, host.uppercased(), host + ".extension", "com.apple.test", "CoM.AppLe.test"] {
    check(!eligible(id, team + "." + id, team + "." + id))
}
for bad in ["", "com..bad", "com.example.*", "com.example_foo", "a", ".com.test", "com.test."] {
    check(!StrataLegacyRefreshPolicy.validBundleID(bad))
}
let legacyUDID = String(repeating: "a", count: 40)
check(eligible(paired: legacyUDID, devices: [legacyUDID.uppercased()]))
check(!eligible(paired: String(repeating: "0", count: 25), devices: [String(repeating: "0", count: 25)]))
let instance = "/private/var/containers/Bundle/Application/01234567-89AB-CDEF-0123-456789ABCDEF/Game.app"
func compatibility(_ path: String = instance, unavailable: Bool = true, exact: Int = 1, conflicts: Int = 0,
                   certs: [Data] = [leaf], paired: String? = rawUDID, version: String = "1.0",
                   build: String = "10", signer: String = "Apple Development: Example") -> Bool {
    StrataLegacyRefreshPolicy.canOfferCompatibility(bundleID: app, team: team, profileAppID: team + "." + app,
        signedAppID: team + "." + app, pairedDeviceID: paired, profileDevices: [rawUDID], hostID: host,
        inspectionUnavailable: unavailable, exactProfileCount: exact, conflictingProfileCount: conflicts,
        profileCertificates: certs, instance: path, version: version, build: build, signerIdentity: signer)
}
check(compatibility())
check(!compatibility(unavailable: false)) // no downgrade when direct proof is invalid/available
check(!compatibility(exact: 0))
check(!compatibility(exact: 2))
check(!compatibility(conflicts: 1))
check(!compatibility(certs: []))
check(!compatibility(certs: [leaf, other]))
check(!compatibility(paired: nil))
check(!compatibility(version: ""))
check(!compatibility(build: " "))
check(!compatibility(signer: "\t"))
for path in ["/tmp/Game.app", "relative.app", instance + "/../Game.app",
             instance.replacingOccurrences(of: "01234567-89AB-CDEF-0123-456789ABCDEF", with: "not-uuid"),
             instance.replacingOccurrences(of: "Game.app", with: "Game.appex")] {
    check(!compatibility(path))
}
let exactAppID = team + "." + app
check(!StrataLegacyRefreshPolicy.conflicts(profileAppID: exactAppID, exactAppID: exactAppID))
check(StrataLegacyRefreshPolicy.conflicts(profileAppID: exactAppID.lowercased(), exactAppID: exactAppID))
check(StrataLegacyRefreshPolicy.conflicts(profileAppID: exactAppID + ".extension", exactAppID: exactAppID))
check(StrataLegacyRefreshPolicy.conflicts(profileAppID: team + ".*", exactAppID: exactAppID))
check(StrataLegacyRefreshPolicy.conflicts(profileAppID: team + ".com.example.*", exactAppID: exactAppID))
check(!StrataLegacyRefreshPolicy.conflicts(profileAppID: team + ".com.other.*", exactAppID: exactAppID))
check(!StrataLegacyRefreshPolicy.conflicts(profileAppID: "DIFFERENT1.*", exactAppID: exactAppID))
print("Legacy refresh eligibility: \(checks) checks passed")
