import Foundation

let team = "ABCDE12345", host = "com.example.strata", app = "com.example.game"
func eligible(_ id: String = app, _ profile: String = team + "." + app,
              _ signed: String = team + "." + app, count: Int = 1, cert: Bool = true,
              user: Bool = true, related: Bool = false, tracked: Bool = false) -> Bool {
    StrataLegacyRefreshPolicy.canEnroll(bundleID: id, team: team, profileAppID: profile,
        signedAppID: signed, certificateCount: count, certificateIdentified: cert,
        isUserApp: user, hasRelatedProfiles: related, isTracked: tracked, hostID: host)
}
precondition(eligible())
precondition(!eligible(app, "OTHER." + app))
precondition(!eligible(app, team + "." + app, team + ".com.example.other"))
precondition(!eligible(count: 0) && !eligible(count: 2))
precondition(!eligible(cert: false) && !eligible(user: false))
precondition(!eligible(related: true) && !eligible(tracked: true))
precondition(!eligible(host, team + "." + host, team + "." + host))
precondition(!eligible(host + ".extension", team + "." + host + ".extension", team + "." + host + ".extension"))
precondition(!eligible("com.apple.test", team + ".com.apple.test", team + ".com.apple.test"))
for bad in ["", "com..bad", "com.example.*", "com.example_foo", "a", ".com.test", "com.test."] {
    precondition(!StrataLegacyRefreshPolicy.validBundleID(bad))
}
print("Legacy refresh eligibility: 15 safety cases passed")
