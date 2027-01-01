import Foundation

/// Conservative eligibility rules for enrolling an already-installed app without re-signing it.
/// A provisioning profile is not a private key. Never adopt an ambiguous or unrelated profile.
enum StrataLegacyRefreshPolicy {
    static func validBundleID(_ value: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 255 else { return false }
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count >= 2 && parts.allSatisfy { part in
            !part.isEmpty && part.utf8.allSatisfy { byte in
                (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte) || byte == 45
            }
        }
    }

    static func canEnroll(bundleID: String, team: String, profileAppID: String, signedAppID: String,
                          certificateCount: Int, certificateIdentified: Bool, isUserApp: Bool,
                          hasRelatedProfiles: Bool, isTracked: Bool, hostID: String) -> Bool {
        guard validBundleID(bundleID), !team.isEmpty, !hostID.isEmpty,
              bundleID != hostID, !bundleID.hasPrefix(hostID + "."),
              !bundleID.lowercased().hasPrefix("com.apple."),
              profileAppID == team + "." + bundleID, signedAppID == profileAppID,
              certificateCount == 1, certificateIdentified, isUserApp,
              !hasRelatedProfiles, !isTracked else { return false }
        return true
    }
}
