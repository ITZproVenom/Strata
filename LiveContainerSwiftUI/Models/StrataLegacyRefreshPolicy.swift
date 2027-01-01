import Foundation

/// These checks apply only to profile-only import of other Home Screen apps.
/// Never substitute presentation names, provisioning eligibility or cached device IDs for identity.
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

    /// Modern iOS UDIDs: 8-16 hex digits (also returned compact); pre-2018: 40 hex digits.
    static func deviceKey(_ raw: String) -> String? {
        let hex: (UInt8) -> Bool = { (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }
        let bytes = Array(raw.utf8)
        if bytes.count == 25, bytes[8] == 45, bytes[..<8].allSatisfy(hex), bytes[9...].allSatisfy(hex) {
            return raw.replacingOccurrences(of: "-", with: "").lowercased()
        }
        guard bytes.count == 24 || bytes.count == 40, bytes.allSatisfy(hex) else { return nil }
        return raw.lowercased()
    }

    static func canEnroll(bundleID: String, team: String, profileAppID: String, signedAppID: String,
                          verifiedLeaf: Data?, allowedCertificates: [Data], pairedDeviceID: String?,
                          profileDevices: Set<String>, hostID: String) -> Bool {
        let canonical = bundleID.lowercased(), host = hostID.lowercased()
        guard validBundleID(bundleID), validBundleID(hostID), canonical != host,
              !canonical.hasPrefix(host + "."), !canonical.hasPrefix("com.apple."),
              team.utf8.count == 10, team.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }),
              profileAppID == team + "." + bundleID, signedAppID == profileAppID,
              let leaf = verifiedLeaf, !leaf.isEmpty, allowedCertificates.contains(leaf),
              let device = pairedDeviceID.flatMap(deviceKey), profileDevices.contains(where: { deviceKey($0) == device })
        else { return false }
        return true
    }
}
