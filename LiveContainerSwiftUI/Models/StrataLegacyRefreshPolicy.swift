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

    private static func matchesIdentity(bundleID: String, team: String, profileAppID: String,
                                        signedAppID: String, pairedDeviceID: String?, profileDevices: Set<String>,
                                        hostID: String) -> Bool {
        let canonical = bundleID.lowercased(), host = hostID.lowercased()
        return validBundleID(bundleID) && validBundleID(hostID) &&
            canonical != host && !canonical.hasPrefix(host + ".") && !canonical.hasPrefix("com.apple.") &&
            team.utf8.count == 10 && team.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }) &&
            profileAppID == team + "." + bundleID && signedAppID == profileAppID &&
            pairedDeviceID.flatMap(deviceKey).map { device in profileDevices.contains { deviceKey($0) == device } } == true
    }

    static func canEnroll(bundleID: String, team: String, profileAppID: String, signedAppID: String,
                          verifiedLeaf: Data?, allowedCertificates: [Data], pairedDeviceID: String?,
                          profileDevices: Set<String>, hostID: String) -> Bool {
        guard let leaf = verifiedLeaf, !leaf.isEmpty, allowedCertificates.contains(leaf) else { return false }
        return matchesIdentity(bundleID: bundleID, team: team, profileAppID: profileAppID,
            signedAppID: signedAppID, pairedDeviceID: pairedDeviceID, profileDevices: profileDevices, hostID: hostID)
    }

    /// The explicit compatibility route has weaker evidence. This rule does not
    /// identify a signing leaf; only OS/profile consistency is established.
    static func canOfferCompatibility(bundleID: String, team: String, profileAppID: String, signedAppID: String,
                          pairedDeviceID: String?, profileDevices: Set<String>, hostID: String,
                          inspectionUnavailable: Bool, exactProfileCount: Int, conflictingProfileCount: Int,
                          profileCertificates: [Data], instance: String, version: String, build: String,
                          signerIdentity: String) -> Bool {
        guard inspectionUnavailable, exactProfileCount == 1, conflictingProfileCount == 0,
              profileCertificates.count == 1, let sole = profileCertificates.first, !sole.isEmpty,
              !version.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !build.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !signerIdentity.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              validInstallInstance(instance)
        else { return false }
        return matchesIdentity(bundleID: bundleID, team: team, profileAppID: profileAppID,
            signedAppID: signedAppID, pairedDeviceID: pairedDeviceID, profileDevices: profileDevices, hostID: hostID)
    }

    /// OS-provided canonical installed bundle paths contain a randomized
    /// application container; path changes invalidate the continuity baseline.
    static func validInstallInstance(_ path: String) -> Bool {
        guard path.hasPrefix("/"), !path.split(separator: "/", omittingEmptySubsequences: false).dropFirst().contains(where: { $0 == "." || $0 == ".." || $0.isEmpty }) else { return false }
        let url = URL(fileURLWithPath: path)
        let container = url.deletingLastPathComponent()
        return url.pathExtension.lowercased() == "app" && UUID(uuidString: container.lastPathComponent) != nil &&
            ["/private/var/containers/Bundle/Application", "/var/containers/Bundle/Application"].contains(container.deletingLastPathComponent().path)
    }

    /// The caller supplies exact App ID, including Team ID. Any same-ID case
    /// alias, extension descendant or possibly covering wildcard is ambiguous.
    static func conflicts(profileAppID: String, exactAppID: String) -> Bool {
        guard profileAppID != exactAppID else { return false }
        let candidate = profileAppID.lowercased(), expected = exactAppID.lowercased()
        if candidate == expected || candidate.hasPrefix(expected + ".") { return true }
        if let star = candidate.firstIndex(of: "*") { return expected.hasPrefix(String(candidate[..<star])) }
        return false
    }
}
