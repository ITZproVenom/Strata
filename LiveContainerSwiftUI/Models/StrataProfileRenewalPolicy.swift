import Foundation

/// Profile-only replacement of an already installed app. Profile validity and the app's actual
/// signing identity must come from the live device; an entry in the app list is not evidence.
enum StrataProfileRenewalPolicy {
    struct Version {
        let uuid: String
        let expiry: Date
    }

    enum Decision: Equatable {
        case install
        case alreadyInstalled
        case reject
    }

    /// Keep the same strict boundary at preparation, application, and verified retry time.
    static func advances(_ candidate: Date, over baseline: Date) -> Bool {
        candidate.timeIntervalSinceReferenceDate.isFinite && baseline.timeIntervalSinceReferenceDate.isFinite
            && candidate.timeIntervalSince(baseline) > 60
    }

    /// A returned portal ID belongs to the requested App ID only if its enclosed
    /// profile agrees with both the selected team and the requested bundle ID.
    static func isExactPortalProfile(bundleID: String, team: String, appID: String, profileTeam: String?) -> Bool {
        !team.isEmpty && !bundleID.isEmpty && !bundleID.contains("*")
            && profileTeam == team && appID == team + "." + bundleID
    }

    /// Decide using the *already fetched* profile, before issuing any mutation.
    /// The caller still validates the returned profile against live signing evidence.
    static func needsReplacement(expiry: Date, now: Date, baseline: Date?, force: Bool) -> Bool {
        force || expiry.timeIntervalSince(now) < 6.5 * 86_400
            || baseline.map { !advances(expiry, over: $0) } == true
    }

    /// UDIDs can be presented in legacy (40 hex) or modern (24 hex, often with one dash) form.
    /// When the precise device is unknown, all possible device IDs must be covered.
    static func listsDevices(_ expected: Set<String>, in listed: Set<String>) -> Bool {
        func normalized(_ id: String) -> String? {
            let parts = id.split(separator: "-", omittingEmptySubsequences: false)
            guard parts.count == 1 || (parts.count == 2 && parts[0].utf8.count == 8 && parts[1].utf8.count == 16) else { return nil }
            let compact = parts.joined()
            guard (compact.utf8.count == 24 || compact.utf8.count == 40),
                  compact.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }) else { return nil }
            return compact.lowercased()
        }
        let ids = Set(listed.compactMap(normalized))
        return !expected.isEmpty && expected.allSatisfy { normalized($0).map(ids.contains) == true }
    }

    /// Match the leaf DER actually used to sign this app, not merely a team or serial string.
    static func listsCertificate(_ leaf: Data, in listed: [Data]) -> Bool {
        !leaf.isEmpty && listed.contains(leaf)
    }

    /// 'previous' is pinned before the first attempt. 'current' is read back from the device
    /// for this app, including on retry. A new profile must advance *both* baselines, or be
    /// the exact profile already installed by an earlier attempt that advanced 'previous'.
    static func evaluate(teamID: String, bundleID: String, signedAppID: String, candidateAppID: String,
                         deviceMatches: Bool, certificateMatches: Bool, entitlementsMatch: Bool,
                         previous: Version, current: Version, candidate: Version, now: Date) -> Decision {
        func alphanumeric(_ b: UInt8) -> Bool {
            (48...57).contains(b) || (65...90).contains(b) || (97...122).contains(b)
        }
        let components = bundleID.split(separator: ".", omittingEmptySubsequences: false)
        guard teamID.utf8.count == 10, teamID.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }),
              bundleID.utf8.count <= 255,
              components.count >= 2, components.allSatisfy({ !$0.isEmpty && $0.utf8.allSatisfy { alphanumeric($0) || $0 == 45 } }),
              signedAppID == teamID + "." + bundleID, candidateAppID == signedAppID,
              deviceMatches, certificateMatches, entitlementsMatch,
              now.timeIntervalSinceReferenceDate.isFinite, current.expiry.timeIntervalSinceReferenceDate.isFinite,
              candidate.expiry > now, advances(candidate.expiry, over: previous.expiry),
              let before = UUID(uuidString: previous.uuid), let installed = UUID(uuidString: current.uuid),
              let next = UUID(uuidString: candidate.uuid), before != next else { return .reject }

        // A UUID denotes one immutable profile. Conflicting expiries are not recovery evidence.
        if installed == next { return current.expiry == candidate.expiry ? .alreadyInstalled : .reject }
        if installed == before && current.expiry != previous.expiry { return .reject }
        return advances(candidate.expiry, over: current.expiry) ? .install : .reject
    }
}
