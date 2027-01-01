import Foundation
import StosSign_API
import StosSign_Common

/// Only these public phase names and numeric codes are safe to add to the refresh log/UI.
enum StrataDeviceRefreshDiagnostic {
    private static let phases: Set<String> = [
        "Reading the installed profiles back", "Opening device identity", "Reading device identity",
        "Opening the app inventory", "Reading installed apps", "Opening the profile service",
        "Reading installed profiles", "Installing a profile"
    ]
    static func suffix(_ error: Error) -> String {
        let ns = error as NSError
        guard ns.domain == "StrataRefresh",
              let stage = ns.userInfo["StrataDeviceStage"] as? String, phases.contains(stage),
              let code = ns.userInfo["StrataDeviceCode"] as? NSNumber else { return "" }
        return " Device step: \(stage) (code \(code.intValue))."
    }
}

/// Mobile data is the only connection, and iOS doesn't accept the new profiles while it is on.
struct StrataMobileDataError: LocalizedError {
    var errorDescription: String? { "Almost done: Apple's new signature is ready. Now turn mobile data off for a few seconds and leave \(StrataVPN.name) on. Strata finishes by itself, then turn mobile data on again. Wi-Fi works too." }
}

/// The same with WireGuard, where turning mobile data off doesn't help: without any connection WireGuard pauses.
struct StrataWaitsForWiFi: LocalizedError {
    var errorDescription: String? { "Almost done: Apple's new signature is ready. Strata finishes on the next Wi-Fi." }
}

/// New profiles that Strata got from Apple but hasn't given to iOS yet. Getting them needs the internet; installing them
/// needs only the VPN. Keeping them lets a refresh finish later, with mobile data off, without asking Apple again.
struct StrataPreparedRefresh: Codable {
    let profiles: [Data]
    var homeApps: [StrataHomeScreenApp], notes: [String]
    let expires: Date, made: Date, folder: String, embeddedUUID: String, teamID: String, signedAppIDs: Set<String>
    var hasVerifiedHost = false
    var completedApps: Set<String> = []
    // Required identity fields deliberately invalidate unbound plans left by older builds.
    private static let file = LCPath.docPath.appendingPathComponent("Strata3/PreparedRefresh.plist")
    private static let maxBytes = 64 * 1024 * 1024
    private static let pendingKey = "StrataPreparedRefreshUntil"

    @MainActor private var matchesInstall: Bool {
        guard folder == StrataAppleAccount.installFolder, !teamID.isEmpty, !profiles.isEmpty,
              let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let embedded = StrataProfile(file: url), embedded.uuid == embeddedUUID,
              embedded.applicationIdentifier.hasPrefix(teamID + "."),
              StrataAppleAccount.shared.refreshTeamID == teamID,
              StrataRefreshPolicy.preparedIsUsable(made: made, expires: expires, folder: folder, installedFolder: StrataAppleAccount.installFolder,
                                                   installedExpiry: nil, now: Date()),
              let installed = StrataRefreshExpiry.installedExpiry() else { return false }
        // Equal expiry is ONLY valid when finishing a previously verified host phase.
        return StrataProfileRenewalPolicy.advances(expires, over: installed) || (hasVerifiedHost && expires == installed)
    }
    @MainActor static func current() -> StrataPreparedRefresh? {
        guard let bytes = try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize else { return nil }
        guard bytes > 0, bytes <= maxBytes else { forget(); return nil }
        guard let data = try? Data(contentsOf: file) else { return nil }  // device may still be locked
        guard let value = try? PropertyListDecoder().decode(Self.self, from: data) else { forget(); return nil }
        guard value.matchesInstall else {
            // A locked Keychain may temporarily hide the saved team; don't delete work just for that.
            if StrataAppleAccount.shared.refreshTeamID != nil || value.folder != StrataAppleAccount.installFolder ||
                Date().timeIntervalSince(value.made) >= StrataRefreshPolicy.preparedLasts { forget() }
            return nil
        }
        return value
    }
    @MainActor func checkCurrent() throws {
        guard matchesInstall else { throw StrataAddonError("The prepared profiles no longer match this install, account, or expiry. Start a new refresh.") }
    }
    static func invalid(_ message: String) -> StrataAddonError { forget(); return StrataAddonError(message) }
    func checkpoint() throws {
        try FileManager.default.createDirectory(at: Self.file.deletingLastPathComponent(), withIntermediateDirectories: true)
        let bytes = try PropertyListEncoder().encode(self)
        guard bytes.count <= Self.maxBytes else { throw StrataAddonError("The refresh plan is too large to save safely. Nothing further was installed.") }
        try bytes.write(to: Self.file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        LCUtils.appGroupUserDefault.set(made.addingTimeInterval(StrataRefreshPolicy.preparedLasts).timeIntervalSince1970, forKey: Self.pendingKey)
    }
    func save() { do { try checkpoint() } catch { NSLog("[Strata refresh] Couldn't save refresh progress: %@", error.localizedDescription) } }
    static func forget() { try? FileManager.default.removeItem(at: file); LCUtils.appGroupUserDefault.removeObject(forKey: pendingKey) }
}

extension StrataAppleAccount {
    /// Each call returns which exact profile bytes iOS currently has. A cached flag alone
    /// is not proof, especially after the app was killed halfway through a profile batch.
    private func hostInventory(_ state: StrataPreparedRefresh, tunnel: Tunnel) async throws -> (device: String, profiles: [StrataProfile]) {
        let result = try await Task.detached(priority: .userInitiated) { () throws -> (String, [Data]) in
            let inventory = try StrataSelfRefresh.hostRefreshInventory(team: state.teamID, identifiers: state.signedAppIDs,
                pairingFile: tunnel.pairing, address: tunnel.address, port: tunnel.port)
            guard let bytes = inventory["profiles"] as? [Data], let device = inventory["device"] as? String, !device.isEmpty else {
                throw StrataAddonError("The device did not return its identity and installed profiles.")
            }
            return (device, bytes)
        }.value
        return (result.0, result.1.compactMap(StrataProfile.init(data:)))
    }

    private func verifyHost(_ prepared: StrataPreparedRefresh, tunnel: Tunnel, report: @escaping @MainActor (String, Double) -> Void) async throws {
        var timings = StrataRefreshLog.Timings()
        defer { timings.finish("verify-host") }
        try prepared.checkCurrent()
        let proposed = prepared.profiles.compactMap(StrataProfile.init(data:))
        guard proposed.count == prepared.profiles.count, !proposed.isEmpty,
              Set(proposed.map(\.uuid)).count == proposed.count, Set(proposed.map(\.applicationIdentifier)) == prepared.signedAppIDs,
              proposed.map(\.expiration).min() == prepared.expires else { throw StrataPreparedRefresh.invalid("The prepared Strata profiles are incomplete. Start a new refresh.") }
        let signed = StrataSelfRefresh.installedEntitlements(inApp: Bundle.main.bundleURL) as? [String: [String: Any]] ?? [:]
        let appIDs = signed.values.compactMap { $0["application-identifier"] as? String }
        guard signed[""] != nil, appIDs.count == signed.count, Set(appIDs) == prepared.signedAppIDs else {
            throw StrataPreparedRefresh.invalid("Strata or an extension changed after preparation. No new profiles were submitted.")
        }
        guard let embedded = StrataProfile(file: Bundle.main.bundleURL.appendingPathComponent("embedded.mobileprovision")) else {
            throw StrataAddonError("Strata's installed profile wasn't readable. Nothing was installed.")
        }
        for (relative, entitlements) in signed {
            let previous = relative.isEmpty ? embedded : StrataProfile(file: Bundle.main.bundleURL.appendingPathComponent(relative + "/embedded.mobileprovision")) ?? embedded
            guard let appID = entitlements["application-identifier"] as? String,
                  StrataProfile.allows(previous.applicationIdentifier, appID),
                  let candidate = proposed.first(where: { $0.applicationIdentifier == appID }),
                  candidate.missing(signed: entitlements, previous: previous).isEmpty,
                  StrataProfileRenewalPolicy.advances(candidate.expiration, over: previous.expiration),
                  let leaf = StrataSelfRefresh.installedSigningCertificate(bundle: relative, inApp: Bundle.main.bundleURL),
                  StrataProfileRenewalPolicy.listsCertificate(leaf, in: candidate.certificates) else {
                throw StrataAddonError("A prepared profile no longer matches an installed signature, permission, or expiry. Nothing was installed.")
            }
        }
        try Task.checkCancellation()
        timings.mark("local-identity")
        report("Checking which Strata profiles this iPhone already has…", 0.32)
        let live = try await hostInventory(prepared, tunnel: tunnel)
        timings.mark("installed-inventory")
        var missing: [StrataProfile] = []
        for profile in proposed {
            guard UUID(uuidString: profile.uuid) != nil, profile.applicationIdentifier.hasPrefix(prepared.teamID + "."),
                  StrataProfileRenewalPolicy.listsDevices([live.device], in: profile.devices), profile.expiration > Date() else {
                throw StrataPreparedRefresh.invalid("A prepared profile is not valid for this iPhone; no new profiles were submitted.")
            }
            let existing = live.profiles.filter { $0.applicationIdentifier == profile.applicationIdentifier }
            guard !existing.contains(where: { $0.data != profile.data && ($0.uuid.caseInsensitiveCompare(profile.uuid) == .orderedSame ||
                         !StrataProfileRenewalPolicy.advances(profile.expiration, over: $0.expiration)) }) else {
                throw StrataPreparedRefresh.invalid("iOS lists a conflicting or equally recent profile for Strata. The stale plan was discarded.")
            }
            if !existing.contains(where: { $0.data == profile.data }) { missing.append(profile) }
        }
        guard !prepared.hasVerifiedHost || missing.isEmpty else {
            throw StrataPreparedRefresh.invalid("A previously verified Strata profile is no longer installed. Start a new refresh.")
        }
        // One native install at a time. A synchronous device request already in flight cannot be
        // interrupted, but cancellation never authorizes submission of the next profile.
        for (index, profile) in missing.enumerated() {
            try Task.checkCancellation()
            try prepared.checkCurrent()
            report("Installing Strata profile \(index + 1) of \(missing.count)…", 0.35 + 0.4 * Double(index) / Double(missing.count))
            let worker = Task.detached(priority: .userInitiated) {
                try Task.checkCancellation()
                try StrataSelfRefresh.installProfiles([profile.data], uuids: [profile.uuid], pairingFile: tunnel.pairing,
                                                      address: tunnel.address, port: tunnel.port) { _, _ in }
            }
            do {
                try await withTaskCancellationHandler(operation: { try await worker.value }, onCancel: { worker.cancel() })
            } catch {
                // A transport failure does not prove that the phone rejected the write.
                // Keep the prepared plan and require a fresh, exact installed-device read on retry.
                if error is CancellationError || Task.isCancelled { throw CancellationError() }
                StrataRefreshLog.add("host: iPhone profile submission or first readback did not confirm")
                throw StrataAddonError("This iPhone didn't confirm Strata profile \(index + 1) of \(missing.count). It may already be installed. The next refresh checks what's on this iPhone before sending a profile again." + StrataDeviceRefreshDiagnostic.suffix(error))
            }
        }
        timings.mark("install-and-initial-readback")
        // After the last submitted request reconcile before acting on cancellation. No mutation here.
        if !missing.isEmpty {
            report("Verifying the exact Strata profiles on this iPhone…", 0.78)
            let readback: (device: String, profiles: [StrataProfile])
            do { readback = try await hostInventory(prepared, tunnel: tunnel) }
            catch {
                if error is CancellationError || Task.isCancelled { throw CancellationError() }
                StrataRefreshLog.add("host: exact installed profile readback failed")
                throw StrataAddonError("The iPhone accepted the profile request, but Strata couldn't finish verifying the installed profiles. Refresh is not confirmed." + StrataDeviceRefreshDiagnostic.suffix(error))
            }
            guard live.device == readback.device, proposed.allSatisfy({ candidate in readback.profiles.contains { $0.data == candidate.data } }) else {
                throw StrataAddonError("iOS did not return every exact Strata profile; refresh is not confirmed.")
            }
        }
        timings.mark("final-exact-readback")
    }

    /// Gives the prepared profiles to iOS through the VPN. The host and apps are separate
    /// checkpoints so an app failure can be retried without requesting a second host renewal.
    func installPrepared(_ prepared: StrataPreparedRefresh, tunnel: Tunnel, report: @escaping @MainActor (String, Double) -> Void) async throws -> String {
        var timings = StrataRefreshLog.Timings()
        defer { timings.finish("apply") }
        var state = prepared
        let recovering = state.hasVerifiedHost
        let refresh = StrataAutoRefresh.shared
        try Task.checkCancellation()
        await refresh.networkKnown()
        report("Connecting through \(StrataVPN.name)…", 0.3)
        let mobileOnly = refresh.mobileOnly
        let answers = mobileOnly ? false : await StrataAutoRefresh.tunnelAnswers(within: 12)
        try Task.checkCancellation()
        switch StrataRefreshPolicy.installStep(mobileOnly: mobileOnly, tunnelAnswers: answers) {
        case .needsMobileDataOff where StrataVPN.usesWireGuard: throw StrataWaitsForWiFi()
        case .needsMobileDataOff: throw StrataMobileDataError()
        case .needsVPN: throw StrataAddonError("Apple's new profiles are ready. Connect \(StrataVPN.name) to finish.")
        case .install: break
        }
        timings.mark("network-and-tunnel")
        try await verifyHost(state, tunnel: tunnel, report: report)
        timings.mark("host-install-and-readback")
        state.hasVerifiedHost = true
        try state.checkCurrent()
        try state.checkpoint()
        StrataRenewedExpiry.record(state.expires)
        try Task.checkCancellation()
        report("Refreshing your Home Screen apps…", 0.85)

        // Complete any queued, already signed profiles first. This part needs no internet.
        func applyQueued() async throws -> [String] {
            guard !state.homeApps.isEmpty else { return [] }
            try state.checkCurrent()
            try Task.checkCancellation()
            let requested = Set(state.homeApps.map(\.id))
            let result = await applyHomeScreenProfiles(state.homeApps, tunnel: tunnel)
            state.completedApps.formUnion(result.installed)
            state.homeApps = result.retry
            var problems = result.problems
            let unresolved = requested.subtracting(result.installed).subtracting(result.retry.map(\.id))
            if !unresolved.isEmpty {
                if problems.isEmpty { problems.append("Some Home Screen app profiles could not be verified.") }
                // These IDs need fresh device discovery/planning instead of replaying the same profile.
                state.notes = Array(Set(state.notes + problems)).sorted()
            }
            try state.checkCurrent()
            try state.checkpoint()  // preserve any confirmed effects even if the caller cancelled
            try Task.checkCancellation()
            return problems
        }

        var failures = try await applyQueued()
        timings.mark("app-verification-install-and-readback")
        if recovering, state.homeApps.isEmpty, !state.notes.isEmpty, failures.isEmpty {
            // Discovery/portal may have been unavailable on cellular during the initial preparation.
            // Re-plan only the apps; the verified host never depends on Apple issuing yet another newer profile.
            try Task.checkCancellation()
            report("Strata is verified. Checking the Apple account for the remaining Home Screen apps…", 0.86)
            // A later failure restoring Apple's session is not a failure of the verified iPhone write.
            let (session, team): (AppleAPISession, Team)
            do { (session, team) = try await activeSession() }
            catch {
                if error is CancellationError || Task.isCancelled { throw CancellationError() }
                StrataRefreshLog.add("remaining-apps: Apple session was not restored")
                throw StrataAddonError("Strata's own profiles are verified. The remaining Home Screen apps couldn't restore the Apple session. " + error.localizedDescription)
            }
            guard team.identifier == state.teamID else { throw StrataAddonError("Sign in with the team that prepared this refresh.") }
            let listed: [[String: Any]]
            do { listed = try await registeredAppIDs(session: session, team: team) }
            catch {
                if error is CancellationError || Task.isCancelled { throw CancellationError() }
                throw StrataAddonError("Strata's own profiles are verified. The remaining Home Screen apps couldn't verify Apple's App ID inventory. " + error.localizedDescription)
            }
            let plan = RenewalPlan(session: session, team: team, bundles: [:], profiles: [:], registered: listed)
            let next = await prepareHomeScreenApps(plan: plan, excluding: state.completedApps) { report($0, 0.85) }
            try Task.checkCancellation()
            try state.checkCurrent()
            state.homeApps = next.apps; state.notes = next.problems
            try state.checkpoint()
            failures = try await applyQueued()
        }
        try Task.checkCancellation()
        let outstanding = Array(Set(failures + state.notes)).sorted()
        guard outstanding.isEmpty, state.homeApps.isEmpty else {
            throw StrataAddonError("Strata's profile is verified. Some Home Screen apps still need attention. " + outstanding.joined(separator: " "))
        }
        StrataPreparedRefresh.forget()
        return "Refreshed and verified Strata and \(state.completedApps.count) Home Screen app profile(s). Strata works until \(state.expires.formatted(date: .abbreviated, time: .shortened))."
    }
}

/// When each part of a refresh happened, for finding out why one didn't finish. Holds no account details.
enum StrataRefreshLog {
    /// Monotonic, device-local and bounded. All labels are static literals, never account or app data.
    @MainActor struct Timings {
        private let start: TimeInterval
        private var previous: TimeInterval
        private var segments: [String] = []
        init() {
            let now = ProcessInfo.processInfo.systemUptime
            self.start = now; self.previous = now
        }
        mutating func mark(_ stage: StaticString) {
            let now = ProcessInfo.processInfo.systemUptime
            segments.append("\(stage)=\(Int((now - previous) * 1000))ms")
            previous = now
        }
        func finish(_ operation: StaticString) {
            let now = ProcessInfo.processInfo.systemUptime
            let total = Int((now - start) * 1000), tail = Int((now - previous) * 1000)
            StrataRefreshLog.add("timing \(operation): " + (segments + ["remaining=\(tail)ms", "total=\(total)ms"]).joined(separator: " "))
        }
    }
    private static let file = LCPath.docPath.appendingPathComponent("Strata3/RefreshLog.txt")
    @MainActor static func add(_ event: String) {
        let format = DateFormatter(); format.locale = Locale(identifier: "en_US_POSIX"); format.dateFormat = "yyyy-MM-dd HH:mm:ss.S"
        var lines = (try? String(contentsOf: file, encoding: .utf8))?.split(separator: "\n").map(String.init) ?? []
        lines.append(format.string(from: Date()) + " " + event)
        try? FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? Data(lines.suffix(200).joined(separator: "\n").utf8).write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}
