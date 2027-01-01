import SwiftUI
import UniformTypeIdentifiers
import StosSign_API
import StosSign_Common

// Installing from this iPhone, through the VPN, with the signed-in Apple account:
// a newer Strata over this one, and other apps on the Home Screen.

/// What an .ipa holds, read before anything is unpacked.
struct StrataPackage {
    let file: URL
    let info: [String: Any]
    let unpackedSize: UInt64
    /// Shared app groups it asks for, and whether its code mentions one without asking. See StrataAppPackage.
    let appGroups: [String], mentionsAppGroup: Bool
    /// Why it may not work on the Home Screen, or nil.
    var warning: String? { StrataPackagePolicy.appGroupWarning(name: name, groups: appGroups, mentioned: mentionsAppGroup) }
    var identifier: String { info["CFBundleIdentifier"] as? String ?? "" }
    var name: String { info["CFBundleDisplayName"] as? String ?? info["CFBundleName"] as? String ?? identifier }
    var version: String { info["CFBundleShortVersionString"] as? String ?? "" }
    var isStrata: Bool { StrataPackagePolicy.isStrata(info) }
    var strataRevision: Int { (info["StrataRevision"] as? NSNumber)?.intValue ?? 0 }
    var strataVersion: String { "\(info["StrataMarketingVersion"] as? String ?? version) (r\(strataRevision))" }

    static func read(_ file: URL) async throws -> StrataPackage {
        try await Task.detached(priority: .userInitiated) {
            let scoped = file.startAccessingSecurityScopedResource(); defer { if scoped { file.stopAccessingSecurityScopedResource() } }
            var size: UInt64 = 0
            let info = try StrataAppPackage.info(ofIPA: file, unpackedSize: &size)
            var mentioned = ObjCBool(false)
            let groups = StrataPackagePolicy.isStrata(info as? [String: Any] ?? [:]) ? [] : StrataAppPackage.appGroups(ofIPA: file, info: info, mentioned: &mentioned)
            return StrataPackage(file: file, info: info as? [String: Any] ?? [:], unpackedSize: size, appGroups: groups, mentionsAppGroup: mentioned.boolValue)
        }.value
    }
    func checkSpace() throws {
        let free = try? URL(fileURLWithPath: NSHomeDirectory()).resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey]).volumeAvailableCapacityForImportantUsage
        let needed = StrataPackagePolicy.spaceNeeded(unpacked: unpackedSize)
        if let free, free < needed { throw StrataAddonError("Installing needs about \(ByteCountFormatter.string(fromByteCount: needed, countStyle: .file)) of free space for a moment; \(ByteCountFormatter.string(fromByteCount: free, countStyle: .file)) is free.") }
    }
}

/// An app Strata put on the Home Screen, kept so it can be refreshed together with Strata.
struct StrataHomeScreenApp: Codable, Identifiable {
    let id: String   // bundle ID on this account
    var name: String, version: String
    /// The newest profile installed for it, and the certificate it is signed with (DER).
    var profile: Data, certificate: Data
    var problem: String?
    // Optional for compatibility with existing tracked-app and prepared-refresh plists.
    // Only the pending queue needs the baseline. Only live inventory supplies signing evidence.
    var preparedFromUUID: String?
    var preparedFromExpiry: Date?
    var signedEntitlements: Data?
    // Opt-in only, for devices that provide OS metadata but cannot expose another
    // app's code signature. These pin the installation selected by the user;
    // they are continuity evidence, not independent signer or extension proof.
    var profileOnlyCompatibility: Bool?
    var installInstance: String?
    var installBuild: String?
    var installEntitlements: Data?
    var installSignerIdentity: String?
    /// Persistence-only selection identity. A new compatibility enrollment must
    /// invalidate an earlier prepared request even if the ID and certificate match.
    func matchesSelection(_ other: StrataHomeScreenApp) -> Bool {
        id == other.id && certificate == other.certificate &&
        profileOnlyCompatibility == other.profileOnlyCompatibility &&
        (profileOnlyCompatibility != true || version == other.version) &&
        installInstance == other.installInstance && installBuild == other.installBuild &&
        installEntitlements == other.installEntitlements && installSignerIdentity == other.installSignerIdentity
    }
    var expires: Date? { StrataProfile(data: profile)?.expiration }
}
@MainActor final class StrataHomeScreenApps: ObservableObject {
    static let shared = StrataHomeScreenApps()
    @Published private(set) var apps: [StrataHomeScreenApp]
    private static let file = LCPath.docPath.appendingPathComponent("Strata3/HomeScreenApps.plist")
    private init() { apps = (try? PropertyListDecoder().decode([StrataHomeScreenApp].self, from: Data(contentsOf: Self.file))) ?? [] }
    func update(_ app: StrataHomeScreenApp) {
        var record = app
        record.preparedFromUUID = nil; record.preparedFromExpiry = nil; record.signedEntitlements = nil
        apps.removeAll { $0.id == record.id }; apps.append(record)
        apps.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        save()
    }
    /// Async refresh operations must never add back an app that was removed in the meantime.
    @discardableResult func updateIfTracked(_ app: StrataHomeScreenApp) -> Bool {
        guard apps.contains(where: { $0.matchesSelection(app) }) else { return false }
        update(app)
        return true
    }
    func note(_ problem: String, for app: StrataHomeScreenApp) {
        if var record = apps.first(where: { $0.matchesSelection(app) }) {
            record.problem = problem; updateIfTracked(record)
        }
    }
    func forget(_ id: String) { apps.removeAll { $0.id == id }; save() }
    private func save() {
        do {
            try FileManager.default.createDirectory(at: Self.file.deletingLastPathComponent(), withIntermediateDirectories: true)
            // Background refreshes read it while the iPhone is locked.
            try PropertyListEncoder().encode(apps).write(to: Self.file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch { NSLog("[Strata install] The list of Home Screen apps couldn't be saved: %@", error.localizedDescription) }
    }
}

extension StrataAppleAccount {
    private nonisolated static var workFolder: URL { FileManager.default.temporaryDirectory.appendingPathComponent("StrataInstall", isDirectory: true) }

    // MARK: Updating Strata

    /// Signs a newer Strata with this install's identity and installs it over this one. Apps and data stay.
    func updateStrata(_ package: StrataPackage) async throws -> String {
        try await exclusively {
            guard package.isStrata else { throw StrataAddonError("This isn't a Strata package.") }
            try package.checkSpace()
            let tunnel = try Tunnel.configured()
            guard await StrataAutoRefresh.tunnelReachable() else { throw StrataAddonError("Connect \(StrataVPN.name) first.") }
            let plan = try await planRenewal { self.progress($0, $1) }
            guard let identity = [StrataIdentity.pending(), StrataIdentity.current()].compactMap({ $0 }).first(where: plan.covers) else {
                throw StrataAddonError("There is no valid certificate on this iPhone to sign the update with. Tap Create a certificate in Apple Account & Signing, then try again.")
            }
            guard let main = plan.mainProfile else { throw StrataAddonError("Strata's new profile is missing. Nothing was changed.") }
            let installed = plan.bundles, profiles = plan.profiles, work = Self.workFolder
            defer { try? FileManager.default.removeItem(at: work) }
            let homeProblems = await renewHomeScreenApps(plan: plan, tunnel: tunnel) { self.progress($0, 0.25) }
            if !homeProblems.isEmpty { StrataRefreshLog.add("Update: some selected Home Screen profiles were not verified") }
            try Task.checkCancellation()
            progress("Unpacking Strata \(package.strataVersion)…", 0.3)
            let ipa = try await Task.detached(priority: .userInitiated) { () throws -> URL in
                let folder = work.appendingPathComponent("ipa", isDirectory: true), file = package.file
                let scoped = file.startAccessingSecurityScopedResource(); defer { if scoped { file.stopAccessingSecurityScopedResource() } }
                let app = try StrataAppPackage.unpackIPA(file, into: folder) { _ in }
                let entitlements = try StrataSelfRefresh.adoptInstalledIdentity(inApp: app)
                Task { @MainActor in self.progress("Signing Strata \(package.strataVersion)…", 0.35) }
                // Extensions this Strata doesn't have yet share its main App ID.
                let byBundle = entitlements.reduce(into: [String: Data]()) { $0[$1.key] = (installed[$1.key].flatMap { profiles[$0.appID] } ?? main).data }
                try StrataSelfRefresh.signApp(app, p12: identity.p12, password: identity.password, profiles: byBundle, entitlements: entitlements, work: work)
                let signed = work.appendingPathComponent("Strata.ipa")
                try StrataAppPackage.packPayload(in: folder, toIPA: signed)
                return signed
            }.value
            try Task.checkCancellation()
            try await replaceStrata(with: ipa, profile: main.uuid, updatedFrom: StrataVersion.display, tunnel: tunnel) { self.progress($0, 0.45 + $1 * 0.55) }
            return "iOS accepted the Strata \(package.strataVersion) update. Reopen Strata to verify the replacement." + (homeProblems.isEmpty ? "" : " " + homeProblems.joined(separator: " "))
        }
    }

    // MARK: Installing another app

    func installOnHomeScreen(_ package: StrataPackage, extensions: Bool, extraMemory: Bool) async throws -> String {
        try await exclusively {
            guard !package.isStrata else { throw StrataAddonError("This is Strata itself. Use Update Strata.") }
            guard !StrataPackagePolicy.requires(newerThan: UIDevice.current.systemVersion, minimum: package.info["MinimumOSVersion"] as? String) else {
                throw StrataAddonError("\(package.name) needs iOS \(package.info["MinimumOSVersion"] as? String ?? "") or later.")
            }
            try package.checkSpace()
            let tunnel = try Tunnel.configured()
            guard await StrataAutoRefresh.tunnelReachable() else { throw StrataAddonError("Connect \(StrataVPN.name) first.") }
            guard let identity = StrataIdentity.current(), let certificate = identity.certificate else {
                throw StrataAddonError("There is no certificate to sign apps with yet. See Apple Account & Signing.")
            }
            progress("Signing in to Apple…", 0.02)
            let (session, team) = try await activeSession()
            let identifier = StrataPackagePolicy.identifier(original: package.identifier, team: team.identifier)
            // Never over Strata or one of its extensions.
            guard let own = Bundle.main.bundleIdentifier, identifier != own, !identifier.hasPrefix(own + ".") else {
                throw StrataAddonError("This app has Strata's own ID, so installing it would replace Strata. Add it inside Strata instead.")
            }

            let work = Self.workFolder, folder = work.appendingPathComponent("ipa", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: work) }
            progress("Unpacking \(package.name)…", 0.05)
            // Before Apple is asked for anything: a package that can't be used shouldn't cost an App ID.
            let app = try await Task.detached(priority: .userInitiated) { () throws -> URL in
                let file = package.file
                let scoped = file.startAccessingSecurityScopedResource(); defer { if scoped { file.stopAccessingSecurityScopedResource() } }
                let app = try StrataAppPackage.unpackIPA(file, into: folder) { fraction in Task { @MainActor in self.progress("Unpacking \(package.name)…", 0.05 + fraction * 0.15) } }
                guard !StrataAppPackage.isEncrypted(app) else { throw StrataAddonError("\(package.name) is still encrypted by the App Store, so it can't be signed. It needs a decrypted package.") }
                try Self.prepare(app, original: package.identifier, identifier: identifier, extensions: extensions)
                return app
            }.value
            try Task.checkCancellation()

            progress("Registering the app with Apple…", 0.22)
            let listed = try await registeredAppIDs(session: session, team: team)
            let profile = try await appProfile(identifier: identifier, name: package.name, extraMemory: extraMemory, listed: listed, session: session, team: team)
            guard profile.certificates.contains(certificate) else {
                throw StrataAddonError("Apple no longer accepts the certificate on this iPhone. Create one in Apple Account & Signing, refresh Strata, then try again.")
            }
            guard StrataThisDevice.isListed(in: profile.devices) else {
                throw StrataAddonError("Apple's profile for this app doesn't list this iPhone, so it wasn't installed.")
            }

            progress("Signing \(package.name)…", 0.3)
            let ipa = try await Task.detached(priority: .userInitiated) { () throws -> URL in
                try StrataSelfRefresh.signOtherApp(app, p12: identity.p12, password: identity.password, profile: profile.data,
                                                   applicationIdentifier: team.identifier + "." + identifier, work: work)
                let signed = work.appendingPathComponent("App.ipa")
                try StrataAppPackage.packPayload(in: folder, toIPA: signed)
                try? FileManager.default.removeItem(at: folder)   // frees the space before iOS makes its copy
                return signed
            }.value
            try Task.checkCancellation()
            do { try await self.install(ipa, replacingStrata: false, tunnel: tunnel) { self.progress($0, 0.45 + $1 * 0.55) } } catch {
                throw StrataAddonError(StrataPackagePolicy.explain(installError: error.localizedDescription))
            }
            StrataHomeScreenApps.shared.update(StrataHomeScreenApp(id: identifier, name: package.name, version: package.version, profile: profile.data, certificate: certificate))
            return "\(package.name) is on your Home Screen and selected for refresh."
        }
    }

    /// The app's own files: new ID, and without what can't work in a copy signed here.
    private nonisolated static func prepare(_ app: URL, original: String, identifier: String, extensions: Bool) throws {
        let files = FileManager.default
        for name in ["_CodeSignature", "SC_Info", "Watch", "com.apple.WatchPlaceholder", "AppClips", "embedded.mobileprovision"] + (extensions ? [] : ["PlugIns", "Extensions"]) {
            let item = app.appendingPathComponent(name)
            if files.fileExists(atPath: item.path) { try files.removeItem(at: item) }
        }
        try edit(app) { $0["CFBundleIdentifier"] = identifier; $0["UISupportedDevices"] = nil }
        for folder in ["PlugIns", "Extensions"] {
            for item in (try? files.contentsOfDirectory(at: app.appendingPathComponent(folder), includingPropertiesForKeys: nil)) ?? [] where item.pathExtension == "appex" {
                let current = NSDictionary(contentsOf: item.appendingPathComponent("Info.plist"))?["CFBundleIdentifier"] as? String ?? ""
                if let new = StrataPackagePolicy.extensionIdentifier(current, original: original, new: identifier) { try edit(item) { $0["CFBundleIdentifier"] = new } }
                else { try files.removeItem(at: item) }   // iOS refuses the app with an extension that isn't named after it
            }
        }
    }
    private nonisolated static func edit(_ bundle: URL, _ change: (inout [String: Any]) -> Void) throws {
        let file = bundle.appendingPathComponent("Info.plist")
        guard var info = try PropertyListSerialization.propertyList(from: Data(contentsOf: file), format: nil) as? [String: Any] else { throw StrataAddonError("The app's Info.plist can't be read.") }
        change(&info)
        try PropertyListSerialization.data(fromPropertyList: info, format: .binary, options: 0).write(to: file, options: .atomic)
    }

    /// The App ID's profile, registering the App ID first when Apple doesn't have it (any more).
    private func appProfile(identifier: String, name: String, extraMemory: Bool, baseline: Date? = nil, beforeMutation: () throws -> Void = {}, listed: [[String: Any]], session: AppleAPISession, team: Team) async throws -> StrataProfile {
        try Task.checkCancellation()
        var item = try AppleResponseDecoder.exactAppID(in: listed, matching: identifier)
        let appIDName = StrataPackagePolicy.appIDName(name)
        if item == nil {
            try beforeMutation()
            let reply = try await portal("ios/addAppId", ["identifier": identifier, "name": appIDName], session: session, team: team)
            item = try AppleResponseDecoder.returnedAppID(in: reply, matching: identifier, existing: listed)
        }
        guard let id = item?["appIdId"] as? String else { throw AppleResponseFailure(operation: .appIDs, reason: .invalidFields) }
        try Task.checkCancellation()
        var profile = try await freshProfile(id, bundleID: identifier, always: false, baseline: baseline, beforeMutation: beforeMutation, session: session, team: team)
        let memoryKey = "com.apple.developer.kernel.increased-memory-limit"
        if extraMemory, profile.entitlements[memoryKey] == nil {
            try Task.checkCancellation()
            try beforeMutation()
            _ = try await AppleAPI.shared.updateAppID(AppID(name: appIDName, identifier: id, bundleIdentifier: identifier, expirationDate: nil, features: [:]),
                                                      capabilities: ["INCREASED_MEMORY_LIMIT"], team: team, session: session)
            try Task.checkCancellation()
            profile = try await freshProfile(id, bundleID: identifier, always: true, beforeMutation: beforeMutation, session: session, team: team)
        }
        guard profile.applicationIdentifier == team.identifier + "." + identifier, profile.expiration > Date() else { throw StrataAddonError("Apple's profile for \(name) can't be used.") }
        return profile
    }

    @MainActor private final class InstallProgressState {
        var open = true, news = ProcessInfo.processInfo.systemUptime, fraction = 0.0, step = ""
    }

    /// iOS may still be copying or installing the IPA during long gaps between progress
    /// messages. Silence is not a result: keep the staging files and exclusive job ownership
    /// until the native call returns. An already submitted installation cannot be withdrawn.
    func install(_ ipa: URL, replacingStrata: Bool, tunnel: Tunnel, report: @escaping @MainActor (String, Double) -> Void) async throws {
        try Task.checkCancellation()
        let state = InstallProgressState()
        let progress: @MainActor (Double, String) -> Void = { now, text in
            guard state.open else { return }
            state.news = ProcessInfo.processInfo.systemUptime; state.fraction = now; state.step = text
            report(text, now)
        }
        let watch = Task { @MainActor in
            var lastStallNotice = 0
            while (try? await Task.sleep(nanoseconds: 1_000_000_000)) != nil {
                guard state.open else { return }
                let quiet = Int(ProcessInfo.processInfo.systemUptime - state.news)
                if quiet >= 300 {
                    if quiet - lastStallNotice >= 30 {
                        lastStallNotice = quiet
                        report("No iOS progress for \(quiet / 60) min. The installation is still pending. Don't start another install or remove the pairing file.", state.fraction)
                    }
                } else {
                    lastStallNotice = 0
                    if quiet >= 5, !replacingStrata { report("\(state.step) Waiting for iOS (\(quiet) s)", state.fraction) }
                }
            }
        }
        defer { state.open = false; watch.cancel() }
        let worker = Task.detached(priority: .userInitiated) {
            try Task.checkCancellation()
            try StrataSelfRefresh.installIPA(ipa, replacingStrata: replacingStrata, pairingFile: tunnel.pairing,
                                             address: tunnel.address, port: tunnel.port) { now, text in
                Task { @MainActor in progress(now, text) }
            }
        }
        // Cancellation can prevent entry into the native call. After entry the callback API
        // has no safe abort: let it finish and report its real result before releasing the lock.
        try await withTaskCancellationHandler(operation: { try await worker.value }, onCancel: { worker.cancel() })
    }

    // MARK: Refreshing the installed apps

    /// New profiles for the apps Strata put on the Home Screen. A problem with one of them never stops Strata's own refresh.
    func renewHomeScreenApps(plan: RenewalPlan, tunnel: Tunnel, report: (String) -> Void) async -> [String] {
        let prepared = await prepareHomeScreenApps(plan: plan, report: report)
        return await installHomeScreenProfiles(prepared.apps, tunnel: tunnel) + prepared.problems
    }
    private typealias ProfileRule = StrataProfileRenewalPolicy
    private typealias Evidence = (profile: StrataProfile, signed: [String: Any])

    private func pairedDevice(_ tunnel: Tunnel) async throws -> String {
        try Task.checkCancellation()
        return try await Task.detached(priority: .userInitiated) {
            try StrataSelfRefresh.deviceIdentifier(pairingFile: tunnel.pairing, address: tunnel.address, port: tunnel.port)
        }.value
    }

    /// An entry in our plist, or a certificate listed in a provision, is not proof of the
    /// installed binary's signer. Discovery returns only entries with independent live evidence.
    private func evidence(for tracked: StrataHomeScreenApp, in found: [StrataHomeScreenApp],
                          team: String, device: String) throws -> Evidence {
        let matches = found.filter { $0.id == tracked.id }
        guard matches.count == 1, let app = matches.first, app.certificate == tracked.certificate,
              let profile = StrataProfile(data: app.profile), UUID(uuidString: profile.uuid) != nil,
              let bytes = app.signedEntitlements,
              let signed = try PropertyListSerialization.propertyList(from: bytes, format: nil) as? [String: Any],
              profile.applicationIdentifier == team + "." + app.id,
              signed["application-identifier"] as? String == profile.applicationIdentifier,
              signed["com.apple.developer.team-identifier"] as? String == team,
              profile.entitlements["com.apple.developer.team-identifier"] as? String == team,
              ProfileRule.listsCertificate(app.certificate, in: profile.certificates),
              ProfileRule.listsDevices([device], in: profile.devices),
              signed.allSatisfy({ StrataProfile.allows(profile.entitlements[$0.key], $0.value) })
        else { throw StrataAddonError("the installed app, its signer or its permissions could not be verified on this iPhone.") }
        return (profile, signed)
    }

    /// Decode the scoped preparation batch just once. If even one raw profile cannot
    /// be assigned safely, do NOT guess its App ID: fall back to fresh individual inventories.
    private struct PreparationInventory {
        let raw: [String: Any]
        let profiles: [StrataProfile]
        init?(_ raw: [String: Any]) {
            guard let bytes = raw["profiles"] as? [Data] else { return nil }
            let decoded = bytes.compactMap(StrataProfile.init(data:))
            guard decoded.count == bytes.count else { return nil }
            self.raw = raw; self.profiles = decoded
        }
    }

    private struct CompatibilityContinuityError: LocalizedError {
        let message: String
        init(_ message: String) { self.message = message }
        var errorDescription: String? { message }
    }

    /// Compatibility mode is a separate, explicitly enrolled path. It cannot be
    /// selected by failed strict discovery, by a cached candidate, or by a guessed
    /// certificate. The OS's display signer is only an additional continuity
    /// check; the certificate is pinned from the chosen, exact one-cert profile.
    private func continuityEvidence(for tracked: StrataHomeScreenApp, team: String, device: String,
                                    tunnel: Tunnel, recovery: Data? = nil,
                                    preparing snapshot: PreparationInventory? = nil) async throws -> Evidence {
        try Task.checkCancellation()
        guard tracked.profileOnlyCompatibility == true,
              let instance = tracked.installInstance, !instance.isEmpty,
              let build = tracked.installBuild, !build.isEmpty,
              let displaySigner = tracked.installSignerIdentity, !displaySigner.isEmpty,
              let pinned = tracked.installEntitlements,
              let baselineEnts = try? PropertyListSerialization.propertyList(from: pinned, format: nil) as? [String: Any],
              !tracked.certificate.isEmpty,
              let baseline = StrataProfile(data: tracked.profile),
              baseline.applicationIdentifier == team + "." + tracked.id,
              baseline.certificates == [tracked.certificate],
              ProfileRule.listsDevices([device], in: baseline.devices),
              baseline.entitlements["com.apple.developer.team-identifier"] as? String == team
        else { throw CompatibilityContinuityError("the profile-only enrollment no longer has a valid continuity baseline. It was not refreshed.") }

        let inventory: [String: Any]
        if let snapshot {
            inventory = snapshot.raw
        } else {
            // Each apply/retry must re-observe this exact app (NOT the preparation snapshot).
            inventory = try await Task.detached(priority: .userInitiated) {
                try StrataSelfRefresh.legacyRefreshInventory(team: team, only: [tracked.id],
                    pairingFile: tunnel.pairing, address: tunnel.address, port: tunnel.port)
            }.value
        }
        try Task.checkCancellation()
        guard inventory["profilesComplete"] as? Bool == true,
              let paired = inventory["device"] as? String,
              ProfileRule.listsDevices([device], in: [paired]),
              let rows = inventory["apps"] as? [[String: Any]],
              let profiles = inventory["profiles"] as? [Data]
        else { throw CompatibilityContinuityError("the profile-only inventory couldn't be read safely.") }

        let matches = rows.filter { ($0["id"] as? String)?.lowercased() == tracked.id.lowercased() }
        guard matches.count == 1, let row = matches.first, row["id"] as? String == tracked.id,
              row["bundleInstance"] as? String == instance,
              row["version"] as? String == tracked.version,
              row["buildVersion"] as? String == build,
              row["signerIdentity"] as? String == displaySigner,
              let signed = row["osEntitlements"] as? [String: Any],
              NSDictionary(dictionary: signed).isEqual(to: baselineEnts),
              signed["application-identifier"] as? String == baseline.applicationIdentifier,
              signed["com.apple.developer.team-identifier"] as? String == team,
              signed.allSatisfy({ StrataProfile.allows(baseline.entitlements[$0.key], $0.value) })
        else { throw CompatibilityContinuityError("the selected installation or its OS signing metadata changed. Import again only after verifying the app.") }
        // When the strict signer is now available, require it to agree. If the
        // static check reports a real failure rather than unavailable access,
        // even this explicitly limited path stops.
        if let actual = row["certificate"] as? Data {
            guard actual == tracked.certificate else { throw CompatibilityContinuityError("the installed signing certificate changed.") }
        } else if row["continuityAllowed"] as? Bool != true {
            throw CompatibilityContinuityError("the installed app no longer qualifies for profile-only compatibility.")
        }

        let allDecoded = snapshot?.profiles ?? profiles.compactMap { StrataProfile(data: $0) }
        guard !allDecoded.isEmpty, allDecoded.count == profiles.count else {
            throw CompatibilityContinuityError("one or more relevant installed profiles could not be read.")
        }
        // The scoped bridge also returns related and covering wildcard profiles.
        // We don't know that nested code is absent; a different related profile
        // is ambiguous evidence. Keep all eligible certificates and permissions
        // identical to the expressly selected baseline, not merely the app ID.
        let decoded = snapshot == nil ? allDecoded : allDecoded.filter {
            $0.applicationIdentifier == baseline.applicationIdentifier ||
            StrataLegacyRefreshPolicy.conflicts(profileAppID: $0.applicationIdentifier, exactAppID: baseline.applicationIdentifier)
        }
        guard !decoded.isEmpty, decoded.allSatisfy({ $0.applicationIdentifier == baseline.applicationIdentifier &&
            $0.certificates == [tracked.certificate] && UUID(uuidString: $0.uuid) != nil &&
            ProfileRule.listsDevices([device], in: $0.devices) &&
            NSDictionary(dictionary: $0.entitlements).isEqual(to: baseline.entitlements) })
        else { throw CompatibilityContinuityError("a related, wildcard or incompatible signing profile appeared. No profile was installed.") }
        let groups = Dictionary(grouping: decoded, by: { $0.uuid.uppercased() })
        guard groups.values.allSatisfy({ list in list.allSatisfy { $0.data == list[0].data } }),
              let maxExpiry = decoded.map({ $0.expiration }).max() else {
            throw CompatibilityContinuityError("installed profile identity is ambiguous.")
        }
        let latest = decoded.filter { $0.expiration == maxExpiry }
        guard let profile = latest.first, latest.allSatisfy({ $0.data == profile.data }),
              profile.data == baseline.data || profile.data == recovery else {
            throw CompatibilityContinuityError("the selected profile is no longer the exact known profile on this iPhone.")
        }
        return (profile, signed)
    }

    private func decision(_ candidate: StrataProfile, tracked: StrataHomeScreenApp, team: String,
                          device: String, live: Evidence, baseline: ProfileRule.Version) -> ProfileRule.Decision {
        let compatibility = tracked.profileOnlyCompatibility == true
        if compatibility && (candidate.certificates != [tracked.certificate] ||
            !NSDictionary(dictionary: candidate.entitlements).isEqual(to: live.profile.entitlements)) { return .reject }
        return ProfileRule.evaluate(teamID: team, bundleID: tracked.id,
            signedAppID: live.signed["application-identifier"] as? String ?? "", candidateAppID: candidate.applicationIdentifier,
            deviceMatches: ProfileRule.listsDevices([device], in: candidate.devices),
            certificateMatches: ProfileRule.listsCertificate(tracked.certificate, in: candidate.certificates),
            entitlementsMatch: candidate.entitlements["com.apple.developer.team-identifier"] as? String == team &&
                live.signed.allSatisfy { StrataProfile.allows(candidate.entitlements[$0.key], $0.value) },
            previous: baseline, current: .init(uuid: live.profile.uuid, expiry: live.profile.expiration),
            candidate: .init(uuid: candidate.uuid, expiry: candidate.expiration), now: Date())
    }

    func prepareHomeScreenApps(plan: RenewalPlan, report: (String) -> Void) async -> (apps: [StrataHomeScreenApp], problems: [String]) {
        await prepareHomeScreenApps(plan: plan, excluding: [], report: report)
    }

    func prepareHomeScreenApps(plan: RenewalPlan, excluding confirmed: Set<String>, report: (String) -> Void) async -> (apps: [StrataHomeScreenApp], problems: [String]) {
        let store = StrataHomeScreenApps.shared, team = plan.team.identifier
        let selected = store.apps.filter { !confirmed.contains($0.id) }
        guard !selected.isEmpty else { return ([], []) }
        guard team == StrataInstallSigning.current.teamID else {
            return ([], ["Selected Home Screen apps weren't refreshed: the signing team does not match this installation."])
        }
        report("Checking selected Home Screen apps…")
        let inventory: [StrataHomeScreenApp], snapshot: PreparationInventory?, device: String, tunnel: Tunnel
        var timings = StrataRefreshLog.Timings()
        defer { timings.finish("prepare-apps") }
        do {
            tunnel = try Tunnel.configured()
            let ids = Set(selected.map(\.id))
            let batch = try await Task.detached(priority: .userInitiated) {
                try Task.checkCancellation()
                return try StrataSelfRefresh.legacyRefreshInventory(team: team, only: ids,
                    pairingFile: tunnel.pairing, address: tunnel.address, port: tunnel.port)
            }.value
            try Task.checkCancellation()
            guard let liveDevice = batch["device"] as? String, StrataLegacyRefreshPolicy.deviceKey(liveDevice) != nil else {
                throw StrataAddonError("The paired iPhone's identity could not be verified.")
            }
            device = liveDevice
            snapshot = selected.contains(where: { $0.profileOnlyCompatibility == true }) ? PreparationInventory(batch) : nil
            let strictIDs = Set(selected.filter { $0.profileOnlyCompatibility != true }.map(\.id))
            inventory = strictIDs.isEmpty ? [] : try StrataLegacyRefreshDiscovery.verified(inventory: batch, team: team, only: strictIDs).apps
            timings.mark("inventory")
        } catch { return ([], ["Selected Home Screen apps couldn't be verified: \(error.localizedDescription)"]) }
        // Discovery is evidence, not enrollment. Do not look up unrelated apps at Apple, add
        // them to the refresh list, or report unrelated inventory entries as refresh failures.
        var renewed: [StrataHomeScreenApp] = [], problems: [String] = []
        for var app in selected {
            if Task.isCancelled { problems.append("Refresh cancelled; the remaining apps weren't prepared."); break }
            do {
                guard store.apps.contains(where: { $0.matchesSelection(app) }) else {
                    throw StrataAddonError("it is no longer selected for this signing certificate.")
                }
                let compatibility = app.profileOnlyCompatibility == true
                let live = compatibility
                    ? try await continuityEvidence(for: app, team: team, device: device, tunnel: tunnel, preparing: snapshot)
                    : try evidence(for: app, in: inventory, team: team, device: device)
                guard !compatibility || plan.registered.contains(where: { $0["identifier"] as? String == app.id && $0["appIdId"] is String }) else {
                    throw StrataAddonError("the selected App ID no longer exists at Apple; profile-only mode will not recreate it.")
                }
                let baseline = ProfileRule.Version(uuid: live.profile.uuid, expiry: live.profile.expiration)
                // The limited mode must not alter capabilities or bring back missing App IDs.
                let extraMemory = !compatibility && live.signed["com.apple.developer.kernel.increased-memory-limit"] as? Bool == true
                let profile = try await appProfile(identifier: app.id, name: app.name, extraMemory: extraMemory, baseline: baseline.expiry,
                    beforeMutation: {
                        guard store.apps.contains(where: { $0.matchesSelection(app) }) else {
                            throw StrataAddonError("it is no longer selected.")
                        }
                    }, listed: plan.registered, session: plan.session, team: plan.team)
                try Task.checkCancellation()
                guard decision(profile, tracked: app, team: team, device: device, live: live, baseline: baseline) == .install else {
                    throw StrataAddonError("Apple didn't issue a later compatible profile for its exact App ID, device, signing certificate and permissions.")
                }
                app.profile = profile.data; app.problem = nil; app.signedEntitlements = nil
                app.preparedFromUUID = baseline.uuid; app.preparedFromExpiry = baseline.expiry
                renewed.append(app)
            } catch {
                store.note(error.localizedDescription, for: app)
                problems.append("\(app.name) wasn't prepared: \(error.localizedDescription)")
            }
        }
        timings.mark("verify-and-provision")
        return (renewed, problems)
    }

    /// Separate readback for each app: a transport failure is not proof that none (or all)
    /// installed. Keep its candidate to reconcile with live state before the next attempt.
    func applyHomeScreenProfiles(_ prepared: [StrataHomeScreenApp], tunnel: Tunnel) async
        -> (installed: [String], problems: [String], retry: [StrataHomeScreenApp]) {
        let store = StrataHomeScreenApps.shared
        guard !prepared.isEmpty else { return ([], [], []) }
        guard let team = StrataInstallSigning.current.teamID, !team.isEmpty else {
            return ([], ["The signing team could not be verified; no Home Screen profiles were submitted."], [])
        }
        let device: String
        do { device = try await pairedDevice(tunnel) }
        catch { return ([], ["Selected Home Screen apps couldn't be verified: \(error.localizedDescription)"], prepared) }
        var installed: [String] = [], problems: [String] = [], retry: [StrataHomeScreenApp] = []
        let duplicates = Set(Dictionary(grouping: prepared, by: \.id).filter { $0.value.count != 1 }.keys)
        for (index, app) in prepared.enumerated() {
            if Task.isCancelled {
                problems.append("Refresh cancelled; the remaining profiles weren't submitted.")
                retry.append(contentsOf: prepared[index...]); break
            }
            var retryable = false
            do {
                guard !duplicates.contains(app.id), !app.certificate.isEmpty,
                      let tracked = store.apps.first(where: { $0.matchesSelection(app) }),
                      let candidate = StrataProfile(data: app.profile),
                      let uuid = app.preparedFromUUID, let expiry = app.preparedFromExpiry else {
                    throw StrataAddonError("it is no longer selected or the saved request is ambiguous or outdated.")
                }
                retryable = true
                let live: Evidence
                if app.profileOnlyCompatibility == true {
                    guard let saved = StrataProfile(data: tracked.profile),
                          saved.uuid.uppercased() == uuid.uppercased(), saved.expiration == expiry else {
                        retryable = false
                        throw StrataAddonError("the profile-only baseline changed after preparation.")
                    }
                    live = try await continuityEvidence(for: tracked, team: team, device: device, tunnel: tunnel,
                                                       recovery: candidate.data)
                } else {
                    let found = try await StrataLegacyRefreshDiscovery.scan(team: team, tunnel: tunnel, only: [app.id]).apps
                    try Task.checkCancellation()
                    retryable = false
                    live = try evidence(for: app, in: found, team: team, device: device)
                }
                try Task.checkCancellation()
                retryable = false
                guard store.apps.contains(where: { $0.matchesSelection(app) }) else {
                    throw StrataAddonError("it is no longer selected.")
                }
                switch decision(candidate, tracked: app, team: team, device: device, live: live, baseline: .init(uuid: uuid, expiry: expiry)) {
                case .reject: throw StrataAddonError("the saved profile no longer advances or matches the installed app. A new refresh is needed.")
                case .alreadyInstalled:
                    guard live.profile.data == candidate.data else { throw StrataAddonError("the installed profile differs from the saved one.") }
                case .install:
                    retryable = true
                    try Task.checkCancellation()
                    // Give only one profile to the native call. Once iOS has accepted it, cancellation
                    // can't undo it; readback finishes for this app, then the loop stops.
                    let worker = Task.detached(priority: .userInitiated) {
                        try Task.checkCancellation()
                        try StrataSelfRefresh.installProfiles([candidate.data], uuids: [candidate.uuid], pairingFile: tunnel.pairing,
                            address: tunnel.address, port: tunnel.port) { _, _ in }
                    }
                    try await withTaskCancellationHandler(operation: { try await worker.value }, onCancel: { worker.cancel() })
                }
                guard store.updateIfTracked(app) else {
                    retryable = false
                    throw StrataAddonError("its refresh selection changed during verification; its tracking record wasn't changed.")
                }
                installed.append(app.id)
            } catch {
                store.note(error.localizedDescription, for: app)
                problems.append("\(app.name): \(error.localizedDescription)")
                if retryable && !(error is CompatibilityContinuityError) { retry.append(app) }
            }
        }
        return (installed, problems, retry)
    }

    func installHomeScreenProfiles(_ prepared: [StrataHomeScreenApp], tunnel: Tunnel) async -> [String] {
        await applyHomeScreenProfiles(prepared, tunnel: tunnel).problems
    }

}

// MARK: - Screens

/// What both screens need before anything can be installed.
private struct StrataInstallRequirements: View {
    @ObservedObject private var account = StrataAppleAccount.shared
    @ObservedObject private var refresh = StrataAutoRefresh.shared
    var body: some View {
        if !refresh.nativeReady {
            Section { NavigationLink { StrataAppleAccountView() } label: { Label("Sign in and pair this iPhone first", systemImage: "person.crop.circle.badge.exclamationmark").foregroundStyle(.orange).strataActionTarget() } }
        }
        if refresh.isRequestActive { Section { Text(refresh.status).font(.footnote).foregroundStyle(.secondary) } }
        if account.refreshing { Section { ProgressView(value: account.refreshProgress); Text(account.status).font(.footnote).foregroundStyle(.secondary) } }
    }
}

struct StrataUpdateView: View {
    @ObservedObject private var account = StrataAppleAccount.shared
    @ObservedObject private var refresh = StrataAutoRefresh.shared
    @AppStorage("StrataUpdateResult", store: LCUtils.appGroupUserDefault) private var result = ""
    @State private var found: [StrataPackage] = []
    @State private var chosen: StrataPackage?
    @State private var choosing = false
    @State private var message = ""
    private var actionsLocked: Bool {
        !account.canBeginAccountAction || refresh.isRequestActive
    }
    var body: some View {
        Form {
            Group {
            Section { HStack { Text("Installed"); Spacer(); Text(StrataVersion.display).foregroundStyle(.secondary) } }
            StrataInstallRequirements()
            Section {
                ForEach(found, id: \.file) { package in
                    Button { chosen = package } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Strata \(package.strataVersion)").foregroundStyle(.primary)
                            Text(package.file.lastPathComponent).font(.caption).foregroundStyle(.secondary)
                        }.strataActionTarget()
                    }.buttonStyle(.borderless).accessibilityIdentifier("update.package")
                }
                Button { choosing = true } label: { Label("Choose a Strata package…", systemImage: "folder").strataActionTarget() }
                    .buttonStyle(.borderless).accessibilityIdentifier("update.choose")
            } header: { Text("Install a version") } footer: {
                Text("Strata signs the package with your Apple account and installs it over itself, so no computer is needed. Connect \(StrataVPN.name) first. Your apps, data and settings stay. At the end Strata goes to the Home Screen, because iOS can't replace it while it is open; wait about 30 seconds, then open it again. Packages in Strata's own folder in Files are listed here.")
            }
            if !(message.isEmpty && result.isEmpty), !account.refreshing { Section { Text(message.isEmpty ? result : message).font(.footnote).textSelection(.enabled).accessibilityIdentifier("update.status") } header: { Text(message.isEmpty ? "Last update" : "Status") } }
            }.strataSettingsGlassRows()
        }.strataSettingsGlassPage()
        .disabled(actionsLocked)
        .navigationTitle("Update Strata").navigationBarTitleDisplayMode(.inline)
        .task { await search() }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.ipa]) { result in
            Task {
                do {
                    let package = try await StrataPackage.read(try result.get())
                    if package.isStrata { chosen = package } else { message = "\(package.name) isn't Strata. To install another app, use Home Screen Apps." }
                } catch { message = error.localizedDescription }
            }
        }
        .confirmationDialog(title, isPresented: Binding(get: { chosen != nil }, set: { if !$0 { chosen = nil } }), titleVisibility: .visible) {
            Button("Install") {
                if !actionsLocked, let package = chosen {
                    Task {
                        guard !actionsLocked else { message = "Wait for the current operation to finish, then try again."; return }
                        do { message = try await account.updateStrata(package) } catch { message = error.localizedDescription }
                    }
                }
                chosen = nil
            }.disabled(actionsLocked)
            Button("Cancel", role: .cancel) { chosen = nil }
        } message: { Text((chosen?.strataRevision ?? 0) < (StrataVersion.revision ?? 0) ? "This is older than the Strata you have. Newer settings may not work in it. Strata goes to the Home Screen at the end." : "Strata goes to the Home Screen at the end. Your apps and data stay.") }
    }
    private var title: String { chosen.map { "Install Strata \($0.strataVersion)?" } ?? "" }
    private func search() async {
        let files = (try? FileManager.default.contentsOfDirectory(at: LCPath.docPath, includingPropertiesForKeys: nil)) ?? []
        var packages: [StrataPackage] = []
        for file in files where file.pathExtension.lowercased() == "ipa" { if let package = try? await StrataPackage.read(file), package.isStrata { packages.append(package) } }
        found = packages.sorted { $0.strataRevision > $1.strataRevision }
    }
}

struct StrataHomeScreenAppsView: View {
    @ObservedObject private var account = StrataAppleAccount.shared
    @ObservedObject private var store = StrataHomeScreenApps.shared
    @ObservedObject private var refresh = StrataAutoRefresh.shared
    @State private var package: StrataPackage?
    @State private var choosing = false
    @State private var extensions = false
    @State private var extraMemory = false
    @State private var confirming = false
    @State private var reading = false
    @State private var message = ""
    private var actionsLocked: Bool {
        !account.canBeginAccountAction || refresh.isRequestActive
    }
    var body: some View {
        Form {
            Group {
            StrataInstallRequirements()
            Section {
                if reading { HStack(spacing: 10) { ProgressView(); Text("Checking the app…").foregroundStyle(.secondary) } }
                Button { choosing = true } label: { Label(package == nil ? "Choose an app (.ipa)…" : "Choose another…", systemImage: "folder").strataActionTarget() }
                    .buttonStyle(.borderless).disabled(reading).accessibilityIdentifier("homeapps.choose")
                if let package {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(package.name).font(.headline)
                        Text("Version \(package.version) · \(ByteCountFormatter.string(fromByteCount: Int64(clamping: package.unpackedSize), countStyle: .file))").font(.caption).foregroundStyle(.secondary)
                    }
                    if let warning = package.warning {
                        Label { Text(warning).font(.footnote) } icon: { Image(systemName: "exclamationmark.triangle.fill") }.foregroundStyle(.orange).accessibilityIdentifier("homeapps.warning")
                    }
                    Toggle("Extra memory", isOn: $extraMemory)
                    Toggle("Keep widgets and extensions", isOn: $extensions)
                    Button { if package.warning == nil { install(package) } else { confirming = true } } label: { Label("Install on the Home Screen", systemImage: "square.and.arrow.down.on.square").strataActionTarget() }
                        .buttonStyle(.borderless).disabled(!refresh.nativeReady || reading).accessibilityIdentifier("homeapps.install")
                }
            } header: { Text("Install an app") } footer: {
                Text("Installing here also adds this app to the refresh list. The app gets its own icon and runs directly in iOS, without Strata. Connect \(StrataVPN.name) first. With a free Apple account iOS allows three such apps at a time, Strata included, and Apple registers at most 10 new apps in 7 days. Apps you add inside Strata have no such limit. Features that need Apple's approval, like notifications from a server or iCloud, don't work in apps signed this way.")
            }
            Section {
                NavigationLink { StrataLegacyRefreshView() } label: {
                    Label("Import previous SideStore apps", systemImage: "arrow.down.doc").strataActionTarget()
                }.accessibilityIdentifier("homeapps.importPrevious")
            } footer: {
                Text("Find compatible apps already installed on this iPhone without deleting their data.")
            }
            if !message.isEmpty, !account.refreshing { Section { Text(message).font(.footnote).textSelection(.enabled).accessibilityIdentifier("homeapps.status") } }
            if !store.apps.isEmpty {
                Section {
                    ForEach(store.apps) { app in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(app.name)
                            if app.profileOnlyCompatibility == true {
                                Text("Profile-only mode · direct signer and extensions unverified").font(.caption).foregroundStyle(.orange)
                            }
                            if let expires = app.expires { Text(expires > Date() ? (app.profileOnlyCompatibility == true ? "Profile expires " : "Works until ") + expires.formatted(date: .abbreviated, time: .shortened) : "Expired").font(.caption).foregroundStyle(expires > Date() ? Color.secondary : Color.orange) }
                            if let problem = app.problem { Text("Not refreshed: " + problem).font(.caption).foregroundStyle(.orange) }
                            Button {
                                if !actionsLocked { store.forget(app.id) }
                            } label: {
                                Text("Remove from refresh list").font(.footnote).foregroundStyle(.orange).strataActionTarget()
                            }.buttonStyle(.borderless).accessibilityIdentifier("homeapps.remove")
                        }
                        .swipeActions(allowsFullSwipe: false) {
                            if !actionsLocked { Button("Remove") { store.forget(app.id) }.tint(.orange) }
                        }
                    }
                } header: { Text("Selected for refresh") } footer: {
                    Text("Only apps on this list are refreshed. Tap Remove from refresh list or swipe to remove an app without uninstalling it or deleting its data.")
                }
            }
            }.strataSettingsGlassRows()
        }.strataSettingsGlassPage()
        .disabled(actionsLocked)
        .confirmationDialog("\(package?.name ?? "This app") may not work", isPresented: $confirming, titleVisibility: .visible) {
            Button("Install Anyway") { if let package { install(package) } }.disabled(actionsLocked || reading || !refresh.nativeReady)
            Button("Cancel", role: .cancel) {}
        } message: { Text(package?.warning ?? "") }
        .navigationTitle("Home Screen Apps").navigationBarTitleDisplayMode(.inline)
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.ipa, .tipa]) { result in
            Task {
                message = ""; reading = true
                defer { reading = false }
                do {
                    let chosen = try await StrataPackage.read(try result.get())
                    if chosen.isStrata { package = nil; message = "This is Strata itself. Use Settings → Update Strata." } else { package = chosen }
                } catch { package = nil; message = error.localizedDescription }
            }
        }
    }
    private func install(_ chosen: StrataPackage) {
        Task {
            guard !actionsLocked, !reading, refresh.nativeReady else { message = "Wait for the current operation to finish, then try again."; return }
            do { message = try await account.installOnHomeScreen(chosen, extensions: extensions, extraMemory: extraMemory); package = nil }
            catch { message = error.localizedDescription }
        }
    }
}
