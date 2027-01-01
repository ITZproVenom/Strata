import SwiftUI
import Security

/// Discovery only reads the device. Strict results carry independent signing
/// proof; a separate compatibility scan carries explicitly unverified evidence.
/// Only the Settings picker enrolls an individual app.
@MainActor enum StrataLegacyRefreshDiscovery {
    static func scan(team: String, tunnel: StrataAppleAccount.Tunnel) async throws
        -> (apps: [StrataHomeScreenApp], skipped: [String]) {
        try await verified(team: team, tunnel: tunnel, only: nil)
    }
    static func scan(team: String, tunnel: StrataAppleAccount.Tunnel, only ids: Set<String>) async throws
        -> (apps: [StrataHomeScreenApp], skipped: [String]) {
        if ids.isEmpty { return ([], []) }
        return try await verified(team: team, tunnel: tunnel, only: ids)
    }
    private static func verified(team: String, tunnel: StrataAppleAccount.Tunnel, only ids: Set<String>?) async throws
        -> (apps: [StrataHomeScreenApp], skipped: [String]) {
        try Task.checkCancellation()
        let inventory = try await Task.detached(priority: .userInitiated) {
            try StrataSelfRefresh.legacyRefreshInventory(team: team, only: ids, pairingFile: tunnel.pairing,
                                                         address: tunnel.address, port: tunnel.port)
        }.value
        try Task.checkCancellation()
        return try verified(inventory: inventory, team: team, only: ids)
    }

    /// Reuse a single scoped *preparation* snapshot. Apply always reads the phone again.
    static func verified(inventory: [String: Any], team: String, only ids: Set<String>?) throws
        -> (apps: [StrataHomeScreenApp], skipped: [String]) {
        guard let device = inventory["device"] as? String, StrataLegacyRefreshPolicy.deviceKey(device) != nil,
              let host = Bundle.main.bundleIdentifier,
              let rows = inventory["apps"] as? [[String: Any]], let data = inventory["profiles"] as? [Data] else {
            throw StrataAddonError("The paired iPhone's identity or inventory could not be verified.")
        }
        let groups = Dictionary(grouping: data.compactMap { StrataProfile(data: $0) }, by: \.applicationIdentifier)
        let rowsByID = Dictionary(grouping: rows, by: { ($0["id"] as? String)?.lowercased() ?? "" })
        var found: [StrataHomeScreenApp] = [], skipped: [String] = []
        for row in rows {
            guard let id = row["id"] as? String, ids?.contains(id) != false else { continue }
            let name = row["name"] as? String ?? id
            // The native bridge emits a leaf and entitlements together only after
            // checking the code signature and a complete, extension-free bundle tree.
            guard rowsByID[id.lowercased()]?.count == 1, let leaf = row["certificate"] as? Data,
                  let signed = row["entitlements"] as? [String: Any],
                  let appID = signed["application-identifier"] as? String,
                  let bytes = try? PropertyListSerialization.data(fromPropertyList: signed, format: .binary, options: 0)
            else { skipped.append(name); continue }
            let versions = (groups[appID] ?? []).filter { profile in
                UUID(uuidString: profile.uuid) != nil &&
                StrataLegacyRefreshPolicy.canEnroll(bundleID: id, team: team, profileAppID: profile.applicationIdentifier,
                    signedAppID: appID, verifiedLeaf: leaf, allowedCertificates: profile.certificates,
                    pairedDeviceID: device, profileDevices: profile.devices, hostID: host) &&
                signed.allSatisfy { StrataProfile.allows(profile.entitlements[$0.key], $0.value) }
            }
            guard let latest = versions.map(\.expiration).max() else { skipped.append(name); continue }
            let newest = versions.filter { $0.expiration == latest }
            guard let profile = newest.first, newest.allSatisfy({ $0.data == profile.data }) else {
                skipped.append(name); continue
            }
            found.append(StrataHomeScreenApp(id: id, name: name, version: row["version"] as? String ?? "",
                profile: profile.data, certificate: leaf, problem: nil, signedEntitlements: bytes))
        }
        return (found.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }, skipped.sorted())
    }

    /// A visibly unverified, opt-in alternative only when normal installed
    /// signature inspection was unavailable (never an invalid signature).
    /// The pinned certificate is the sole profile's candidate, NOT a verified signer.
    static func compatibilityScan(team: String, tunnel: StrataAppleAccount.Tunnel, only ids: Set<String>? = nil) async throws
        -> (apps: [StrataHomeScreenApp], skipped: [String]) {
        guard ids?.isEmpty != true else { return ([], []) }
        try Task.checkCancellation()
        let inventory = try await Task.detached(priority: .userInitiated) {
            try StrataSelfRefresh.legacyRefreshInventory(team: team, only: ids, pairingFile: tunnel.pairing,
                                                         address: tunnel.address, port: tunnel.port)
        }.value
        try Task.checkCancellation()
        guard inventory["profilesComplete"] as? Bool == true,
              let device = inventory["device"] as? String, StrataLegacyRefreshPolicy.deviceKey(device) != nil,
              let host = Bundle.main.bundleIdentifier,
              let rows = inventory["apps"] as? [[String: Any]], let profileBytes = inventory["profiles"] as? [Data] else {
            throw StrataAddonError("Compatibility needs a complete installed-profile inventory and verified paired device.")
        }
        let profiles = profileBytes.compactMap(StrataProfile.init(data:))
        guard profiles.count == profileBytes.count else {
            throw StrataAddonError("Not all related profiles could be read. No compatibility candidates were added.")
        }
        let groups = Dictionary(grouping: rows, by: { ($0["id"] as? String)?.lowercased() ?? "" })
        var found: [StrataHomeScreenApp] = [], skipped: [String] = []
        for row in rows {
            guard let id = row["id"] as? String, ids?.contains(id) != false else { continue }
            let name = row["name"] as? String ?? id
            guard row["continuityAllowed"] as? Bool == true, row["certificate"] == nil else { continue }
            let appID = team + "." + id
            let exact = profiles.filter { $0.applicationIdentifier == appID }
            let conflicts = profiles.filter { StrataLegacyRefreshPolicy.conflicts(profileAppID: $0.applicationIdentifier, exactAppID: appID) }
            let distinct = Set(exact.map(\.data))
            guard groups[id.lowercased()]?.count == 1,
                  let profile = exact.first, UUID(uuidString: profile.uuid) != nil,
                  let signed = row["osEntitlements"] as? [String: Any],
                  let signedID = signed["application-identifier"] as? String,
                  signed["com.apple.developer.team-identifier"] as? String == team,
                  profile.entitlements["com.apple.developer.team-identifier"] as? String == team,
                  let path = row["bundleInstance"] as? String, let version = row["version"] as? String,
                  let build = row["buildVersion"] as? String, let signer = row["signerIdentity"] as? String,
                  StrataLegacyRefreshPolicy.canOfferCompatibility(bundleID: id, team: team,
                    profileAppID: profile.applicationIdentifier, signedAppID: signedID,
                    pairedDeviceID: device, profileDevices: profile.devices, hostID: host,
                    inspectionUnavailable: true, exactProfileCount: distinct.count,
                    conflictingProfileCount: conflicts.count, profileCertificates: profile.certificates,
                    instance: path, version: version, build: build, signerIdentity: signer),
                  let candidateDER = profile.certificates.first,
                  let cert = SecCertificateCreateWithData(nil, candidateDER as CFData),
                  let bytes = try? PropertyListSerialization.data(fromPropertyList: signed, format: .binary, options: 0),
                  signed.allSatisfy({ StrataProfile.allows(profile.entitlements[$0.key], $0.value) })
            else { skipped.append(name); continue }
            var commonName: CFString?
            // Corroboration only: different signing certificates can share a name.
            guard SecCertificateCopyCommonName(cert, &commonName) == errSecSuccess,
                  let commonName, commonName as String == signer else { skipped.append(name); continue }
            var candidate = StrataHomeScreenApp(id: id, name: name, version: version,
                profile: profile.data, certificate: candidateDER, problem: nil, signedEntitlements: bytes)
            candidate.profileOnlyCompatibility = true
            candidate.installInstance = path
            candidate.installBuild = build
            candidate.installEntitlements = bytes
            candidate.installSignerIdentity = signer
            found.append(candidate)
        }
        return (found.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }, skipped.sorted())
    }

}

private struct StrataLegacyCandidate: Identifiable {
    let app: StrataHomeScreenApp
    var id: String { app.id }
}

struct StrataLegacyRefreshView: View {
    @ObservedObject private var account = StrataAppleAccount.shared
    @ObservedObject private var store = StrataHomeScreenApps.shared
    @ObservedObject private var refresh = StrataAutoRefresh.shared
    @State private var candidates: [StrataLegacyCandidate] = []
    @State private var selected = Set<String>()
    @State private var scanning = false
    @State private var scanned = false
    @State private var message = ""
    @State private var confirming = false
    @State private var compatibilityCandidates: [StrataLegacyCandidate] = []
    @State private var compatibilityScanning = false
    @State private var pendingCompatibility: StrataLegacyCandidate?
    @State private var confirmingCompatibility = false
    private var refreshLocked: Bool {
        !account.canBeginAccountAction || refresh.isRequestActive
    }
    private var actionsLocked: Bool { scanning || compatibilityScanning || refreshLocked }

    var body: some View {
        Form {
            Group {
            Section {
                Text("Find installed apps with a compatible development profile. This only reads the paired iPhone. Nothing is added or refreshed until you choose it.")
                    .font(.footnote)
                Button { Task { await scan() } } label: {
                    Group {
                        if scanning { HStack { ProgressView(); Text("Checking this iPhone…") } }
                        else { Label("Scan for previous apps", systemImage: "arrow.clockwise") }
                    }.strataActionTarget()
                }.buttonStyle(.borderless).disabled(actionsLocked).accessibilityIdentifier("homeapps.scanPrevious")
            }
            if scanned && !candidates.isEmpty {
                Section {
                    ForEach(candidates) { candidate in
                        Button {
                            if selected.contains(candidate.id) { selected.remove(candidate.id) }
                            else { selected.insert(candidate.id) }
                        } label: {
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(candidate.app.name).foregroundStyle(.primary)
                                    Text(candidate.id).font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: selected.contains(candidate.id) ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(selected.contains(candidate.id) ? Color.green : Color.secondary)
                            }.strataActionTarget()
                        }.buttonStyle(.plain).disabled(actionsLocked)
                            .accessibilityIdentifier("homeapps.previousCandidate")
                            .accessibilityAddTraits(selected.contains(candidate.id) ? .isSelected : [])
                    }
                    Button { selected = Set(candidates.map(\.id)) } label: { Text("Select all compatible apps").strataActionTarget() }
                        .buttonStyle(.borderless).disabled(actionsLocked).accessibilityIdentifier("homeapps.selectAllPrevious")
                    Button { confirming = true } label: { Text("Add selected to refresh list").strataActionTarget() }
                        .buttonStyle(.borderless).disabled(selected.isEmpty || actionsLocked).accessibilityIdentifier("homeapps.addPrevious")
                } header: { Text("Compatible apps") } footer: {
                    Text("After adding apps, run Refresh Strata now in Apple Account & Signing. Only selected apps are added.")
                }
            }
            Section {
                Text("Use only when strict verification cannot read an installed app. iOS metadata and one matching profile are checked, but Strata cannot prove the actual signing certificate or installed extensions. An apparently compatible app may still expire or fail to launch; keep your original IPA and a backup of its data first.")
                    .font(.footnote).foregroundStyle(.secondary)
                Button {
                    Task { await scanCompatibility() }
                } label: {
                    Group {
                        if compatibilityScanning { HStack { ProgressView(); Text("Checking profile-only candidates…") } }
                        else { Label("Scan unverified compatibility candidates", systemImage: "exclamationmark.shield") }
                    }.strataActionTarget()
                }.buttonStyle(.borderless).disabled(actionsLocked).accessibilityIdentifier("homeapps.scanCompatibility")
                ForEach(compatibilityCandidates) { candidate in
                    Button {
                        pendingCompatibility = candidate
                        confirmingCompatibility = true
                    } label: {
                        VStack(alignment: .leading) {
                            Text(candidate.app.name)
                            Text(candidate.id).font(.caption).foregroundStyle(.secondary)
                            Text("Review profile-only compatibility").font(.caption).foregroundStyle(.orange)
                        }.strataActionTarget()
                    }.buttonStyle(.borderless).disabled(actionsLocked).accessibilityIdentifier("homeapps.reviewCompatibility")
                }
            } header: {
                Text("Optional profile-only compatibility (unverified)")
            }
            if !message.isEmpty { Section { Text(message).font(.footnote).textSelection(.enabled) } }
            }.strataSettingsGlassRows()
        }.strataSettingsGlassPage()
        .navigationTitle("Import previous apps")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("Add selected apps to refresh?", isPresented: $confirming, titleVisibility: .visible) {
            Button("Add to refresh list") { enroll() }.disabled(actionsLocked)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This saves their profiles in Strata's refresh list. It does not reinstall or delete the apps.")
        }
        .alert("Use unverified profile-only refresh?", isPresented: $confirmingCompatibility, presenting: pendingCompatibility) { candidate in
            Button("I have backups — Add this app") { Task { await enrollCompatibility(candidate) } }.disabled(actionsLocked)
            Button("Cancel", role: .cancel) {}
        } message: { candidate in
            Text("For \(candidate.app.name), the actual signer and extensions aren't independently verified. A matching profile may not keep it working. Strata won't automatically re-sign, reinstall or delete it. Keep its IPA and data backup before opting in. This applies to this app only and refresh will stop if its known installation changes.")
        }
    }

    @MainActor private func scan() async {
        guard !actionsLocked else { return }
        scanning = true; scanned = false; selected = []; candidates = []; message = ""
        defer { scanning = false }
        do {
            guard account.signedIn, let team = StrataInstallSigning.current.teamID else {
                throw StrataAddonError("Sign in with the Apple ID used to install Strata first.")
            }
            let tunnel = try StrataAppleAccount.Tunnel.configured()
            guard await StrataAutoRefresh.tunnelReachable() else {
                throw StrataAddonError("Connect \(StrataVPN.name) first.")
            }
            let inventory = try await StrataLegacyRefreshDiscovery.scan(team: team, tunnel: tunnel)
            let tracked = Set(store.apps.map(\.id))
            let found = inventory.apps.filter { !tracked.contains($0.id) }.map { StrataLegacyCandidate(app: $0) }
            candidates = found.sorted { $0.app.name.localizedCaseInsensitiveCompare($1.app.name) == .orderedAscending }
            scanned = true
            if !found.isEmpty && !inventory.skipped.isEmpty {
                message = "\(inventory.skipped.count) other app(s) could not be verified and were not selected."
            } else if found.isEmpty {
                message = "No new apps could be verified. Strata skips apps with extensions and apps whose installed signature or files iOS won't let it read. You can separately review unverified profile-only compatibility. Existing apps and data are left alone."
            }
        } catch { message = error.localizedDescription }
    }

    private func canOptIn(_ candidate: StrataHomeScreenApp) -> Bool {
        guard candidate.profileOnlyCompatibility == true else { return false }
        guard let existing = store.apps.first(where: { $0.id == candidate.id }) else { return true }
        // An older tracked app can opt in explicitly; never replace an already
        // pinned instance, change its recorded certificate or adopt a newer
        // profile of uncertain provenance behind the user's back.
        return existing.profileOnlyCompatibility != true &&
            existing.certificate == candidate.certificate && existing.profile == candidate.profile
    }

    @MainActor private func scanCompatibility() async {
        guard !actionsLocked else { return }
        compatibilityScanning = true; compatibilityCandidates = []; message = ""
        defer { compatibilityScanning = false }
        do {
            guard account.signedIn, let team = StrataInstallSigning.current.teamID else {
                throw StrataAddonError("Sign in with the Apple ID used to install Strata first.")
            }
            let tunnel = try StrataAppleAccount.Tunnel.configured()
            guard await StrataAutoRefresh.tunnelReachable() else { throw StrataAddonError("Connect \(StrataVPN.name) first.") }
            let result = try await StrataLegacyRefreshDiscovery.compatibilityScan(team: team, tunnel: tunnel)
            compatibilityCandidates = result.apps.filter { canOptIn($0) }.map { StrataLegacyCandidate(app: $0) }
            message = compatibilityCandidates.isEmpty
                ? "No eligible unverified compatibility candidates. No installed app or tracking record changed."
                : "Review each app separately. Nothing has been enrolled."
        } catch { message = error.localizedDescription }
    }

    @MainActor private func enrollCompatibility(_ candidate: StrataLegacyCandidate) async {
        guard !actionsLocked, canOptIn(candidate.app),
              compatibilityCandidates.contains(where: { $0.id == candidate.id }) else {
            message = "The candidate or its tracked signing record changed. Scan again before opting in."
            return
        }
        compatibilityScanning = true
        defer { compatibilityScanning = false }
        do {
            guard account.signedIn, let team = StrataInstallSigning.current.teamID else {
                throw StrataAddonError("Sign in with the Apple ID used to install Strata first.")
            }
            let tunnel = try StrataAppleAccount.Tunnel.configured()
            let fresh = try await StrataLegacyRefreshDiscovery.compatibilityScan(team: team, tunnel: tunnel, only: [candidate.id])
            // Consent applies to the precise installation and profile seen in the
            // confirmation. Do not accept stale results or a different profile.
            guard fresh.apps.count == 1, let app = fresh.apps.first, canOptIn(app), !refreshLocked,
                  app.id == candidate.id, app.version == candidate.app.version,
                  app.certificate == candidate.app.certificate, app.profile == candidate.app.profile,
                  app.installInstance == candidate.app.installInstance, app.installBuild == candidate.app.installBuild,
                  app.installSignerIdentity == candidate.app.installSignerIdentity,
                  let old = candidate.app.installEntitlements, let current = app.installEntitlements,
                  let original = try PropertyListSerialization.propertyList(from: old, format: nil) as? [String: Any],
                  let observed = try PropertyListSerialization.propertyList(from: current, format: nil) as? [String: Any],
                  NSDictionary(dictionary: observed).isEqual(to: original)
            else { throw StrataAddonError("The selected installation is different or no longer eligible. Scan again before opting in.") }
            store.update(app)
            compatibilityCandidates.removeAll { $0.id == candidate.id }
            pendingCompatibility = nil
            message = "Added \(app.name) to explicit unverified profile-only compatibility. No profile was installed yet."
        } catch { message = error.localizedDescription }
    }

    @MainActor private func enroll() {
        guard !actionsLocked else { message = "Wait for the current operation to finish, then add the selected apps."; return }
        let chosen = candidates.filter { selected.contains($0.id) }
        for candidate in chosen where !store.apps.contains(where: { $0.id == candidate.id }) { store.update(candidate.app) }
        candidates.removeAll { selected.contains($0.id) }
        selected = []
        message = "Added \(chosen.count) app(s). Now run Refresh Strata now and check the result for each app."
    }
}
