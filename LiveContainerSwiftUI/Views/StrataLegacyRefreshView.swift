import SwiftUI

/// Scan is read-only. Records are returned only for installed, validated,
/// standalone apps; the Settings picker (not discovery) controls enrollment.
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
}

private struct StrataLegacyCandidate: Identifiable {
    let app: StrataHomeScreenApp
    var id: String { app.id }
}

struct StrataLegacyRefreshView: View {
    @ObservedObject private var account = StrataAppleAccount.shared
    @ObservedObject private var store = StrataHomeScreenApps.shared
    @State private var candidates: [StrataLegacyCandidate] = []
    @State private var selected = Set<String>()
    @State private var scanning = false
    @State private var scanned = false
    @State private var message = ""
    @State private var confirming = false

    var body: some View {
        Form {
            Section {
                Text("Find installed apps with a compatible development profile. This only reads the paired iPhone. Nothing is added or refreshed until you choose it.")
                    .font(.footnote)
                Button { Task { await scan() } } label: {
                    if scanning { HStack { ProgressView(); Text("Checking this iPhone…") } }
                    else { Label("Scan for previous apps", systemImage: "arrow.clockwise") }
                }.disabled(scanning || account.refreshing)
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
                            }
                        }.buttonStyle(.plain)
                    }
                    Button("Select all compatible apps") { selected = Set(candidates.map(\.id)) }
                    Button("Add selected to refresh list") { confirming = true }.disabled(selected.isEmpty)
                } header: { Text("Compatible apps") } footer: {
                    Text("After adding apps, run Refresh Strata now in Apple Account & Signing. Only selected apps are added.")
                }
            }
            if !message.isEmpty { Section { Text(message).font(.footnote).textSelection(.enabled) } }
        }
        .navigationTitle("Import previous apps")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("Add selected apps to refresh?", isPresented: $confirming, titleVisibility: .visible) {
            Button("Add to refresh list") { enroll() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This saves their profiles in Strata's refresh list. It does not reinstall or delete the apps.")
        }
    }

    @MainActor private func scan() async {
        guard !scanning else { return }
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
                message = "No new apps could be verified. Strata skips apps with extensions and apps whose installed signature or files iOS won't let it read. Existing apps and data are left alone."
            }
        } catch { message = error.localizedDescription }
    }

    @MainActor private func enroll() {
        let chosen = candidates.filter { selected.contains($0.id) }
        for candidate in chosen where !store.apps.contains(where: { $0.id == candidate.id }) { store.update(candidate.app) }
        candidates.removeAll { selected.contains($0.id) }
        selected = []
        message = "Added \(chosen.count) app(s). Now run Refresh Strata now and check the result for each app."
    }
}
