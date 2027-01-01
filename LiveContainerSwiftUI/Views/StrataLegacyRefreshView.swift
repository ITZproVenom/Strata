import SwiftUI

/// Discover installed, same-team apps from the device rather than relying on the
/// in-memory list created by Strata. An installed profile is never treated as a
/// private signing key. Ambiguous profiles are deliberately excluded.
@MainActor enum StrataLegacyRefreshDiscovery {
    static func scan(team: String, tunnel: StrataAppleAccount.Tunnel) async throws
        -> (apps: [StrataHomeScreenApp], skipped: [String]) {
        let inventory = try await Task.detached(priority: .userInitiated) {
            try StrataSelfRefresh.legacyRefreshInventory(team: team, pairingFile: tunnel.pairing,
                                                         address: tunnel.address, port: tunnel.port)
        }.value
        let profiles = (inventory["profiles"] as? [Data] ?? []).compactMap { StrataProfile(data: $0) }
        let apps = inventory["apps"] as? [[String: Any]] ?? []
        let host = Bundle.main.bundleIdentifier ?? ""
        guard !host.isEmpty, apps.contains(where: { $0["id"] as? String == host }) else {
            throw StrataAddonError("iOS didn't return Strata in the app inventory. No other apps were changed.")
        }
        let prefix = team + "."
        let groups = Dictionary(grouping: profiles.filter { $0.applicationIdentifier.hasPrefix(prefix) }) {
            String($0.applicationIdentifier.dropFirst(prefix.count))
        }
        var found: [StrataHomeScreenApp] = [], skipped: [String] = []
        for app in apps {
            guard let id = app["id"] as? String, id != host, !id.hasPrefix(host + ".") else { continue }
            let name = app["name"] as? String ?? id
            guard let signed = app["entitlements"] as? [String: Any],
                  let signedID = signed["application-identifier"] as? String,
                  let versions = groups[id], let profile = versions.max(by: { $0.expiration < $1.expiration }),
                  profile.certificates.count == 1, let certificate = profile.certificates.first, !certificate.isEmpty,
                  versions.allSatisfy({ $0.certificates == [certificate] }),
                  !profile.devices.isEmpty, StrataThisDevice.isListed(in: profile.devices),
                  StrataLegacyRefreshPolicy.canEnroll(bundleID: id, team: team, profileAppID: profile.applicationIdentifier,
                    signedAppID: signedID, certificateCount: profile.certificates.count, certificateIdentified: true,
                    isUserApp: app["type"] as? String == "User",
                    hasRelatedProfiles: groups.keys.contains { $0.hasPrefix(id + ".") },
                    isTracked: false, hostID: host),
                  profile.missing(signed: signed, previous: profile).isEmpty else {
                skipped.append(name); continue
            }
            found.append(StrataHomeScreenApp(id: id, name: name, version: app["version"] as? String ?? "",
                profile: profile.data, certificate: certificate, problem: nil))
        }
        return (found.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }, skipped)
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
                Text("Find installed apps with a compatible development profile. Nothing is re-signed, deleted or refreshed during the scan.")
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
            if found.isEmpty {
                message = "No compatible apps were found. Apps with ambiguous or separate extension profiles, or hidden by iOS, cannot be imported safely. Install those again from their original IPA instead."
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
