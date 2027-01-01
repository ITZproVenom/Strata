import SwiftUI
import Security
import AVFoundation
import StosSign_API
import StosSign_Auth
import StosSign_Common
import StosSign_Anisette

// MARK: - What this install is signed with

/// Facts read from Strata's own provisioning profile (put there by the installer at install or refresh).
struct StrataInstallSigning {
    let teamID: String?
    let teamName: String?
    let expiration: Date?
    let certificateSerials: Set<String>
    let increasedMemory: Bool

    static let current: StrataInstallSigning = {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let raw = try? Data(contentsOf: url),
              let start = raw.range(of: Data("<?xml".utf8)), let end = raw.range(of: Data("</plist>".utf8)),
              let plist = try? PropertyListSerialization.propertyList(from: raw[start.lowerBound..<end.upperBound], format: nil) as? [String: Any] else {
            return StrataInstallSigning(teamID: nil, teamName: nil, expiration: nil, certificateSerials: [], increasedMemory: false)
        }
        let serials = (plist["DeveloperCertificates"] as? [Data] ?? []).compactMap(StrataInstallSigning.serial(ofDER:))
        let entitlements = plist["Entitlements"] as? [String: Any] ?? [:]
        return StrataInstallSigning(teamID: (plist["TeamIdentifier"] as? [String])?.first, teamName: plist["TeamName"] as? String,
                                    expiration: plist["ExpirationDate"] as? Date, certificateSerials: Set(serials),
                                    increasedMemory: entitlements["com.apple.developer.kernel.increased-memory-limit"] as? Bool ?? false)
    }()

    static func normalize(_ serial: String) -> String {
        let upper = serial.uppercased().filter { $0.isHexDigit }
        let trimmed = upper.drop { $0 == "0" }
        return trimmed.isEmpty ? "0" : String(trimmed)
    }
    static func serial(ofDER der: Data) -> String? {
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData),
              let data = SecCertificateCopySerialNumberData(certificate, nil) as Data? else { return nil }
        return normalize(data.map { String(format: "%02X", $0) }.joined())
    }
    /// Serial of the certificate Strata currently signs added apps with (its stored .p12).
    static func guestSigningSerial() -> String? {
        guard let data = LCUtils.certificateData(), let password = LCSharedUtils.certificatePassword() else { return nil }
        var items: CFArray?
        guard SecPKCS12Import(data as CFData, [kSecImportExportPassphrase as String: password] as CFDictionary, &items) == errSecSuccess,
              let first = (items as? [[String: Any]])?.first, let identity = first[kSecImportItemIdentity as String] else { return nil }
        var certificate: SecCertificate?
        SecIdentityCopyCertificate(identity as! SecIdentity, &certificate)
        guard let certificate, let serial = SecCertificateCopySerialNumberData(certificate, nil) as Data? else { return nil }
        return normalize(serial.map { String(format: "%02X", $0) }.joined())
    }
}

// MARK: - Anisette

/// Where the data that describes a computer to Apple comes from. This iPhone makes it itself (StrataOnDeviceAnisette);
/// the servers are the backup, tried in order. Since 20 Nov 2026 Apple rejects provisioning from the Android-based public
/// servers ("possible environment mismatch", -29003); Mac-based servers still work, so they come first.
enum StrataAnisette {
    static let fallbacks = ["https://ani.iloader.app", "https://mac-ani.jkcoxson.com", "https://ani.sidestore.zip", "https://ani.846969.xyz"]
    static let defaultServer = fallbacks[0]
    private static let service = "com.strata.anisette"

    private static func account(_ server: URL) -> String { (server.host ?? "") + (server.port.map { ":\($0)" } ?? "") }
    /// The identity a server provisioned for this iPhone, kept so Apple keeps seeing the same "computer".
    /// One made before Apple's change of December 2026 (no version) only serves the saved sign-in it belongs to.
    static func saved(for server: URL, newSignIn: Bool) -> (identifier: String, adiPb: String)? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account(server),
                                    kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data,
              let dict = try? JSONSerialization.jsonObject(with: data) as? [String: String],
              let identifier = dict["identifier"], let adiPb = dict["adiPb"], !newSignIn || dict["version"] != nil else { return nil }
        return (identifier, adiPb)
    }
    static func save(identifier: String?, adiPb: String?, for server: URL) {
        guard let identifier, let adiPb, let data = try? JSONSerialization.data(withJSONObject: ["identifier": identifier, "adiPb": adiPb, "version": "2"]) else { return }
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account(server)]
        SecItemDelete(base as CFDictionary)
        var add = base; add[kSecValueData as String] = data; add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }
    static func forget(_ server: URL) {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account(server)] as CFDictionary)
    }

    static var onDevice: Bool { source != .server }
    /// The order for a new sign-in.
    static func newRoutes() -> [String] {
        if source == .iPhone { return [StrataOnDeviceAnisette.route] }
        return (onDevice ? [StrataOnDeviceAnisette.route] : []) + [server] + (triesOthers ? fallbacks : [])
    }
    /// The order for a saved sign-in: Apple knows it by the machine it was made with, so that one always comes first.
    static func routes(savedRoute: String) -> [String] { savedRoute == StrataOnDeviceAnisette.route ? [savedRoute] : [savedRoute] + (triesOthers ? fallbacks : []) }
    static func name(_ route: String) -> String { route == StrataOnDeviceAnisette.route ? "this iPhone" : URL(string: route).flatMap { url in url.host.map { $0 + (url.port.map { ":\($0)" } ?? "") } } ?? route }

    /// Whether Apple turned the machine away, not the account. Another route may work then.
    static func refusedMachine(_ error: Error) -> Bool {
        // Developer-service HTTP/schema failure is not evidence the sign-in identity was refused.
        // Do not repeat full authentication or discard the saved identity to recover this error.
        if error is AppleResponseFailure { return false }
        let text = "\(error)"
        if ["-20970", "-80044", "-80045", "-80046", "-22410", "-22411", "-29003", "-29004", "-45061", "503"].contains(where: text.contains) { return true }
        // Its error page instead of a reply.
        return (error as? CocoaError)?.code == .propertyListReadCorrupt || (error as? URLError)?.code == .badServerResponse
    }

    /// Apple refuses computers whose system is written "macOS", as some servers still do.
    private static func renamed(_ data: AnisetteData) -> AnisetteData {
        AnisetteData(machineID: data.machineID, oneTimePassword: data.oneTimePassword, localUserID: data.localUserID, routingInfo: data.routingInfo,
                     deviceUniqueIdentifier: data.deviceUniqueIdentifier, deviceSerialNumber: data.deviceSerialNumber,
                     deviceDescription: data.deviceDescription.replacingOccurrences(of: "<macOS;", with: "<Mac OS X;"), date: data.date, locale: data.locale, timeZone: data.timeZone)
    }

    /// Gets the data from the first route that works. Returns it with that route.
    static func fetch(routes: [String], newSignIn: Bool = false, report: @escaping (String) -> Void) async throws -> (AnisetteData, String) {
        var tried: [String] = []
        var lastError: Error?
        for candidate in routes where !tried.contains(candidate) {
            tried.append(candidate)
            if candidate == StrataOnDeviceAnisette.route {
                do { return (try await StrataOnDeviceAnisette.fetch(newSignIn: newSignIn, report: report), candidate) } catch {
                    if error is CancellationError { throw error }
                    NSLog("[Strata sign-in] On-device data failed: %@", error.localizedDescription)
                    lastError = error; continue
                }
            }
            guard let url = address(candidate) else { continue }
            report("Getting sign-in data from \(url.host ?? candidate)…")
            let saved = saved(for: url, newSignIn: newSignIn)
            do {
                let response = try await AnisetteManager().getAnisetteData(anisetteURL: url, identifier: saved?.identifier, adiPb: saved?.adiPb)
                if saved == nil { save(identifier: response.localIdentifier, adiPb: response.adiPb, for: url) }
                return (renamed(response.anisette), candidate)
            } catch {
                lastError = error
                if saved != nil { forget(url) }   // a stale saved identity is the usual cause; the next attempt provisions fresh
            }
        }
        throw StrataAddonError("The data Apple's sign-in needs couldn't be made (tried \(tried.map(name).joined(separator: ", "))). Last error: \(lastError?.localizedDescription ?? "unknown").")
    }

    /// Only the error's number or name, for the log: never anything about the account.
    static func code(_ error: Error) -> String {
        if let failure = error as? AppleResponseFailure { return failure.diagnosticLabel }
        if case let AppleAPIError.customError(code, _) = error { return "\(code)" }
        if error is AppleAPIError { return "\(error)" }
        let other = error as NSError; return "\(other.domain) \(other.code)"
    }

    /// Plain-language version of Apple's sign-in errors.
    static func explain(_ error: Error) -> String {
        if let failure = error as? AppleResponseFailure { return failure.localizedDescription }
        let text = "\(error)"
        if text.contains("incorrectCredentials") || text.contains("-20101") || text.contains("-22406") { return "Apple says the Apple ID or password is wrong." }
        if text.contains("-20209") || text.contains("accountLocked") { return "Apple has locked this Apple ID for security reasons. Unlock it at iforgot.apple.com, then wait before signing in again." }
        if text.contains("503") || (error as? CocoaError)?.code == .propertyListReadCorrupt { return "Apple is temporarily refusing sign-ins from this device after several attempts. Wait 30–60 minutes and try once." }
        if text.contains("-20970") || text.contains("-29004") {
            return "Apple didn't accept this sign-in. Check that the Apple ID is written correctly. If it is, this isn't about your password: wait an hour, then try once more."
        }
        if text.contains("-36607") || text.contains("(-1)") || text.contains("code: -1,") {
            return "Apple can't sign this Apple ID in. Check that it is written correctly, and that it signs in at account.apple.com: it may be locked there. Then try once more."
        }
        if text.contains("-29003") || text.contains("environment mismatch") || text.contains("invalidEndProvisioningData") {
            return "Apple rejected the sign-in data. Try again in a while, or choose another source under Sign-in data."
        }
        if text.contains("incorrectVerificationCode") { return "The verification code was wrong or expired. Sign in again." }
        return (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
    }
}

// MARK: - Account model

/// Strata's own Apple account connection (no SideStore screens). The password is used for this sign-in only
/// and never stored. With "Stay signed in", Apple's session token is kept in this iPhone's Keychain for refreshes.
@MainActor final class StrataAppleAccount: ObservableObject {
    static let shared = StrataAppleAccount()
    struct CertificateRow: Identifiable { let id: String; let name: String; let machine: String; let serial: String; let rawSerial: String; let expires: Date? }

    @Published var appleID = ""
    @Published var password = ""
    @Published var code = ""
    @Published var needsCode = false
    @Published private(set) var codeNumbers: [Authentication.TrustedNumber] = []
    @Published private(set) var busy = false
    @Published var status = ""
    @Published private(set) var signedIn = false
    @Published private(set) var teamName = ""
    @Published private(set) var certificates: [CertificateRow] = []
    @Published private(set) var appIDs: [AppID] = []
    @Published private(set) var deviceCount = 0
    @Published private(set) var guestSerial = StrataInstallSigning.guestSigningSerial()

    private var session: AppleAPISession?
    private var team: Team?
    /// Identity for matching a prepared refresh without reauthenticating over the network.
    var refreshTeamID: String? { team?.identifier ?? StrataSavedSession.load()?.teamID }
    private var anisetteDate = Date.distantPast
    private var verification: ((String?) -> Void)?
    /// The route the data in use came from, and whether it is the one the sign-in was made with.
    @Published private(set) var route = StrataSavedSession.load()?.server ?? ""
    private var onOwnRoute = true
    static var staySignedIn: Bool { LCUtils.appGroupUserDefault.object(forKey: "StrataStaySignedIn") as? Bool ?? true }

    /// Account and certificate actions must not compete with the refresh controller or a Shortcut.
    var canBeginAccountAction: Bool {
        !busy && !refreshing && !StrataAutoRefresh.shared.isRequestActive && !StrataAutoRefresh.shared.shortcutOpening &&
            !StrataNativeRefreshBridge.isRunning &&
            LCUtils.appGroupUserDefault.double(forKey: "StrataShortcutRefreshRunningUntil") < Date().timeIntervalSince1970
    }

    func signIn() {
        guard canBeginAccountAction else { return }
        guard !appleID.isEmpty, !password.isEmpty else { status = "Enter your Apple ID and password."; return }
        busy = true; status = "Signing in…"
        let email = appleID, secret = password
        Task {
            defer { password = ""; code = ""; busy = false }
            do {
                let (account, authenticated, used) = try await authenticate(email: email, password: secret, routes: StrataAnisette.newRoutes())
                let teams = try await AppleAPI.shared.fetchTeamsForAccount(account: account, session: authenticated)
                let wanted = StrataInstallSigning.current.teamID
                guard let chosen = teams.first(where: { $0.identifier == wanted }) ?? teams.first else {
                    throw StrataAddonError("This Apple ID has no development team.")
                }
                session = authenticated; team = chosen; teamName = chosen.name; signedIn = true; anisetteDate = Date()
                if Self.staySignedIn { StrataSavedSession(dsid: authenticated.dsid, token: authenticated.authToken, server: used, teamID: chosen.identifier, name: chosen.name).save() }
                route = used; onOwnRoute = true
                if let wanted, chosen.identifier != wanted {
                    status = "Signed in. Note: Strata is installed with a different team (\(wanted)); use the Apple ID that installed Strata."
                } else { status = "Signed in." }
                StrataAutoRefresh.shared.schedule()   // possible from now on
                await reloadWithinOperation()
            } catch { status = StrataAnisette.explain(error) }
        }
    }
    /// Asks Apple once. Only when Apple turns this iPhone's own sign-in data away, before asking for a code, does it
    /// try once more with a server's: repeated sign-ins can get an account locked.
    private func authenticate(email: String, password: String, routes: [String], retried: Bool = false) async throws -> (Account, AppleAPISession, String) {
        let (anisette, used) = try await StrataAnisette.fetch(routes: routes, newSignIn: true) { [weak self] message in Task { @MainActor in self?.status = message } }
        status = "Signing in to Apple…"
        var askedForCode = false
        Authentication.codeTrace = { event in Task { @MainActor in StrataRefreshLog.add("sign-in code: " + event) } }
        do {
            let (account, session) = try await AppleAPI.shared.authenticate(appleID: email, password: password, anisetteData: anisette) { [weak self] callback in
                await MainActor.run {
                    guard let self else { callback(nil); return }
                    askedForCode = true
                    self.verification = callback; self.code = ""; self.needsCode = true
                    self.status = Authentication.lastCodeDelivery; self.codeNumbers = Authentication.trustedNumbers
                }
            }
            return (account, session, used)
        } catch {
            StrataRefreshLog.add("sign-in: with data from \(StrataAnisette.name(used)): \(StrataAnisette.code(error))")
            let others = routes.filter { $0 != StrataOnDeviceAnisette.route }
            guard used == StrataOnDeviceAnisette.route, !askedForCode, StrataAnisette.refusedMachine(error) else { throw error }
            NSLog("[Strata sign-in] Apple refused the on-device data: %@", "\(error)")
            // These mean the identity itself is no good; anything else may be a temporary refusal, so it is kept.
            let unusable = ["-20970", "-22410", "-29004", "-45061"].contains(where: "\(error)".contains)
            if unusable { StrataOnDeviceAnisette.forget() }
            // Some new identities are refused at random, before Apple looks at the account. Another one usually works.
            if !retried, "\(error)".contains("-29004") {
                status = "Trying once more with new sign-in data…"
                try await Task.sleep(nanoseconds: 2_000_000_000)
                return try await authenticate(email: email, password: password, routes: routes, retried: true)
            }
            guard !others.isEmpty else { throw error }
            status = "Trying a sign-in server instead…"
            try await Task.sleep(nanoseconds: 2_000_000_000)
            return try await authenticate(email: email, password: password, routes: others)
        }
    }
    func submitCode() {
        let value = code.trimmingCharacters(in: .whitespaces)
        guard value.count == 6, let callback = verification else { return }
        verification = nil; needsCode = false; callback(value)
    }
    func resendCode() {
        Task { status = await Authentication.resendTrustedDeviceCode(); needsCode = true }
    }
    func textCode(to number: Int? = nil) {
        Task { status = await Authentication.sendCodeBySMS(to: number); codeNumbers = Authentication.trustedNumbers; needsCode = true }
    }
    func cancelCode() {
        let callback = verification; verification = nil; needsCode = false; callback?(nil)
    }
    /// The signed-in session with fresh one-time data, restoring the saved sign-in when Strata was just opened.
    func activeSession() async throws -> (AppleAPISession, Team) {
        let saved = StrataSavedSession.load()
        // Without "Stay signed in" nothing is saved, and the route of this session is the one in memory.
        let own = saved?.server ?? (route.isEmpty ? StrataAnisette.defaultServer : route)
        let routes = StrataAnisette.routes(savedRoute: own)
        if let session, let team {
            if Date().timeIntervalSince(anisetteDate) > 20 {   // the one-time password only works briefly
                let (data, used) = try await StrataAnisette.fetch(routes: routes) { _ in }
                session.anisetteData = data; onOwnRoute = used == own
                anisetteDate = Date()
            }
            return (session, team)
        }
        guard let saved else { throw StrataAddonError("Sign in first: Settings → Apple Account & Signing.") }
        let (data, used) = try await StrataAnisette.fetch(routes: routes) { _ in }
        onOwnRoute = used == own
        let restored = AppleAPISession(dsid: saved.dsid, authToken: saved.token, anisetteData: data)
        anisetteDate = Date()
        let teams = try await portal("listTeams", session: restored, team: nil)["teams"] as? [[String: Any]] ?? []
        let account = try await AppleAPI.shared.fetchAccount(session: restored)
        let parsed = teams.compactMap { Team(account: account, responseDictionary: $0) }
        guard let chosen = parsed.first(where: { $0.identifier == saved.teamID }) else { throw StrataAddonError("The saved Apple ID no longer has the team Strata uses. Sign in again.") }
        session = restored; team = chosen; teamName = chosen.name; signedIn = true; route = own
        if saved.name != chosen.name { StrataSavedSession(dsid: saved.dsid, token: saved.token, server: saved.server, teamID: saved.teamID, name: chosen.name).save() }
        return (restored, chosen)
    }
    /// Shows the saved sign-in's account when the screen opens.
    func restoreSignIn() {
        guard !signedIn, canBeginAccountAction, StrataSavedSession.load() != nil else { return }
        busy = true; status = "Restoring your sign-in…"
        Task {
            defer { busy = false }
            do { _ = try await activeSession(); status = ""; await reloadWithinOperation() } catch { status = error.localizedDescription }
        }
    }
    /// Apple no longer accepts the session. Returns what to tell the user.
    func signedOutByApple() -> String {
        // With a backup server's machine Apple may refuse a sign-in that is still good, so that one is kept.
        guard onOwnRoute else { session = nil; signedIn = false; return "\(StrataAnisette.name(route)) didn't answer, and Apple didn't accept another server for your sign-in. Try again later, or sign in again." }
        StrataSavedSession.forget(); session = nil; team = nil; signedIn = false
        return "Your Apple sign-in has expired. Sign in again in Apple Account & Signing."
    }
    /// For work outside this file that must not overlap a refresh. Keeps going when you leave Strata.
    func exclusively(_ work: () async throws -> String) async throws -> String {
        guard canBeginAccountAction else { throw StrataAddonError("Strata is still busy with something else. Try again when it's done.") }
        refreshing = true; refreshProgress = 0
        let keepAlive = AVAudioPlayerKeepAlive(); keepAlive.start()
        defer { refreshing = false; keepAlive.stop() }
        do { let message = try await work(); status = message; return message } catch { status = error.localizedDescription; throw error }
    }
    func progress(_ step: String, _ fraction: Double) { status = step; refreshProgress = fraction }
    func createCertificate() {
        guard canBeginAccountAction else { return }
        busy = true; status = "Creating a certificate…"
        Task {
            defer { busy = false }
            do { let message = try await makeCertificate(); await reloadWithinOperation(); status = message } catch { status = error.localizedDescription }
        }
    }
    func signOut() {
        guard canBeginAccountAction else { return }
        StrataSavedSession.forget(); StrataPreparedRefresh.forget(); session = nil; team = nil; signedIn = false; certificates = []; appIDs = []; deviceCount = 0; route = ""; status = "Signed out." }

    func reload() async {
        guard canBeginAccountAction else { return }
        busy = true
        defer { busy = false }
        await reloadWithinOperation()
    }
    /// Keep the last displayed list if Apple returns an unknown shape; absence is meaningful only
    /// after every listed row has supplied its certificate identity.
    private func readCertificateList(_ session: AppleAPISession, team: Team) async throws -> ([[String: Any]], [CertificateRow]) {
        let response = try await portal("ios/listAllDevelopmentCerts", session: session, team: team)
        guard let list = response["certificates"] as? [[String: Any]] else {
            throw StrataAddonError("Apple didn't return a certificate list. The previous list was kept.")
        }
        // The inventory is authoritative only if every serial is unambiguous. Do not strip
        // arbitrary characters from portal input: a malformed target could otherwise appear absent.
        func canonicalSerial(_ raw: String) -> String? {
            guard (1...59).contains(raw.utf8.count) else { return nil }
            let octets = raw.split(separator: ":", omittingEmptySubsequences: false)
            if octets.count > 1 && (octets.count > 20 || !octets.allSatisfy({ $0.utf8.count == 2 })) { return nil }
            let compact = octets.joined()
            guard (1...40).contains(compact.utf8.count),
                  compact.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }) else { return nil }
            let serial = compact.uppercased().drop(while: { $0 == "0" })
            return serial.isEmpty ? nil : String(serial)
        }
        let unreadable = StrataAddonError("Apple returned an invalid or duplicate certificate identity. The previous list was kept.")
        var seenSerial = Set<String>(), seenID = Set<String>()
        let rows = try list.map { item -> CertificateRow in
            let fields = ["serialNumber", "serialNum"].compactMap { item[$0] }
            guard let raw = fields.first as? String, let serial = canonicalSerial(raw),
                  fields.allSatisfy({ ($0 as? String).flatMap(canonicalSerial) == serial }),
                  seenSerial.insert(serial).inserted else { throw unreadable }
            let id: String
            if let value = item["certificateId"] {
                guard let text = value as? String, !text.isEmpty, text == text.trimmingCharacters(in: .whitespacesAndNewlines) else { throw unreadable }
                id = text
            } else { id = serial }
            guard seenID.insert(id).inserted else { throw unreadable }
            return CertificateRow(id: id, name: item["name"] as? String ?? "Development certificate",
                                  machine: item["machineName"] as? String ?? "", serial: serial, rawSerial: raw,
                                  expires: item["expirationDate"] as? Date)
        }
        return (list, rows)
    }
    private func reloadWithinOperation() async {
        do {
            let (session, team) = try await activeSession()
            let (list, rows) = try await readCertificateList(session, team: team)
            certificates = rows
            guestSerial = StrataInstallSigning.guestSigningSerial()
            // No certificate for added apps, or one Apple no longer lists (revoked): use the one Strata came with.
            if !list.isEmpty, !certificates.contains(where: { $0.serial == guestSerial }), adoptInstallerCertificate(list) { status = Self.adopted }
            appIDs = try await AppleAPI.shared.fetchAppIDsForTeam(team: team, session: session)
            deviceCount = try await AppleAPI.shared.fetchDevicesForTeam(team: team, session: session, types: .iPhone).count
        } catch { status = error.localizedDescription }
    }

    func revoke(_ row: CertificateRow) {
        guard canBeginAccountAction, let requestedTeam = refreshTeamID,
              certificates.contains(where: { $0.id == row.id && $0.rawSerial == row.rawSerial }) else { return }
        guard !StrataInstallSigning.current.certificateSerials.isEmpty else {
            status = "Strata couldn't identify its own signing certificate. No certificate was revoked."; return
        }
        guard !StrataInstallSigning.current.certificateSerials.contains(row.serial) else {
            status = "That certificate signs Strata itself. Revoking it would stop Strata from opening, so Strata won't do it."; return
        }
        busy = true; status = "Revoking…"
        Task {
            defer { busy = false }
            do {
                let (session, team) = try await activeSession()
                guard team.identifier == requestedTeam,
                      !StrataInstallSigning.current.certificateSerials.isEmpty,
                      !StrataInstallSigning.current.certificateSerials.contains(row.serial) else {
                    throw StrataAddonError("The team or signing certificate changed. Reload the list and review the certificate again.")
                }
                // No automatic repeat of a revocation, even if the reply is malformed.
                _ = try await portal("ios/revokeDevelopmentCert", ["serialNumber": row.rawSerial], session: session, team: team)
                let updated: [CertificateRow]
                do { (_, updated) = try await readCertificateList(session, team: team) }
                catch {
                    throw StrataAddonError("Apple accepted the revocation request, but its certificate list couldn't be verified. Reload the list before doing anything else.")
                }
                certificates = updated
                guard !updated.contains(where: { $0.serial == row.serial }) else {
                    throw StrataAddonError("Apple still lists this certificate. Revocation is not confirmed. Reload the list later.")
                }
                status = "Revoked \(row.name) (\(row.machine)). Apps signed only with it stop opening."
            } catch { status = error.localizedDescription }
        }
    }

    // MARK: Refresh Strata itself

    @Published private(set) var refreshing = false
    @Published private(set) var refreshProgress = 0.0

    /// Renews Strata's 7-day profiles (or signs Strata again when its certificate changed). Apps and data stay.
    func refreshStrata() {
        guard !refreshing, !busy else { return }
        StrataAutoRefresh.shared.run()
    }
    /// The refresh with its progress shown here; used by the account screen, the reminder and Settings → Refresh.
    func runRefresh(interactive: Bool = true) async throws -> String {
        guard !refreshing, !busy else { throw StrataAddonError("A Strata refresh is already running.") }
        refreshing = true; refreshProgress = 0
        // Keeps a refresh you started going when you leave Strata.
        let keepAlive = interactive ? AVAudioPlayerKeepAlive() : nil; keepAlive?.start()
        defer { refreshing = false; keepAlive?.stop() }
        do {
            let message = try await renew(interactive: interactive) { [weak self] step, fraction in self?.status = step; self?.refreshProgress = fraction }
            status = message
            return message
        } catch let error as StrataMobileDataError { status = error.localizedDescription; throw error }
        catch { status = "Refresh didn't finish: " + error.localizedDescription; throw error }
    }

    /// Certificate files an installer (iloader, AltServer) left inside Strata: in the app itself, or in the
    /// InstallerCompatibility framework (see the packager), where iloader puts it.
    nonisolated static func installerCertificates(in app: URL) -> [Data] {
        let frameworks = (try? FileManager.default.contentsOfDirectory(at: app.appendingPathComponent("Frameworks"), includingPropertiesForKeys: nil)) ?? []
        return ([app] + frameworks.filter { $0.pathExtension == "framework" }).compactMap { try? Data(contentsOf: $0.appendingPathComponent("ALTCertificate.p12")) }
    }
    /// Installers protect that file with the certificate's machine ID, which Apple's certificate list contains.
    private func adoptInstallerCertificate(_ list: [[String: Any]]) -> Bool {
        let machineIDs = list.compactMap { $0["machineId"] as? String }.filter { !$0.isEmpty }
        for p12 in Self.installerCertificates(in: Bundle.main.bundleURL) {
            for machineID in machineIDs {
                guard let readable = LCUtils.strataAppleReadableP12(p12, password: machineID),
                      let der = StrataIdentity(p12: readable, password: machineID).certificate,
                      list.contains(where: { $0["certContent"] as? Data == der }) else { continue }   // Apple still lists it
                do { try store(readable, password: machineID); return true } catch { status = error.localizedDescription; return false }
            }
        }
        return false
    }
    private func store(_ p12: Data, password: String) throws {
        try LCSharedUtils.strataStoreSigningIdentity(p12, password: password)
        for defaults in [LCUtils.appGroupUserDefault, UserDefaults.standard] {
            defaults.removeObject(forKey: "LCCertificateData"); defaults.removeObject(forKey: "LCCertificatePassword")
        }
        LCUtils.appGroupUserDefault.set(NSDate.now, forKey: "LCCertificateUpdateDate")
        guestSerial = StrataInstallSigning.guestSigningSerial()
    }
    /// Uses the certificate Strata was installed with. Needs the Apple sign-in.
    func useInstalledCertificate() {
        guard canBeginAccountAction else { return }
        guard signedIn || StrataSavedSession.load() != nil else {
            status = useSideStoreCertificate() ? Self.adopted : "Sign in with your Apple ID first. Strata then picks up its certificate by itself."; return
        }
        busy = true; status = "Looking for Strata's certificate…"
        Task {
            defer { busy = false }
            do {
                let (session, team) = try await activeSession()
                let list = try await portal("ios/listAllDevelopmentCerts", session: session, team: team)["certificates"] as? [[String: Any]] ?? []
                if adoptInstallerCertificate(list) || useSideStoreCertificate() { await reloadWithinOperation(); status = Self.adopted }
                else { status = "The app that installed Strata didn't leave a certificate that is still valid. Tap Create a certificate, then Refresh Strata now." }
            } catch { status = error.localizedDescription }
        }
    }
    private static let adopted = "Strata now signs added apps with the certificate it is installed with."
    /// The one the SideStore in earlier versions saved.
    private func useSideStoreCertificate() -> Bool {
        let query: (String) -> Data? = { account in
            let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account, kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne, kSecAttrService as String: "com.kdt.livecontainer",
                                    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny]
            var item: CFTypeRef?
            return SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess ? item as? Data : nil
        }
        guard let saved = query("signingCertificate") else { return false }
        let password = query("signingCertificatePassword").flatMap { String(data: $0, encoding: .utf8) } ?? ""
        let certificate = LCUtils.strataAppleReadableP12(saved, password: password) ?? saved
        // An old one Strata isn't signed with any more would only make added apps fail to open.
        guard let der = StrataIdentity(p12: certificate, password: password).certificate, let serial = StrataInstallSigning.serial(ofDER: der),
              StrataInstallSigning.current.certificateSerials.contains(serial) else { return false }
        return (try? store(certificate, password: password)) != nil
    }
}

// MARK: - Signing in (the account screen and the welcome screens use the same one)

extension View {
    /// A standard Button label, with an accessible full-row tap target.
    /// Keep Button semantics rather than competing gestures on SwiftUI Forms.
    func strataActionTarget() -> some View {
        frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .contentShape(Rectangle())
    }
}

struct StrataSignInSection: View {
    @ObservedObject private var account = StrataAppleAccount.shared
    @ObservedObject private var refresh = StrataAutoRefresh.shared
    @AppStorage("StrataStaySignedIn", store: LCUtils.appGroupUserDefault) private var staySignedIn = true
    var body: some View {
        Section {
            TextField("Apple ID", text: $account.appleID).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.emailAddress).textContentType(.username)
                .frame(minHeight: 44)
                .accessibilityIdentifier("account.appleID")
            SecureField("Password", text: $account.password).textContentType(.password).submitLabel(.go).onSubmit { account.signIn() }
                .frame(minHeight: 44)
                .accessibilityIdentifier("account.password")
            Toggle("Stay signed in for refreshes", isOn: $staySignedIn)
                .disabled(!account.canBeginAccountAction || refresh.isRequestActive)
                .accessibilityIdentifier("account.staySignedIn")
                .onChange(of: staySignedIn) { on in if !on { StrataSavedSession.forget() } }
            Button { account.signIn() } label: {
                HStack { Label("Sign In", systemImage: "person.crop.circle.badge.checkmark"); if account.busy { Spacer(); ProgressView() } }.strataActionTarget()
            }
                .buttonStyle(.borderless)
                .disabled(!account.canBeginAccountAction || refresh.isRequestActive || account.appleID.isEmpty || account.password.isEmpty).accessibilityIdentifier("account.signIn")
            NavigationLink { StrataAnisetteSettingsView() } label: { Label("Sign-in data (anisette)", systemImage: "desktopcomputer").strataActionTarget() }
                .disabled(refresh.isRequestActive || account.refreshing).accessibilityIdentifier("account.anisette")
        } header: { Text("Apple Account") } footer: {
            Text("Use the Apple ID Strata was installed with. Your password goes only to Apple and isn't stored. Staying signed in keeps Apple's session token in this iPhone's Keychain, which automatic refresh needs.")
        }
        .strataSettingsGlassRows()
    }
}
extension View {
    /// Apple's two-factor question, for any screen that shows StrataSignInSection.
    func strataVerificationCode() -> some View { modifier(StrataVerificationCode()) }
}
private struct StrataVerificationCode: ViewModifier {
    @ObservedObject private var account = StrataAppleAccount.shared
    func body(content: Content) -> some View {
        content.alert("Apple verification code", isPresented: $account.needsCode) {
            TextField("6-digit code", text: $account.code).keyboardType(.numberPad).textContentType(.oneTimeCode)
            Button("Continue") { account.submitCode() }
            if account.codeNumbers.count > 1 {
                ForEach(account.codeNumbers) { number in Button("Text the Number Ending in \(number.lastDigits)") { account.textCode(to: number.id) } }
            } else { Button("Text Me a Code") { account.textCode() } }
            Button("Ask My Devices Again") { account.resendCode() }
            Button("Cancel", role: .cancel) { account.cancelCode() }
        } message: { Text(account.status.isEmpty ? "Enter the code Apple shows on your devices." : account.status) }
    }
}

// MARK: - Account screen

struct StrataAppleAccountView: View {
    @ObservedObject private var account = StrataAppleAccount.shared
    @ObservedObject private var refresh = StrataAutoRefresh.shared
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var confirmRevoke: StrataAppleAccount.CertificateRow?
    private var expiration: Date? { StrataRefreshExpiry.installedExpiry() }
    private let install = StrataInstallSigning.current
    private var actionsLocked: Bool {
        !account.canBeginAccountAction || refresh.isRequestActive
    }
    private var refreshTitle: String {
        if refresh.stopping { return "Stopping…" }
        if refresh.connecting { return "Connecting…" }
        if refresh.shortcutOpening { return "Opening Shortcuts…" }
        if refresh.externalShortcutActive { return "Shortcut refresh active…" }
        if refresh.busy { return "Refreshing…" }
        return "Refresh Strata now"
    }

    var body: some View {
        let expiry = expiration // Read the installed profile once per body update.
        Form {
            Section {
                accountOverview(expiration: expiry)
            }
            .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
            .listRowBackground(Color.clear).listRowSeparator(.hidden)
            Section {
                row("Team", install.teamName.map { "\($0) (\(install.teamID ?? ""))" } ?? "Unknown")
                row("Signature valid until", expiry.map { $0.formatted(date: .abbreviated, time: .shortened) } ?? "Unknown")
                if let expiration = expiry {
                    let days = Calendar.current.dateComponents([.day], from: Date(), to: expiration).day ?? 0
                    Label(days >= 0 ? "\(days) day\(days == 1 ? "" : "s") left" : "Expired", systemImage: days < 2 ? "exclamationmark.triangle.fill" : "checkmark.seal")
                        .foregroundStyle(days < 2 ? .orange : .green)
                }
                row("Extra memory", install.increasedMemory ? "Included" : "Not in this signature")
                Label(account.guestSerial == nil ? "No certificate for signing added apps. Sign in below and Strata picks it up." : "Signing added apps: ready", systemImage: account.guestSerial == nil ? "circle.dashed" : "checkmark.circle.fill")
                    .foregroundStyle(account.guestSerial == nil ? Color.secondary : Color.green)
                Button { account.useInstalledCertificate() } label: { Label("Use the certificate Strata is installed with", systemImage: "key.fill").strataActionTarget() }
                    .buttonStyle(.borderless).disabled(actionsLocked).accessibilityIdentifier("account.useInstalled")
            } header: { StrataSettingsSectionTitle("This install", symbol: "iphone") }
            .strataSettingsGlassRows()
            if !account.signedIn {
                StrataSignInSection()
            } else {
                Section {
                    row("Team", account.teamName)
                    row("App IDs", "\(account.appIDs.count) registered")
                    row("Devices", "\(account.deviceCount)")
                    NavigationLink { StrataAnisetteSettingsView() } label: { row("Sign-in data from", account.route.isEmpty ? "" : StrataAnisette.name(account.route)).strataActionTarget() }
                        .disabled(actionsLocked)
                        .accessibilityIdentifier("account.anisette")
                    Button { Task { await account.reload() } } label: { Label("Reload", systemImage: "arrow.clockwise").strataActionTarget() }
                        .buttonStyle(.borderless).disabled(actionsLocked).accessibilityIdentifier("account.reload")
                    Button(role: .destructive) { account.signOut() } label: { Label("Sign Out", systemImage: "rectangle.portrait.and.arrow.right").strataActionTarget() }
                        .buttonStyle(.borderless).disabled(actionsLocked).accessibilityIdentifier("account.signOut")
                } header: { StrataSettingsSectionTitle("Apple Account", symbol: "person.crop.circle") } footer: {
                    if account.route != StrataOnDeviceAnisette.route, StrataAnisette.onDevice { Text("This sign-in still depends on a server. Sign out and in again to use data made on this iPhone.") }
                }
                .strataSettingsGlassRows()
                Section {
                    ForEach(account.certificates) { cert in
                        VStack(alignment: .leading, spacing: 9) {
                            HStack(alignment: .top, spacing: 12) {
                                Image(systemName: "checkmark.seal")
                                    .font(.system(size: 18, weight: .semibold)).foregroundStyle(.secondary)
                                    .frame(width: 36, height: 36)
                                    .background(Color.blue.opacity(0.12), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                                    .accessibilityHidden(true)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(cert.machine.isEmpty ? cert.name : cert.machine).font(.headline)
                                        .fixedSize(horizontal: false, vertical: true)
                                    Text(cert.name).font(.caption).foregroundStyle(.secondary)
                                    if let expires = cert.expires {
                                        Text("Expires " + expires.formatted(date: .abbreviated, time: .omitted))
                                            .font(.caption).foregroundStyle(.secondary)
                                    }
                                    // Vertical badges wrap cleanly at accessibility text sizes.
                                    if install.certificateSerials.contains(cert.serial) { badge("Strata", .blue) }
                                    if cert.serial == account.guestSerial { badge("Signs added apps", .green) }
                                }
                            }
                            if !install.certificateSerials.contains(cert.serial) {
                                Button { confirmRevoke = cert } label: {
                                    Text("Review revocation…").font(.footnote).strataActionTarget()
                                }
                                .buttonStyle(.borderless).disabled(actionsLocked)
                                .accessibilityIdentifier("account.reviewRevocation")
                            }
                        }
                        .padding(.vertical, 4)
                        .swipeActions(allowsFullSwipe: false) {
                            if !actionsLocked && !install.certificateSerials.contains(cert.serial) {
                                Button("Revoke", role: .destructive) { confirmRevoke = cert }
                            }
                        }
                    }
                    Button { account.createCertificate() } label: { Label("Create a certificate", systemImage: "plus.circle").strataActionTarget() }
                        .buttonStyle(.borderless).disabled(actionsLocked)
                        .accessibilityIdentifier("account.createCertificate")
                } header: { StrataSettingsSectionTitle("Development certificates", symbol: "checkmark.seal") } footer: {
                    Text("Tap Review revocation or swipe to review a certificate you no longer use (free accounts have a small limit). The one marked Strata signs Strata itself and can't be revoked here. You only need to create one if a refresh asks for it, or to sign added apps when no certificate is ready.")
                }
                .strataSettingsGlassRows()
                Section {
                    ForEach(account.appIDs, id: \.identifier) { id in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(id.name).font(.subheadline.weight(.semibold))
                            Text(id.bundleIdentifier).font(.caption.monospaced()).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                            if let date = id.expirationDate { Text("Expires " + date.formatted(date: .abbreviated, time: .omitted)).font(.caption2).foregroundStyle(.secondary) }
                        }
                    }
                } header: { StrataSettingsSectionTitle("App IDs", symbol: "app.badge") }
                .strataSettingsGlassRows()
            }
            Group {
                Section {
                    if refresh.connecting || refresh.shortcutOpening { ProgressView() }
                    if account.refreshing {
                        ProgressView(value: account.refreshProgress)
                        Text(account.status).font(.footnote).foregroundStyle(.secondary)
                    }
                    Button { account.refreshStrata() } label: { Label(refreshTitle, systemImage: "arrow.triangle.2.circlepath").strataActionTarget() }
                        .buttonStyle(.borderless).disabled(!account.signedIn || actionsLocked)
                        .accessibilityIdentifier("account.refresh")
                    Text(refresh.status).font(.footnote).foregroundStyle(.secondary).textSelection(.enabled)
                        .accessibilityIdentifier("account.refreshStatus")
                    if refresh.isRequestActive && !refresh.stopping {
                        Button(role: .cancel) { refresh.cancel(message: "Cancellation requested.") } label: { Text("Cancel refresh").strataActionTarget() }
                            .buttonStyle(.borderless).accessibilityIdentifier("account.cancelRefresh")
                    }
                    if !account.signedIn { Text("Sign in above first.").font(.footnote).foregroundStyle(.secondary) }
                } header: { StrataSettingsSectionTitle("Refresh", symbol: "arrow.triangle.2.circlepath") } footer: {
                    Text("Gets new 7-day profiles from Apple and installs them through \(StrataVPN.name), so connect it first. It takes seconds and keeps all your apps and data. If the certificate changed, Strata signs itself again instead and closes when iOS replaces it; open it again.")
                }
                .strataSettingsGlassRows()
            }
            if account.busy { Section { ProgressView() }.strataSettingsGlassRows() }
            if !account.refreshing && !account.status.isEmpty {
                Section {
                    Text(account.status).font(.footnote).textSelection(.enabled)
                } header: { StrataSettingsSectionTitle("Status", symbol: "info.circle") }
                .strataSettingsGlassRows()
            }
            Section {
                NavigationLink { StrataPairingView() } label: { Label("Pairing file", systemImage: "link.badge.plus").strataActionTarget() }
                    .disabled(actionsLocked).accessibilityIdentifier("account.pairing")
            } header: { StrataSettingsSectionTitle("Device connection", symbol: "link") } footer: { Text("Strata makes its own pairing file on this iPhone (iOS 27 and later) for built-in JIT.") }
            .strataSettingsGlassRows()
        }
        .strataSettingsGlassPage(force: true)
        .environment(\.strataSettingsGlassEnabled, true)
        .navigationTitle("Apple Account & Signing").navigationBarTitleDisplayMode(.inline)
        .onAppear { account.restoreSignIn() }
        .strataVerificationCode()
        .confirmationDialog("Revoke this certificate?", isPresented: Binding(get: { confirmRevoke != nil }, set: { if !$0 { confirmRevoke = nil } }), titleVisibility: .visible) {
            Button("Revoke", role: .destructive) { if !actionsLocked, let cert = confirmRevoke { account.revoke(cert) }; confirmRevoke = nil }
                .disabled(actionsLocked)
            Button("Cancel", role: .cancel) { confirmRevoke = nil }
        } message: { Text("Apps signed only with \(confirmRevoke?.machine ?? "it") stop opening until they're signed again. This can't be undone.") }
    }
    private func accountOverview(expiration: Date?) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 14) {
                Image(systemName: "person.crop.circle.badge.checkmark")
                    .font(.system(size: 30, weight: .medium))
                    .symbolRenderingMode(.hierarchical).foregroundStyle(.primary)
                    .frame(width: 58, height: 58)
                    .background(Color.blue.opacity(0.18), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text("SIGNING & SECURITY").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                    Text(account.signedIn && !account.teamName.isEmpty ? account.teamName : "Apple Account")
                        .font(.title3.weight(.semibold)).foregroundStyle(.primary)
                        .fixedSize(horizontal: false, vertical: true)
                    Label(account.signedIn ? "Signed in" : "Sign in to manage signing",
                          systemImage: account.signedIn ? "checkmark.circle.fill" : "person.crop.circle.badge.plus")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
            }
            Divider()
            VStack(alignment: .leading, spacing: 4) {
                Text("Current signature").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                if let expiration {
                    let expired = expiration <= Date()
                    Label(expired ? "Expired" : "Valid until " + expiration.formatted(date: .abbreviated, time: .shortened),
                          systemImage: expired ? "exclamationmark.triangle.fill" : "checkmark.shield")
                        .font(.subheadline.weight(.semibold)).foregroundStyle(.primary)
                } else {
                    Label("Expiration unavailable", systemImage: "questionmark.circle")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                Label(account.guestSerial == nil ? "No local signing certificate" : "Local signing certificate ready",
                      systemImage: account.guestSerial == nil ? "key" : "key.fill")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .strataSettingsGlassSurface(radius: 26)
    }

    @ViewBuilder private func row(_ title: String, _ value: String) -> some View {
        if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                Text(value).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }.frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
        } else {
            HStack(alignment: .firstTextBaseline) {
                Text(title)
                Spacer(minLength: 10)
                Text(value).foregroundStyle(.secondary).multilineTextAlignment(.trailing)
                    .fixedSize(horizontal: false, vertical: true)
            }.frame(minHeight: 44)
        }
    }
    private func badge(_ text: String, _ color: Color) -> some View {
        Label(text, systemImage: "checkmark.circle")
            .font(.caption2.weight(.semibold))
            .foregroundStyle(.primary).padding(.horizontal, 8).padding(.vertical, 5)
            .background(color.opacity(0.14), in: Capsule())
            .fixedSize(horizontal: false, vertical: true)
    }
}

// MARK: - On-device pairing

@MainActor final class StrataPairingSession: NSObject, ObservableObject, NetServiceDelegate {
    @Published var phase = "idle"
    @Published var pin: String?
    @Published var running = false
    @Published var hasPairing = FileManager.default.fileExists(atPath: LiveBoardBuiltInJIT.pairingURL.path)
    private let host = StrataPairingHost()
    private var service: NetService?
    private var keepAlive: AVAudioPlayerKeepAlive?

    func start() {
        guard !running else { return }
        guard #available(iOS 27.0, *) else { phase = "On-device pairing needs iOS 27 or later. Import a pairing file made on a computer instead."; return }
        running = true; pin = nil; phase = "Starting…"
        keepAlive = AVAudioPlayerKeepAlive(); keepAlive?.start()
        host.start(withName: "Strata", ready: { [weak self] id, port, txt in
            guard let self else { return }
            let service = NetService(domain: "local.", type: "_remotepairing-pairable-host._tcp.", name: id, port: Int32(port))
            service.delegate = self
            service.setTXTRecord(NetService.data(fromTXTRecord: txt))
            service.publish()
            self.service = service
            self.phase = "In the Settings app, open Privacy & Security › Developer Mode and choose \"Pair with Strata\". Then come back here for the code."
        }, pin: { [weak self] pin in
            self?.pin = pin
            self?.phase = "Go back to the Settings app and type it there."
        }, completion: { [weak self] data, device, error in
            guard let self else { return }
            self.stopAdvertising()
            if let data {
                do {
                    try LiveBoardBuiltInJIT.savePairing(data)
                    self.hasPairing = true
                    self.phase = "Paired\(device.map { " with \($0)" } ?? ""). Built-in JIT can use it now."
                } catch { self.phase = error.localizedDescription }
            } else { self.phase = error?.localizedDescription ?? "Pairing failed." }
        })
    }
    func cancel() { host.cancel(); stopAdvertising(); phase = hasPairing ? "idle" : "Cancelled." }
    private func stopAdvertising() { service?.stop(); service = nil; keepAlive?.stop(); keepAlive = nil; running = false; pin = nil }
    nonisolated func netService(_ sender: NetService, didNotPublish errorDict: [String: NSNumber]) {
        Task { @MainActor in self.phase = "Strata couldn't advertise itself on the local network (\(errorDict)). Allow Local Network for Strata in Settings." }
    }
}

/// Silent audio so Strata keeps listening while the user is in Settings typing the PIN.
final class AVAudioPlayerKeepAlive {
    private var engine: AVAudioEngine?
    func start() {
        let session = AVAudioSession.sharedInstance()
        try? session.setCategory(.playback, options: [.mixWithOthers])
        try? session.setActive(true)
        let engine = AVAudioEngine()
        let player = AVAudioPlayerNode()
        engine.attach(player)
        let format = engine.mainMixerNode.outputFormat(forBus: 0)
        engine.connect(player, to: engine.mainMixerNode, format: format)
        engine.mainMixerNode.outputVolume = 0
        if let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: AVAudioFrameCount(format.sampleRate)) {
            buffer.frameLength = buffer.frameCapacity
            try? engine.start()
            player.scheduleBuffer(buffer, at: nil, options: .loops)
            player.play()
        }
        self.engine = engine
    }
    func stop() { engine?.stop(); engine = nil }
}

struct StrataPairingView: View {
    @StateObject private var pairing = StrataPairingSession()
    @State private var importing = false
    var body: some View {
        Form {
            Group {
            Section {
                if pairing.running {
                    HStack(spacing: 10) { ProgressView(); Text(pairing.pin == nil ? "Waiting for you in the Settings app" : "Type this code in the Settings app") }
                    if pairing.hasPairing { Text("Your current pairing file stays until the new one is made. If JIT and refresh work, you don't need a new one: tap Cancel.").font(.footnote).foregroundStyle(.secondary) }
                    if let pin = pairing.pin { Text(pin).font(.system(size: 40, weight: .bold, design: .monospaced)).frame(maxWidth: .infinity) }
                    Button("Open Settings") { if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) } }
                    Button("Cancel", role: .destructive) { pairing.cancel() }
                } else {
                    Label(pairing.hasPairing ? "This iPhone is paired. Nothing left to do." : "Not paired yet", systemImage: pairing.hasPairing ? "checkmark.circle.fill" : "circle.dashed")
                        .foregroundStyle(pairing.hasPairing ? Color.green : Color.secondary)
                    Button { pairing.start() } label: { Label(pairing.hasPairing ? "Make a new pairing file" : "Pair this iPhone with Strata", systemImage: "link.badge.plus") }
                        .accessibilityIdentifier("pairing.start")
                    Button { importing = true } label: { Label("Import Pairing File", systemImage: "square.and.arrow.down") }
                        .accessibilityIdentifier("pairing.import")
                }
                if pairing.phase != "idle" { Text(pairing.phase).font(.footnote) }
            } footer: {
                Text("Strata shows up as a computer in Settings › Privacy & Security › Developer Mode (Developer Mode must be on). Pick \"Pair with Strata\" and type the code. Strata saves the pairing file for built-in JIT. Allow Local Network if iOS asks. Uses idevice's pairing support, like AirCard and StikPair.\n\nPairing on the device needs iOS 27. On older versions, or if you already have one, import a remote pairing file made for this device on a computer.")
            }
            }.strataSettingsGlassRows()
        }.strataSettingsGlassPage()
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data, .propertyList]) { result in
            do {
                try LiveBoardBuiltInJIT.importPairing(try result.get())
                pairing.hasPairing = true; pairing.phase = "Pairing file imported. Refresh and built-in JIT can use it now."
            } catch { if (error as? CocoaError)?.code != .userCancelled { pairing.phase = error.localizedDescription } }
        }
        .navigationTitle("Pairing File").navigationBarTitleDisplayMode(.inline)
        .onDisappear { if pairing.running { pairing.cancel() } }
    }
}
