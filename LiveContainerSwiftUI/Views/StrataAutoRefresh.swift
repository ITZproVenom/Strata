import SwiftUI
import BackgroundTasks
import Network
import UserNotifications

/// One foreground request owns connection checks and VPN callbacks before native work starts.
/// This is independent of the native-operation lock: cancellation may release a pending
/// connection request, but never releases a submitted native operation until it returns.
struct StrataRefreshPreflight {
    enum Phase: Equatable { case checking, waiting, resuming }
    struct Request {
        let id: UUID
        let interactive: Bool
        var until: Date
        var phase: Phase
    }
    private(set) var request: Request?
    static func automaticAllowed(until: Date?, now: Date) -> Bool { until.map { $0 <= now } ?? true }
    static func shortcutWakeDelay(until: TimeInterval, now: Date) -> TimeInterval? {
        let remaining = until - now.timeIntervalSince1970
        guard remaining >= 0 else { return nil }
        // Wake shortly after the TTL, not on the equality boundary. Bound the
        // sleep even if an old build left an unusually distant timestamp.
        return min(300, max(0.05, remaining + 0.05))
    }
    static func transientStatus(_ status: String) -> Bool {
        status.hasPrefix("Refreshing") || status.hasPrefix("Checking the VPN") ||
        status.hasPrefix("Opening Shortcuts") ||
        status.hasPrefix("Connecting WireGuard") || status.hasPrefix("Connecting LocalDevVPN") ||
        status.hasPrefix("Waiting for WireGuard.") || status.hasPrefix("Waiting for LocalDevVPN.") ||
        status.hasPrefix("Turn on “Strata” in the WireGuard app, then come back.") ||
        status.contains("Waiting for the current operation to return")
    }
    mutating func begin(interactive: Bool, until: Date) -> UUID? {
        guard request == nil else { return nil }
        let id = UUID()
        request = Request(id: id, interactive: interactive, until: until, phase: .checking)
        return id
    }
    func owns(_ id: UUID, phase: Phase? = nil) -> Bool {
        request?.id == id && (phase == nil || request?.phase == phase)
    }
    mutating func wait(_ id: UUID, until: Date? = nil) -> Bool {
        guard owns(id, phase: .checking) || owns(id, phase: .resuming) else { return false }
        request?.phase = .waiting
        if let until { request?.until = until }
        return true
    }
    mutating func claimResume(now: Date) -> Request? {
        guard let current = request, current.phase == .waiting, current.until > now else { return nil }
        request?.phase = .resuming
        return request
    }
    mutating func release(_ id: UUID) -> Bool {
        guard owns(id) else { return false }
        request = nil
        return true
    }
}

/// Refreshes Strata without being asked: when it opens, when the VPN connects while it is open, and in the
/// background when iOS allows it. It only asks for something when it can't do it alone.
@MainActor final class StrataAutoRefresh: NSObject, ObservableObject, UNUserNotificationCenterDelegate {
    static let shared = StrataAutoRefresh()
    /// Both are listed in Info.plist (BGTaskSchedulerPermittedIdentifiers).
    static let appRefreshIdentifier = "com.strata.refresh"
    static let processingIdentifier = "com.strata.refresh.processing"
    private static let oldIdentifier = "com.strata.sidestore.refresh"
    private static let expiryNotice = "com.strata.refresh.expiry"   // r71-r74
    private static let noticePrefix = "com.strata.refresh.notice."
    private let defaults = LCUtils.appGroupUserDefault
    @Published var showReminder = false
    @Published private(set) var reminderMessage = ""
    private var lastPrompt: Date?
    var installedExpiry: Date? { StrataRefreshExpiry.installedExpiry() }
    @Published private(set) var busy = false
    @Published private(set) var status: String
    private var token: UUID?
    private var backgroundOwner: UUID?
    @Published private(set) var stopping = false
    private var cancellationReason: String?
    private var watchdog: Task<Void, Never>?
    private var operation: Task<Void, Never>?
    private var checking = false
    var nativeReady: Bool { StrataNativeRefreshBridge.isReady() || (StrataAppleAccount.shared.signedIn && FileManager.default.fileExists(atPath: LiveBoardBuiltInJIT.pairingURL.path)) }
    private let network = NWPathMonitor()
    private var path: NWPath?
    /// Claim a manual request synchronously, before the first asynchronous VPN check.
    @Published private var preflight = StrataRefreshPreflight()
    var connecting: Bool { preflight.request != nil }
    var isRequestActive: Bool { connecting || busy }
    private var preflightTask: Task<Void, Never>?
    private var preflightDeadline: Task<Void, Never>?
    // Opening the external Shortcut is not a cancellable native refresh; it
    // blocks local taps until the handoff completes, not the Shortcut itself.
    @Published private var shortcutLaunchID: UUID?
    var shortcutOpening: Bool { shortcutLaunchID != nil }
    var externalShortcutActive: Bool {
        StrataNativeRefreshBridge.isRunning ||
            defaults.double(forKey: "StrataShortcutRefreshRunningUntil") >= Date().timeIntervalSince1970
    }
    private var shortcutLaunchDeadline: Task<Void, Never>?
    private var shortcutTTLTask: Task<Void, Never>?
    private var observedShortcutTTL: TimeInterval = 0
    private var observedShortcutActive = false
    private var defaultsObserver: NSObjectProtocol?
    /// A cancelled VPN handoff may still cause a foreground or network callback.
    /// Don't turn that callback into a new automatic refresh; a manual tap can retry.
    private var suppressAutomaticUntil: Date?
    /// The refresh had to wait for mobile data to be turned off, so it has to be turned on again afterwards.
    private var mobileDataPaused = false
    var enabled: Bool { defaults.object(forKey: "StrataAutoRefreshEnabled") as? Bool ?? true }
    var days: Int { StrataRefreshPolicy.intervalDays(defaults.object(forKey: "StrataAutoRefreshDays") as? Int ?? 3) }
    var lastSuccess: Date? { defaults.object(forKey: "StrataRefreshLastSuccess") as? Date }
    var nextDue: Date { StrataRefreshPolicy.due(lastSuccess: lastSuccess, expiry: installedExpiry, days: days) }
    private var lastAttempt: Date? { defaults.object(forKey: "StrataRefreshLastAttempt") as? Date }
    private var remindersOn: Bool { defaults.object(forKey: "StrataRefreshReminders") as? Bool ?? true }
    /// Mobile data is the only way to the internet right now.
    var mobileOnly: Bool { path.map { $0.usesInterfaceType(.cellular) && !$0.usesInterfaceType(.wifi) && !$0.usesInterfaceType(.wiredEthernet) } ?? false }
    private var cellularBlocked: Bool { !(defaults.object(forKey: "StrataAutoRefreshCellular") as? Bool ?? true) && mobileOnly }
    private var otherOperation: String? {
        if shortcutOpening { return "Opening Shortcuts…" }
        let account = StrataAppleAccount.shared
        if account.busy { return "Apple Account & Signing is busy. Wait for it to finish before refreshing." }
        if account.refreshing { return "Another signing or refresh operation is running. Wait for it to finish." }
        if externalShortcutActive {
            return "A Shortcut refresh is active. Wait for its result before refreshing again."
        }
        return nil
    }
    private var anotherRefreshRunning: Bool { otherOperation != nil }
    private override init() {
        let previous = LCUtils.appGroupUserDefault.string(forKey: "StrataRefreshStatus") ?? "No refresh attempted yet."
        status = StrataRefreshPreflight.transientStatus(previous) ? "The previous refresh did not return a result. Check the expiry date below or refresh again." : previous
        super.init()
        network.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                guard let self else { return }
                self.path = path
                // The VPN was probably just connected or disconnected.
                if UIApplication.shared.applicationState == .active { self.checkDue() }
            }
        }
        network.start(queue: DispatchQueue(label: "Strata.Refresh.Network"))
        // The phase marker may be set by another UserDefaults instance in the
        // launcher. Observe changes and schedule an expiry repaint; neither
        // action grants permission to clear live owner markers.
        defaultsObserver = NotificationCenter.default.addObserver(forName: UserDefaults.didChangeNotification,
                                                                   object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.observeShortcutTTL() else { return }
                self.reloadStatus()
            }
        }
        _ = observeShortcutTTL()
    }

    // MARK: Background

    /// Must run before the app finishes launching.
    func register() {
        BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: Self.oldIdentifier)
        for identifier in [Self.appRefreshIdentifier, Self.processingIdentifier] {
            BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: .main) { task in
                Task { @MainActor in StrataAutoRefresh.shared.runInBackground(task) }
            }
        }
        // Background refreshes happen while the iPhone is locked, when the strictest protection hides this file.
        try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: LiveBoardBuiltInJIT.pairingURL.path)
        StrataVPN.start()
        UNUserNotificationCenter.current().delegate = self   // before launching ends, or the tap that opened Strata is lost
        schedule()
        planReminders()
    }
    private func runInBackground(_ task: BGTask) {
        schedule()   // the next one, whatever happens to this one
        let owner = UUID()
        var finished = false
        @MainActor func finish(_ success: Bool) {
            guard !finished else { return }
            finished = true
            task.setTaskCompleted(success: success)
        }
        let work = Task { @MainActor in
            await self.networkKnown()
            guard !Task.isCancelled else { finish(false); return }
            let done = await self.refreshIfDue(background: true, owner: owner)
            finish(!Task.isCancelled && done)
        }
        task.expirationHandler = {
            Task { @MainActor in
                guard !finished else { return }
                if self.backgroundOwner == owner { self.cancel(message: "Background time expired.") }
                work.cancel()
                finish(false)   // a device-service call can outlive iOS's background task
            }
        }
    }
    /// Asks iOS for background time. iOS picks the moment, usually from how often Strata is opened.
    func schedule() {
        defaults.set(nextDue, forKey: "StrataRefreshNextDue")   // for the Shortcut, which can't read the expiry itself
        for identifier in [Self.appRefreshIdentifier, Self.processingIdentifier] { BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: identifier) }
        guard enabled, nativeReady else { return }
        let earliest = StrataRefreshPolicy.nextRequest(now: Date(), lastSuccess: lastSuccess, lastAttempt: lastAttempt, expiry: installedExpiry, days: days)
        let quick = BGAppRefreshTaskRequest(identifier: Self.appRefreshIdentifier)
        quick.earliestBeginDate = earliest
        let long = BGProcessingTaskRequest(identifier: Self.processingIdentifier)
        long.earliestBeginDate = earliest; long.requiresNetworkConnectivity = true; long.requiresExternalPower = false
        for request in [quick, long] {
            do { try BGTaskScheduler.shared.submit(request) } catch { NSLog("[Strata refresh] iOS didn't accept %@: %@", request.identifier, "\(error)") }
        }
    }

    // MARK: Reminders

    static func allowNotifications() { UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in Task { @MainActor in shared.planReminders() } } }
    /// Local notifications for the days in which a refresh didn't work out. They are planned ahead because Strata can't
    /// count on running then, and planned again after every refresh, so they only appear when something needs you.
    func planReminders() {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [Self.expiryNotice] + StrataRefreshPolicy.Notice.allCases.map { Self.noticePrefix + $0.rawValue })
        guard remindersOn, let expiry = installedExpiry else { return }
        for (notice, date) in StrataRefreshPolicy.notices(now: Date(), expiry: expiry, due: nextDue, automatic: enabled) {
            let content = UNMutableNotificationContent(), ends = expiry.formatted(.dateTime.weekday(.wide).hour().minute())
            switch notice {
            case .waiting: content.title = "Strata's refresh is waiting"
            case .twoDays: content.title = "Strata expires in 2 days"
            case .oneDay: content.title = "Strata expires soon"
            case .lastHours: content.title = "Last chance to refresh Strata"
            }
            content.body = nativeReady ? "Tap to refresh it now. It works until \(ends)." : "Tap to sign in and pair, so that it can refresh. It works until \(ends)."
            content.sound = .default
            content.threadIdentifier = "com.strata.refresh"
            let parts = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
            center.add(UNNotificationRequest(identifier: Self.noticePrefix + notice.rawValue, content: content, trigger: UNCalendarNotificationTrigger(dateMatching: parts, repeats: false)))
        }
    }
    private static func notifyNow(_ title: String, _ body: String) {
        let content = UNMutableNotificationContent(); content.title = title; content.body = body
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "com.strata.refresh.result", content: content, trigger: nil))
    }
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification, withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) { done([.banner, .list]) }
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse, withCompletionHandler done: @escaping () -> Void) {
        let identifier = response.notification.request.identifier
        done()
        guard identifier.hasPrefix("com.strata.refresh.notice."), response.actionIdentifier == UNNotificationDefaultActionIdentifier else { return }
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 1_200_000_000)   // Strata may only just be starting
            guard !self.isRequestActive else { return }
            // It may have been refreshed since the reminder appeared.
            if Date() < self.nextDue { self.reloadStatus(); return }
            self.refreshFromReminder()
        }
    }

    // MARK: Checking

    func settingsChanged() {
        objectWillChange.send()
        schedule(); planReminders()
        if enabled { checkDue() }
        else if isRequestActive { cancel(message: "Automatic refresh was turned off.") }
    }
    /// Returns whether the phase/deadline changed. Waking at expiry only
    /// refreshes presentation; a live bridge remains locked by its actual owner.
    @discardableResult private func observeShortcutTTL() -> Bool {
        let until = defaults.double(forKey: "StrataShortcutRefreshRunningUntil"), now = Date()
        let delay = StrataRefreshPreflight.shortcutWakeDelay(until: until, now: now)
        let active = delay != nil
        let changed = observedShortcutTTL != until || observedShortcutActive != active
        if changed {
            observedShortcutTTL = until
            observedShortcutActive = active
            shortcutTTLTask?.cancel(); shortcutTTLTask = nil
        }
        if let delay, shortcutTTLTask == nil {
            shortcutTTLTask = Task { @MainActor [weak self] in
                do { try await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000)) } catch { return }
                guard !Task.isCancelled, let self else { return }
                self.shortcutTTLTask = nil
                self.reloadStatus()
            }
        }
        return changed
    }
    func reloadStatus() {
        observeShortcutTTL()
        if let value = defaults.string(forKey: "StrataRefreshStatus"), !isRequestActive, !shortcutOpening {
            let unfinished = StrataRefreshPreflight.transientStatus(value)
            status = unfinished && !anotherRefreshRunning
                ? "The previous refresh did not return a result. Check the installed expiry before retrying." : value
        }
        objectWillChange.send()
    }
    /// Strata came to the front, or the network changed while it was there.
    func checkDue() {
        reloadStatus()
        guard StrataWelcomeState.completed else { return }
        if let request = preflight.request {
            if request.until <= Date() {
                finishPreflight(request.id, message: "\(StrataVPN.nameAtStart) didn't connect. Turn it on, then tap Refresh now again.")
            } else if let waiting = preflight.claimResume(now: Date()) {
                // A network update may arrive while the VPN launch call is still returning.
                // Its task can no longer mutate this request after we claim the resume.
                preflightTask?.cancel()
                preflightTask = Task { @MainActor in await finishConnecting(waiting) }
            }
            return
        }
        guard !isRequestActive else { return }
        Task { _ = await refreshIfDue(background: false) }
    }
    /// Waits up to two seconds for the first news about the network, which an app that was just started doesn't have.
    func networkKnown() async {
        for _ in 0..<20 where path == nil { try? await Task.sleep(nanoseconds: 100_000_000) }
    }
    /// Whether the VPN is on: only a VPN has an address next to the one Strata uses for this iPhone (10.7.x.x). LocalDevVPN
    /// gives itself 10.7.1.1 and the iPhone 10.7.0.1, so only the first two numbers match. WireGuard has 10.7.0.10.
    static func vpnConnected() -> Bool {
        let device = LCUtils.appGroupUserDefault.string(forKey: "StrataJITDeviceAddress") ?? "10.7.0.1"
        let network = device.components(separatedBy: "/")[0].split(separator: ".").prefix(2).joined(separator: ".") + "."
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return false }
        defer { freeifaddrs(list) }
        for item in sequence(first: list, next: { $0?.pointee.ifa_next }) {
            guard let entry = item?.pointee, let address = entry.ifa_addr, address.pointee.sa_family == UInt8(AF_INET),
                  String(cString: entry.ifa_name).hasPrefix("utun") else { continue }
            var text = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(address, socklen_t(address.pointee.sa_len), &text, socklen_t(text.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            if String(cString: text).hasPrefix(network) { return true }
        }
        return false
    }
    static func tunnelAnswers(within seconds: Double) async -> Bool {
        let end = Date().addingTimeInterval(seconds)
        repeat {
            if await tunnelReachable() { return true }
            try? await Task.sleep(nanoseconds: 500_000_000)
        } while Date() < end && !Task.isCancelled
        return false
    }
    /// Whether something answers at the iPhone's own address, which only the VPN makes reachable.
    static func tunnelReachable() async -> Bool {
        StrataVPN.ready()
        let defaults = LCUtils.appGroupUserDefault
        let address = (defaults.string(forKey: "StrataJITDeviceAddress") ?? "10.7.0.1").components(separatedBy: "/")[0]
        let port = UInt16(defaults.string(forKey: "StrataJITRemotePairPort") ?? "") ?? 49152
        let connection = NWConnection(host: NWEndpoint.Host(address), port: NWEndpoint.Port(rawValue: port) ?? 49152, using: .tcp)
        let answer = AsyncStream<Bool> { stream in
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready: stream.yield(true); stream.finish()
                case .failed, .cancelled: stream.yield(false); stream.finish()
                default: break   // "waiting" also means not reachable yet; the time limit below ends it
                }
            }
            connection.start(queue: DispatchQueue(label: "Strata.Refresh.Tunnel"))
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) { stream.yield(false); stream.finish() }
        }
        var reachable = false
        for await value in answer { reachable = value; break }
        connection.stateUpdateHandler = nil; connection.cancel()
        return reachable
    }
    /// Returns false only when a refresh was needed and didn't happen.
    private func refreshIfDue(background: Bool, owner: UUID? = nil) async -> Bool {
        guard !checking else { return true }
        checking = true; defer { checking = false }
        let expiry = installedExpiry
        let pending = StrataPreparedRefresh.current()
        let prepared = pending != nil   // only the installing is left, also when it isn't due yet
        guard enabled || prepared, StrataRefreshPreflight.automaticAllowed(until: suppressAutomaticUntil, now: Date()),
              !isRequestActive, !anotherRefreshRunning, !DataManager.shared.model.isJITModalOpen,
              prepared || Date() >= nextDue else { return true }
        // On mobile data the first part can be done as long as the VPN is on; the second then waits for Wi-Fi.
        var possible = false, tunnel = false
        if nativeReady, !cellularBlocked {
            // Mobile data was perhaps turned off this second, and the VPN needs a moment to settle.
            if prepared && !mobileOnly && Self.vpnConnected() { tunnel = await Self.tunnelAnswers(within: 10) }
            else { tunnel = await Self.tunnelReachable() }
            possible = tunnel || (mobileOnly && !prepared && Self.vpnConnected())
        }
        if prepared && mobileOnly { possible = false }
        guard !Task.isCancelled, !isRequestActive, !anotherRefreshRunning,
              StrataRefreshPreflight.automaticAllowed(until: suppressAutomaticUntil, now: Date()) else { return false }
        if possible {
            // After a failure, wait an hour before trying by itself again. The rest of a prepared one doesn't involve Apple.
            let retry: TimeInterval = pending?.hasVerifiedHost == true ? StrataRefreshPolicy.retryInterval : 3
            let recent = Date().timeIntervalSince(lastAttempt ?? .distantPast) < retry
            if prepared ? !recent : StrataRefreshPolicy.shouldAttempt(now: Date(), lastSuccess: lastSuccess, lastAttempt: lastAttempt, expiry: expiry, days: days) {
                let previous = lastSuccess
                start(interactive: false, owner: owner)
                await operation?.value
                return !Task.isCancelled && lastSuccess != previous
            }
        }
        if background { noteMissed(tunnel: tunnel, prepared: prepared) } else { remind(expiry: expiry) }
        return false
    }
    /// Only when Strata can't do it alone and time is running out.
    private func remind(expiry: Date?) {
        guard !showReminder, let expiry, expiry.timeIntervalSinceNow < StrataRefreshPolicy.urgent,
              Date().timeIntervalSince(lastPrompt ?? .distantPast) > 6 * 3600,
              defaults.double(forKey: "StrataRefreshSnoozedUntil") < Date().timeIntervalSince1970 else { return }
        let hours = Int(expiry.timeIntervalSinceNow / 3600)
        reminderMessage = hours > 0 ? "Strata stops opening in about \(hours) hour\(hours == 1 ? "" : "s")." : "Strata's signature is about to expire."
        if !nativeReady { reminderMessage += " Sign in and pair once, then it refreshes itself." }
        else if cellularBlocked { reminderMessage += " Connect to Wi-Fi, or allow mobile data in Settings → Refresh." }
        else if mobileOnly && StrataVPN.usesWireGuard { reminderMessage += " Connect to Wi-Fi, then tap Refresh." }
        else if mobileOnly && !shortcutHandlesMobileData { reminderMessage += " Connect to Wi-Fi, or tap Refresh and turn mobile data off for a moment when Strata asks." }
        else { reminderMessage += StrataVPN.usesWireGuard ? (StrataVPN.canTurnOnWireGuard ? " Refresh connects WireGuard and does the rest." : " Turn on WireGuard, then tap Refresh.") : StrataVPN.usesLocalDevVPN ? " Refresh connects LocalDevVPN and does the rest." : " Set up the VPN in Settings → Refresh." }
        lastPrompt = Date(); showReminder = true
    }
    func snooze() { defaults.set(Date().addingTimeInterval(6 * 3600).timeIntervalSince1970, forKey: "StrataRefreshSnoozedUntil") }
    /// Why a background refresh didn't happen, for Settings → Refresh.
    private func noteMissed(tunnel: Bool, prepared: Bool) {
        let reason: String
        if !nativeReady { reason = "Strata isn't signed in and paired yet." }
        else if cellularBlocked { reason = "it's waiting for Wi-Fi, because mobile data isn't allowed below." }
        else if prepared && mobileOnly { reason = "the new signature is ready and waits for Wi-Fi." }
        else if !tunnel { reason = "\(StrataVPN.name) wasn't connected." }
        else { return }
        setStatus("Tried on \(Date().formatted(date: .abbreviated, time: .shortened)): " + reason)
    }
    /// The Shortcut of r75 turns mobile data off and on itself.
    var shortcutHandlesMobileData: Bool { !StrataVPN.usesWireGuard && defaults.bool(forKey: "StrataVPNAutomationSetupConfirmed") && defaults.string(forKey: "StrataRefreshShortcutName") == Self.shortcutName }
    static let shortcutName = "Strata Auto Refresh"
    func refreshFromReminder() {
        showReminder = false
        if !nativeReady { NotificationCenter.default.post(name: Notification.Name("StrataOpenRefreshSetup"), object: nil) }
        else if mobileOnly && shortcutHandlesMobileData { launchRefreshShortcut() }
        else { run() }
    }
    func launchRefreshShortcut() {
        guard !isRequestActive, shortcutLaunchID == nil else { return }
        if let blocked = otherOperation { setStatus(blocked); return }
        showReminder = false
        guard defaults.bool(forKey: "StrataVPNAutomationSetupConfirmed") else {
            setStatus("Set up the Shortcut in Refresh settings first.")
            NotificationCenter.default.post(name: Notification.Name("StrataOpenRefreshSetup"), object: nil)
            return
        }
        // The Shortcut normally stops when no refresh is due; this one was asked for.
        let until = Date().timeIntervalSince1970 + 120
        defaults.set(until, forKey: "StrataRefreshRequestedUntil")
        let name = defaults.string(forKey: "StrataRefreshShortcutName") ?? "Set VPN"
        var link = URLComponents(string: "shortcuts://run-shortcut")!
        link.queryItems = [URLQueryItem(name: "name", value: name)]
        guard let url = link.url else {
            defaults.removeObject(forKey: "StrataRefreshRequestedUntil")
            setStatus("Could not open Shortcuts. Check the shortcut name."); return
        }
        let launch = UUID(); shortcutLaunchID = launch
        setStatus("Opening Shortcuts…")
        shortcutLaunchDeadline?.cancel()
        shortcutLaunchDeadline = Task { @MainActor [weak self] in
            do { try await Task.sleep(nanoseconds: 15_000_000_000) } catch { return }
            guard !Task.isCancelled, let self, self.shortcutLaunchID == launch else { return }
            self.shortcutLaunchID = nil; self.shortcutLaunchDeadline = nil
            if !self.isRequestActive && !self.anotherRefreshRunning &&
                self.defaults.string(forKey: "StrataRefreshStatus") == "Opening Shortcuts…" {
                self.setStatus("Shortcuts handoff wasn't confirmed. Check Shortcuts before trying again.")
            }
            self.reloadStatus()
        }
        UIApplication.shared.open(url, options: [:]) { success in
            Task { @MainActor in
                guard self.shortcutLaunchID == launch else { return }
                self.shortcutLaunchID = nil
                self.shortcutLaunchDeadline?.cancel(); self.shortcutLaunchDeadline = nil
                if !success {
                    // Don't erase a newer Shortcut request (or one already claimed).
                    if self.defaults.double(forKey: "StrataRefreshRequestedUntil") == until &&
                        self.defaults.double(forKey: "StrataShortcutRefreshRunningUntil") < Date().timeIntervalSince1970 {
                        self.defaults.removeObject(forKey: "StrataRefreshRequestedUntil")
                    }
                    if !self.isRequestActive && !self.anotherRefreshRunning &&
                        self.defaults.string(forKey: "StrataRefreshStatus") == "Opening Shortcuts…" {
                        self.setStatus("Could not open Shortcuts. Check that “\(name)” is installed.")
                    }
                } else if !self.isRequestActive && !self.anotherRefreshRunning &&
                    self.defaults.string(forKey: "StrataRefreshStatus") == "Opening Shortcuts…" {
                    self.setStatus("Shortcuts opened. Return here to check whether the refresh finished.")
                }
                self.reloadStatus()
            }
        }
    }

    // MARK: Refreshing

    /// The Refresh button. A pending VPN check is already an owned request, so a
    /// double tap, scheduled wake or stale callback cannot launch a second refresh.
    func run() {
        guard !isRequestActive else { return }
        if let blocked = otherOperation { setStatus(blocked); return }
        guard nativeReady else { setStatus("Set up Apple Account & Signing first: sign in and make a pairing file."); return }
        guard !cellularBlocked else { setStatus("Waiting for Wi-Fi. Allow mobile data below to refresh without it."); return }
        // An explicit new tap overrides an earlier automatic retry pause.
        suppressAutomaticUntil = nil
        connectAndStart(interactive: true)
    }

    private func ownUI(until: Date) {
        defaults.set(Int(getpid()), forKey: "StrataRefreshUIOwnerPID")
        defaults.set(until.timeIntervalSince1970, forKey: "StrataNativeRefreshRunningUntil")
    }
    private func releaseUI() {
        // Do not remove another process's ownership marker.
        if defaults.integer(forKey: "StrataRefreshUIOwnerPID") == Int(getpid()) {
            defaults.removeObject(forKey: "StrataNativeRefreshRunningUntil")
            defaults.removeObject(forKey: "StrataRefreshUIOwnerPID")
        }
    }
    private func schedulePreflightDeadline(_ id: UUID) {
        guard let request = preflight.request, request.id == id else { return }
        preflightDeadline?.cancel()
        let delay = max(0, request.until.timeIntervalSinceNow)
        preflightDeadline = Task { @MainActor in
            do { try await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000)) } catch { return }
            guard !Task.isCancelled, self.preflight.owns(id) else { return }
            self.finishPreflight(id, message: "\(StrataVPN.nameAtStart) didn't connect. Turn it on, then tap Refresh now again.")
        }
    }
    private func finishPreflight(_ id: UUID, message: String) {
        guard preflight.release(id) else { return }
        preflightTask?.cancel(); preflightTask = nil
        preflightDeadline?.cancel(); preflightDeadline = nil
        releaseUI()
        setStatus(message)
    }
    private func waitForVPN(_ id: UUID, seconds: TimeInterval) -> Bool {
        let until = Date().addingTimeInterval(seconds)
        guard preflight.wait(id, until: until) else { return false }
        ownUI(until: until)
        schedulePreflightDeadline(id)
        return true
    }
    /// Turns the VPN on first when it is off. Every continuation must still belong
    /// to this particular request after returning from an asynchronous call.
    private func connectAndStart(interactive: Bool) {
        guard !isRequestActive, !anotherRefreshRunning,
              let id = preflight.begin(interactive: interactive, until: Date().addingTimeInterval(300)) else { return }
        if let until = preflight.request?.until { ownUI(until: until) }
        schedulePreflightDeadline(id)
        setStatus("Checking the VPN…")
        preflightTask = Task { @MainActor in
            var on = Self.vpnConnected()
            if !on { on = await Self.tunnelReachable() }
            guard !Task.isCancelled, preflight.owns(id, phase: .checking) else { return }
            if on { start(interactive: interactive, requestID: id); return }
            if StrataVPN.usesWireGuard {
                guard waitForVPN(id, seconds: 300) else { return }
                if StrataVPN.canTurnOnWireGuard {
                    setStatus("Connecting WireGuard…")
                    if await StrataVPN.turnOnWireGuard() { return }
                    guard !Task.isCancelled, preflight.owns(id, phase: .waiting) else { return }
                }
                setStatus("Turn on “Strata” in the WireGuard app, then come back. The refresh starts by itself. Under VPN below you can let Strata turn it on.")
                return
            }
            guard waitForVPN(id, seconds: 120) else { return }
            setStatus("Connecting LocalDevVPN…")
            guard let link = URL(string: "localdevvpn://enable?scheme=\(LCUtils.appUrlScheme() ?? "livecontainer")") else {
                finishPreflight(id, message: "LocalDevVPN could not be opened. Check the VPN setup."); return
            }
            let opened = await UIApplication.shared.open(link)
            guard !Task.isCancelled, preflight.owns(id, phase: .waiting) else { return }
            if !opened { finishPreflight(id, message: "No VPN app is set up yet. Do that under “Set up once”, then refresh again.") }
        }
    }
    /// The VPN setup Shortcut can report errors independently of a refresh request.
    /// This callback has no generation ID; don't release or acquire ownership from it.
    func vpnSwitchFailed() {
        guard preflight.request?.phase == .waiting || (!isRequestActive && !anotherRefreshRunning) else { return }
        setStatus("The Shortcut “\(StrataVPN.switchName)” didn't work. Turn on “Strata” in the WireGuard app, or set the Shortcut up again under VPN.")
    }
    /// Back from the VPN app. A failed first probe leaves the request waiting until
    /// its original deadline, rather than racing a later network change or new tap.
    private func finishConnecting(_ waiting: StrataRefreshPreflight.Request) async {
        let id = waiting.id
        guard !Task.isCancelled, preflight.owns(id, phase: .resuming) else { return }
        let seconds = max(0, min(20, waiting.until.timeIntervalSinceNow))
        let answered = await Self.tunnelAnswers(within: seconds)
        guard !Task.isCancelled, preflight.owns(id, phase: .resuming) else { return }
        guard waiting.until > Date() else {
            finishPreflight(id, message: "\(StrataVPN.nameAtStart) didn't connect. Turn it on, then tap Refresh now again."); return
        }
        if answered || Self.vpnConnected() {
            start(interactive: waiting.interactive, requestID: id)
        } else if preflight.wait(id) {
            setStatus("Waiting for \(StrataVPN.nameAtStart). Turn it on and return to Strata, or cancel this refresh.")
        }
    }
    /// A Shortcut refreshed Strata.
    func refreshedElsewhere(_ message: String) {
        defaults.set(Date(), forKey: "StrataRefreshLastSuccess")
        if !isRequestActive { setStatus(message) }
        planReminders(); schedule()
    }
    /// `interactive` may also sign Strata again, which closes it, so that never happens by itself.
    private func start(interactive: Bool, owner: UUID? = nil, requestID: UUID? = nil) {
        // All callers, including an asynchronous VPN callback, recheck at acquisition.
        if let requestID {
            guard preflight.owns(requestID), !Task.isCancelled else { return }
            guard let until = preflight.request?.until, until > Date() else {
                finishPreflight(requestID, message: "The VPN check timed out. Tap Refresh now to try again.")
                return
            }
            if busy || anotherRefreshRunning {
                finishPreflight(requestID, message: otherOperation ?? "Another refresh is running.")
                return
            }
            guard preflight.release(requestID) else { return }
            preflightTask = nil
            preflightDeadline?.cancel(); preflightDeadline = nil
        } else {
            guard !Task.isCancelled, !isRequestActive, !anotherRefreshRunning else { return }
        }
        // No suspension between releasing this request and claiming native ownership.
        busy = true; stopping = false; cancellationReason = nil; backgroundOwner = owner
        defaults.set(Date(), forKey: "StrataRefreshLastAttempt")
        // Signing Strata again takes longer than renewing its profiles.
        let limit = interactive ? 300.0 : 90.0
        ownUI(until: Date().addingTimeInterval(limit + 30))
        let current = UUID(); token = current
        setStatus("Refreshing Strata…")
        watchdog = Task { @MainActor in
            do { try await Task.sleep(nanoseconds: UInt64(limit * 1_000_000_000)) } catch { return }
            guard self.token == current else { return }
            self.cancel(message: "Refresh timed out.")
        }
        operation = Task { @MainActor in
            var failure: String?, message = ""
            do { try Task.checkCancellation(); message = try await StrataAppleAccount.shared.runRefresh(interactive: interactive) }
            catch { failure = error.localizedDescription; if error is StrataMobileDataError { self.mobileDataPaused = true } }
            guard self.token == current else { return }
            if let reason = self.cancellationReason {
                self.complete(error: reason + " The operation has ended. Check the installed expiry before retrying.", success: "")
            } else { self.complete(error: failure, success: message) }
        }
    }
    func cancel(message: String) {
        guard isRequestActive, !stopping else { return }
        let now = Date()
        defaults.set(now, forKey: "StrataRefreshLastAttempt")
        suppressAutomaticUntil = now.addingTimeInterval(StrataRefreshPolicy.retryInterval)
        if let request = preflight.request {
            finishPreflight(request.id, message: message)
            schedule()
            return
        }
        guard busy else { return }
        stopping = true
        cancellationReason = message
        watchdog?.cancel()
        setStatus(message + " Waiting for the current operation to return; another refresh cannot start yet.")
        operation?.cancel()
    }
    private func complete(error: String?, success: String) {
        token = nil; watchdog?.cancel(); watchdog = nil; operation = nil
        stopping = false; cancellationReason = nil; backgroundOwner = nil; busy = false
        releaseUI()
        if let error { setStatus(error) }
        else { defaults.set(Date(), forKey: "StrataRefreshLastSuccess"); showReminder = false
            if mobileDataPaused {
                mobileDataPaused = false
                if !mobileOnly { Self.notifyNow("Strata is refreshed", "You can turn mobile data on again.") }
            }
            setStatus(success)
        }
        planReminders()
        schedule()
    }
    private func setStatus(_ value: String) { status = value; defaults.set(value, forKey: "StrataRefreshStatus") }
}

/// What has to be done once so that Strata refreshes itself from then on.
struct StrataRefreshChecklist: View {
    var openShortcut: () -> Void
    @ObservedObject private var refresh = StrataAutoRefresh.shared
    @ObservedObject private var apple = StrataAppleAccount.shared
    @Environment(\.scenePhase) private var scenePhase
    @State private var paired = false
    @State private var vpnReady = false
    @State private var vpnOn = false
    @State private var background = false
    @State private var notifications = UNAuthorizationStatus.notDetermined
    @State private var automationRan: Date?
    var body: some View {
        Group {
            NavigationLink { StrataAppleAccountView() } label: { row(refresh.nativeReady || apple.signedIn, "Signed in with your Apple ID", "Sign in with your Apple ID").strataActionTarget() }
                .accessibilityIdentifier("refresh.setup.account")
            NavigationLink { StrataPairingView() } label: { row(paired, "Paired with this iPhone", "Pair this iPhone").strataActionTarget() }
                .accessibilityIdentifier("refresh.setup.pairing")
            NavigationLink { StrataVPNSetupView() } label: {
                row(vpnReady, vpnOn ? "\(StrataVPN.nameAtStart) is set up and on" : "\(StrataVPN.nameAtStart) is set up (off now)", "Set up the VPN").strataActionTarget()
            }.accessibilityIdentifier("refresh.vpn")
            Button {
                if notifications == .notDetermined { StrataAutoRefresh.allowNotifications(); Task { try? await Task.sleep(nanoseconds: 4_000_000_000); await update() } }
                else { openSettings() }
            } label: { row(notifications == .authorized || notifications == .provisional, "Reminders are allowed", "Allow reminders").strataActionTarget() }
                .buttonStyle(.borderless).accessibilityIdentifier("refresh.setup.reminders")
            Button { openSettings() } label: {
                VStack(alignment: .leading, spacing: 3) {
                    row(background, "Background App Refresh is on", "Turn on Background App Refresh (optional)")
                    if !background { Text("Off for Strata, or for all apps: Settings › General › Background App Refresh. Low Power Mode turns it off too.").font(.caption).foregroundStyle(.secondary) }
                }.strataActionTarget()
            }.buttonStyle(.borderless).accessibilityIdentifier("refresh.setup.background")
            Button { openShortcut() } label: {
                row(automationRan != nil, "Daily automation last ran \(automationRan?.formatted(date: .abbreviated, time: .shortened) ?? "")", "Add the daily automation").strataActionTarget()
            }.buttonStyle(.borderless).accessibilityIdentifier("refresh.automation")
        }
        .task { await update() }
        .onChange(of: scenePhase) { phase in if phase == .active { Task { await update() } } }
    }
    private func row(_ done: Bool, _ yes: String, _ no: String) -> some View {
        Label { Text(done ? yes : no).foregroundStyle(.primary) } icon: { Image(systemName: done ? "checkmark.circle.fill" : "circle.dashed").foregroundStyle(done ? Color.green : Color.orange) }
    }
    private func openSettings() { if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) } }
    private func update() async {
        paired = FileManager.default.fileExists(atPath: LiveBoardBuiltInJIT.pairingURL.path)
        vpnOn = StrataAutoRefresh.vpnConnected()
        if StrataVPN.usesWireGuard {
            // iOS doesn't tell whether WireGuard has the tunnel, so it has to have worked once.
            if vpnOn { StrataVPN.ready(); for _ in 0..<10 where !StrataLoopback.shared.connected { try? await Task.sleep(nanoseconds: 100_000_000) } }
            if StrataLoopback.shared.connected { LCUtils.appGroupUserDefault.set(true, forKey: "StrataWireGuardWorked") }
            vpnReady = LCUtils.appGroupUserDefault.bool(forKey: "StrataWireGuardWorked")
        } else { vpnReady = vpnOn || StrataVPN.localDevInstalled }
        background = UIApplication.shared.backgroundRefreshStatus == .available
        // Written by the Shortcut's first step, so it shows whether the automation really runs.
        automationRan = LCUtils.appGroupUserDefault.object(forKey: "StrataAutomationLastRun") as? Date
        notifications = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
    }
}

struct StrataAutoRefreshSettings: View {
    @ObservedObject private var refresh = StrataAutoRefresh.shared
    @AppStorage("StrataAutoRefreshEnabled", store: LCUtils.appGroupUserDefault) private var enabled = true
    @AppStorage("StrataAutoRefreshDays", store: LCUtils.appGroupUserDefault) private var days = 3
    @AppStorage("StrataAutoRefreshCellular", store: LCUtils.appGroupUserDefault) private var cellular = true
    @AppStorage("StrataRefreshReminders", store: LCUtils.appGroupUserDefault) private var reminders = true
    @AppStorage("StrataVPNAutomationSetupConfirmed", store: LCUtils.appGroupUserDefault) private var automationReady = false
    @State private var setup = false
    @ObservedObject private var account = StrataAppleAccount.shared
    private var actionsLocked: Bool {
        !account.canBeginAccountAction || refresh.isRequestActive
    }
    private var refreshTitle: String {
        if refresh.stopping { return "Stopping…" }
        if refresh.connecting { return "Connecting…" }
        if refresh.shortcutOpening { return "Opening Shortcuts…" }
        if refresh.externalShortcutActive { return "Shortcut refresh active…" }
        return refresh.busy ? "Refreshing…" : "Refresh now"
    }
    var body: some View {
        Form {
            Group {
            Section {
                if let date = refresh.installedExpiry { value("Strata works until", date) }
                if enabled { value("Next automatic refresh", max(refresh.nextDue, .now)) }
                if let date = refresh.lastSuccess { value("Last refresh", date) }
                Text(refresh.status).font(.footnote).foregroundStyle(.secondary).textSelection(.enabled).accessibilityIdentifier("refresh.status")
                if refresh.connecting || refresh.shortcutOpening { ProgressView() }
                if account.refreshing { ProgressView(value: account.refreshProgress); Text(account.status).font(.footnote).foregroundStyle(.secondary) }
                if refresh.nativeReady {
                    Button { refresh.run() } label: { Text(refreshTitle).strataActionTarget() }
                        .buttonStyle(.borderless).disabled(actionsLocked).accessibilityIdentifier("refresh.now")
                    if automationReady {
                        Button { refresh.launchRefreshShortcut() } label: { Text("Refresh with the Shortcut").strataActionTarget() }
                            .buttonStyle(.borderless).disabled(actionsLocked).accessibilityIdentifier("refresh.shortcut")
                    }
                } else {
                    NavigationLink { StrataAppleAccountView() } label: { Label("Set up refresh: sign in and pair", systemImage: "person.crop.circle.badge.exclamationmark").strataActionTarget() }
                        .disabled(actionsLocked).accessibilityIdentifier("refresh.setup")
                }
                if refresh.isRequestActive && !refresh.stopping {
                    Button(role: .cancel) { refresh.cancel(message: "Cancellation requested.") } label: { Text("Cancel refresh").strataActionTarget() }
                        .buttonStyle(.borderless).accessibilityIdentifier("refresh.cancel")
                }
            } footer: { Text(StrataVPN.usesWireGuard ? (StrataVPN.canTurnOnWireGuard ? "Refresh now turns WireGuard on by itself when it is off." : "Turn on “Strata” in WireGuard first, or let Strata do it: see VPN below.") : StrataVPN.usesLocalDevVPN ? "Refresh now turns LocalDevVPN on by itself when it is off." : "Set up the VPN below first.") }
            Section {
                StrataRefreshChecklist { setup = true }.disabled(actionsLocked)
            } header: { Text("Set up once") } footer: {
                Text("With all of these done there is nothing left to do. The daily automation matters most: it refreshes Strata even if you never open it" + (StrataVPN.usesLocalDevVPN ? ", with the VPN off and on mobile data." : StrataVPN.usesWireGuard ? ", with the VPN off. After a day on mobile data it finishes when the iPhone joins Wi-Fi." : "."))
            }
            Section {
                Toggle("Refresh automatically", isOn: $enabled).accessibilityIdentifier("refresh.automatic")
                Picker("Refresh every", selection: $days) {
                    ForEach(1...5, id: \.self) { value in Text(value == 1 ? "1 day" : "\(value) days").tag(value) }
                }
                Toggle("Use mobile data too", isOn: $cellular)
                Toggle("Remind me before Strata expires", isOn: $reminders).accessibilityIdentifier("refresh.reminders")
            } header: { Text("Options") } footer: {
                Text("A refresh uses little data. " + (StrataVPN.usesWireGuard ? "On mobile data Strata gets the new signature ready and gives it to iOS on the next Wi-Fi." : "iOS usually accepts the new signature only while mobile data is off for a few seconds: the automation does that by itself, otherwise Strata asks you or finishes on the next Wi-Fi.") + "\n\nReminders come 2 days, 1 day and 3 hours before Strata expires, and only if refreshing didn't work by then.")
            }
            }.strataSettingsGlassRows()
        }.strataSettingsGlassPage()
        .navigationTitle("Refresh").navigationBarTitleDisplayMode(.inline)
        .onAppear { refresh.reloadStatus() }
        .sheet(isPresented: $setup) { StrataVPNAutomationGuide {
            LCUtils.appGroupUserDefault.set(StrataAutoRefresh.shortcutName, forKey: "StrataRefreshShortcutName")
            automationReady = true; enabled = true; refresh.settingsChanged(); setup = false
        } }
        .onChange(of: enabled) { _ in refresh.settingsChanged() }
        .onChange(of: days) { _ in refresh.settingsChanged() }
        .onChange(of: cellular) { _ in refresh.settingsChanged() }
        .onChange(of: reminders) { on in if on { StrataAutoRefresh.allowNotifications() }; refresh.planReminders() }
    }
    private func value(_ title: String, _ date: Date) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.subheadline).foregroundStyle(.secondary)
            Text(date.formatted(date: .complete, time: .shortened))
        }
    }
}
