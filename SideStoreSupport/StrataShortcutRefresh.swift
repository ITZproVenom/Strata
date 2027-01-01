import Foundation
import AppIntents
import Network
import UserNotifications
import UIKit

@available(iOS 17, *)
fileprivate enum StrataShortcutRefreshState {
    static var defaults: UserDefaults { UserDefaults(suiteName: LCSharedUtils.appGroupID()) ?? .standard }
    static let phaseKey = "StrataShortcutRefreshPhase", untilKey = "StrataShortcutRefreshRunningUntil"
    static func liveOwner(_ key: String) -> Bool {
        guard let pid = Int32(exactly: defaults.integer(forKey: key)), pid > 0 else { return false }
        return kill(pid, 0) == 0 || errno == EPERM
    }
    static var uiBusy: Bool {
        liveOwner("StrataRefreshUIOwnerPID") || defaults.double(forKey: "StrataNativeRefreshRunningUntil") >= Date().timeIntervalSince1970
    }
    static var runningUntil: TimeInterval {
        if uiBusy || liveOwner("StrataRefreshBridgeOwnerPID") { return Date.distantFuture.timeIntervalSince1970 }
        return defaults.double(forKey: untilKey)
    }
    static var phase: String? {
        guard defaults.double(forKey: untilKey) > Date().timeIntervalSince1970 else { return nil }
        return defaults.string(forKey: phaseKey)
    }
    static func setPhase(_ value: String, seconds: Double) {
        defaults.set(value, forKey: phaseKey)
        defaults.set(Date().timeIntervalSince1970 + seconds, forKey: untilKey)
    }

    // The intents invoke the native bridge in the launcher process on its main actor.
    // Use identity, not just a timestamp, for a live call; TTLs bound abandoned handoffs.
    enum Step { case direct, scheduled, prepare, finish }
    @MainActor private static var owner: UUID?
    @MainActor private static var pollPending = false   // cached native result is process-local
    @MainActor static func claim(_ step: Step, limit: Double) -> UUID? {
        guard !Task.isCancelled, owner == nil, !uiBusy else { return nil }
        let current = phase, bridgeActive = liveOwner("StrataRefreshBridgeOwnerPID")
        let polling = step == .prepare && current == "poll" && pollPending
        guard !bridgeActive || (polling && defaults.integer(forKey: "StrataRefreshBridgeOwnerPID") == Int(getpid())) else { return nil }
        let idle = runningUntil < Date().timeIntervalSince1970
        switch step {
        case .direct: guard idle else { return nil }
        case .scheduled: guard current == "gate" || due() else { return nil }
        case .prepare: guard current == "gate" || polling || due() else { return nil }
        case .finish:
            guard current == "mobile", defaults.double(forKey: "StrataPreparedRefreshUntil") > Date().timeIntervalSince1970 else { return nil }
        }
        if step == .prepare && !polling { StrataNativeRefreshLink.forgetPreparation() }
        pollPending = false
        let id = UUID(); owner = id
        setPhase(step == .finish ? "finishRunning" : "running", seconds: limit + 30)
        defaults.set(Date(), forKey: "StrataRefreshLastAttempt")
        defaults.set("Refreshing through Shortcuts…", forKey: "StrataRefreshStatus")
        return id
    }
    @MainActor static func release(_ id: UUID, next: String? = nil) {
        guard owner == id else { return }
        owner = nil; pollPending = next == "poll"
        defaults.removeObject(forKey: "StrataPreparingUntil")  // old builds
        if let next {
            setPhase(next, seconds: next == "poll" ? 90 : 60)
        } else {
            for key in [phaseKey, untilKey, "StrataRefreshRequestedUntil"] { defaults.removeObject(forKey: key) }
        }
    }
    /// For the checklist: a run that was started in Strata doesn't show that the daily automation works.
    static func noteAutomation() {
        if defaults.double(forKey: "StrataRefreshRequestedUntil") < Date().timeIntervalSince1970 { defaults.set(Date(), forKey: "StrataAutomationLastRun") }
    }
    static func due() -> Bool {
        let d = defaults, now = Date()
        return StrataAutomationPolicy.due(enabled: d.object(forKey: "StrataAutoRefreshEnabled") as? Bool ?? true,
            days: d.object(forKey: "StrataAutoRefreshDays") as? Int ?? 3,
            success: d.object(forKey: "StrataRefreshLastSuccess") as? Date,
            attempt: d.object(forKey: "StrataRefreshLastAttempt") as? Date,
            nextDue: d.object(forKey: "StrataRefreshNextDue") as? Date,
            preparedUntil: d.double(forKey: "StrataPreparedRefreshUntil"),
            requestedUntil: d.double(forKey: "StrataRefreshRequestedUntil"),
            runningUntil: StrataShortcutRefreshState.runningUntil, now: now)
    }
}

/// Says how a Shortcut that was started by hand ended. The nightly one, on a locked iPhone, stays quiet.
@available(iOS 17, *)
@MainActor private enum StrataShortcutNotice {
    static func begin(byHand: Bool) { StrataShortcutRefreshState.defaults.set(byHand, forKey: "StrataShortcutNotice") }
    static func show(_ title: String, _ body: String) {
        let d = StrataShortcutRefreshState.defaults
        guard d.bool(forKey: "StrataShortcutNotice") else { return }
        d.removeObject(forKey: "StrataShortcutNotice")   // the Shortcut asks for the result up to three times
        let content = UNMutableNotificationContent(); content.title = title; content.body = body
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "com.strata.refresh.result", content: content, trigger: nil))
    }
}

/// Strata's own refresh lives in LiveContainerSwiftUI, which this framework doesn't link (see StrataNativeRefreshLink).
@available(iOS 17, *)
@MainActor enum StrataNativeRefresh {
    static func run(limit: Double = 120) async -> (String, Bool) {
        await run(limit: limit, step: .direct) ?? ("No refresh started: another operation is active.", true)
    }
    fileprivate static func run(limit: Double, step: StrataShortcutRefreshState.Step) async -> (String, Bool)? {
        guard let id = StrataShortcutRefreshState.claim(step, limit: limit) else {
            return nil
        }
        // Return on deadline so the Shortcut can restore mobile data. The native completion,
        // not the timeout, releases this call's ownership and allows a later refresh.
        var waiting: CheckedContinuation<(String, Bool), Never>?
        @MainActor func answer(_ message: String, _ failed: Bool) {
            let continuation = waiting; waiting = nil
            continuation?.resume(returning: (message, failed))
        }
        let deadline = Task { @MainActor in
            do { try await Task.sleep(nanoseconds: UInt64(limit * 1_000_000_000)) } catch { return }
            guard waiting != nil else { return }
            StrataNativeRefreshLink.cancel()
            answer("Timed out waiting for Strata. A device operation may still be finishing; check the installed expiry before retrying.", true)
        }
        defer { deadline.cancel() }
        return await withCheckedContinuation { continuation in
            waiting = continuation
            StrataNativeRefreshLink.refresh { message, failed in
                Task { @MainActor in
                    StrataShortcutRefreshState.release(id)
                    answer(message, failed)
                }
            }
        }
    }
}

@available(iOS 17, *)
public struct StrataRefreshDueIntent: AppIntent {
    public static var title: LocalizedStringResource = "Is Strata Refresh Due?"
    public static var description = IntentDescription("Checks the enabled 1–5 day schedule before your Shortcut connects the VPN.")
    public static var openAppWhenRun = false
    public init() {}
    public func perform() async throws -> some IntentResult & ReturnsValue<Bool> {
        StrataShortcutRefreshState.noteAutomation()
        guard StrataShortcutRefreshState.due() else { return .result(value: false) }
        let allowed = await StrataAutomationNetwork.allowed()
        return .result(value: allowed && StrataShortcutRefreshState.due())
    }
}

@available(iOS 17, *)
public struct StrataScheduledRefreshIntent: AppIntent {
    public static var title: LocalizedStringResource = "Run Strata Scheduled Refresh"
    public static var description = IntentDescription("Refreshes Strata and waits for it to finish. Returns result text instead of throwing a signing error, so your Shortcut can run its VPN cleanup step. Connect the VPN first.")
    public static var openAppWhenRun = false
    public init() {}
    @MainActor public func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let d = StrataShortcutRefreshState.defaults
        guard StrataShortcutRefreshState.phase == "gate" || StrataShortcutRefreshState.due() else { return .result(value: "Skipped: Strata refresh is not due, disabled or recently attempted.") }
        guard await StrataAutomationNetwork.allowed() else { return .result(value: "Skipped: waiting for Wi-Fi; cellular attempts are disabled or network status is unavailable.") }
        guard StrataShortcutRefreshState.phase == "gate" || StrataShortcutRefreshState.due() else { return .result(value: "Skipped: another refresh started while checking the network.") }
        guard StrataNativeRefreshLink.isAvailable() else { return .result(value: "Skipped: an added app is open in Strata. Go back to Strata's Home first.") }
        guard StrataNativeRefreshLink.isReady() else { return .result(value: "Failed: sign in and pair under Strata's Apple Account & Signing first.") }
        guard let (message, failed) = await StrataNativeRefresh.run(limit: 120, step: .scheduled) else {
            return .result(value: "Skipped: another refresh started or the scheduled request expired.")
        }
        let result = failed ? "Failed: " + message : message
        if !failed { d.set(Date(), forKey: "StrataRefreshLastSuccess") }
        d.set(result, forKey: "StrataRefreshStatus")
        return .result(value: result)
    }
}

@available(iOS 17, *)
public struct StrataVPNCanDisconnectIntent: AppIntent {
    public static var title: LocalizedStringResource = "Can Disconnect Strata VPN?"
    public static var description = IntentDescription("Checks whether Strata still has an active JIT or scheduled refresh session. Does not detect VPN use by other apps.")
    public static var openAppWhenRun = false
    public init() {}
    public func perform() async throws -> some IntentResult & ReturnsValue<Bool> {
        let d = StrataShortcutRefreshState.defaults, now = Date().timeIntervalSince1970
        let owner = Int32(d.integer(forKey: "StrataJITVPNOwnerPID"))
        let alive = owner > 0 && (kill(owner, 0) == 0 || errno == EPERM)
        return .result(value: StrataAutomationPolicy.mayDisconnect(jitProcessAlive: alive,
            jitUntil: d.double(forKey: "StrataJITVPNActiveUntil"), refreshUntil: StrataShortcutRefreshState.runningUntil, now: Date(timeIntervalSince1970: now)))
    }
}

@available(iOS 17, *)
private final class StrataAutomationNetwork {
    private let lock = NSLock()
    private var finished = false
    private let monitor = NWPathMonitor()
    private let completion: (Bool) -> Void
    private init(completion: @escaping (Bool) -> Void) { self.completion = completion }
    private func finish(_ allowed: Bool) {
        lock.lock()
        guard !finished else { lock.unlock(); return }
        finished = true; lock.unlock()
        monitor.pathUpdateHandler = nil
        monitor.cancel(); completion(allowed)
    }
    static func allowed() async -> Bool {
        if StrataShortcutRefreshState.defaults.object(forKey: "StrataAutoRefreshCellular") as? Bool ?? true { return true }
        return await withCheckedContinuation { continuation in
            let check = StrataAutomationNetwork { continuation.resume(returning: $0) }
            check.monitor.pathUpdateHandler = { path in check.finish(path.status == .satisfied && !path.usesInterfaceType(.cellular)) }
            check.monitor.start(queue: DispatchQueue(label: "Strata.Automation.Network"))
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) { check.finish(false) }
        }
    }
}

// Stable text gates avoid locale-dependent Boolean serialization in premade workflows.
@available(iOS 17, *)
public struct StrataRefreshTextGateIntent: AppIntent {
    public static var title: LocalizedStringResource = "Strata Refresh Gate (Text)"
    public static var openAppWhenRun = false
    public init() {}
    @MainActor public func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let d = StrataShortcutRefreshState.defaults
        StrataShortcutRefreshState.noteAutomation()
        // Nothing to connect for while an added app has Strata's place, or before the one-time setup.
        let networkAllowed = await StrataAutomationNetwork.allowed()
        let now = Date()
        guard StrataShortcutRefreshState.runningUntil < now.timeIntervalSince1970 else {
            StrataNativeRefreshLink.log("shortcut: skipped, another refresh is active")
            return .result(value: "SKIP")
        }
        let byHand = StrataAutomationPolicy.byHand(unlocked: UIApplication.shared.isProtectedDataAvailable, wireGuard: d.string(forKey: "StrataVPNApp") == "WireGuard",
                                                   requestedUntil: d.double(forKey: "StrataRefreshRequestedUntil"), now: now)
        StrataShortcutNotice.begin(byHand: byHand)
        func skip(_ reason: String) -> String {
            StrataNativeRefreshLink.log("shortcut: skipped, " + reason)
            StrataShortcutNotice.show("Strata wasn't refreshed", reason.prefix(1).uppercased() + reason.dropFirst() + ".")
            return "SKIP"
        }
        guard StrataNativeRefreshLink.isAvailable() else { return .result(value: skip("an added app is open in Strata, go back to Strata's Home first")) }
        guard StrataNativeRefreshLink.isReady() else { return .result(value: skip("sign in and pair under Settings › Apple Account & Signing in Strata first")) }
        guard networkAllowed else { return .result(value: skip("it waits for Wi-Fi, because mobile data is turned off in Strata's Refresh settings")) }
        switch StrataAutomationPolicy.start(due: StrataShortcutRefreshState.due(), unlocked: byHand, success: d.object(forKey: "StrataRefreshLastSuccess") as? Date,
                                            runningUntil: StrataShortcutRefreshState.runningUntil, now: now) {
        case .run:
            StrataShortcutRefreshState.setPhase("gate", seconds: 120)
            d.set(now.timeIntervalSince1970 + 120, forKey: "StrataRefreshRequestedUntil")
        case .fresh: return .result(value: skip("it was refreshed less than 6 hours ago"))
        case .busy: return .result(value: skip("another refresh is running"))
        case .notDue: return .result(value: skip("no refresh is due yet"))
        }
        // A VPN that was on before the Shortcut stays on after it.
        d.set(StrataNativeRefreshLink.vpnConnected(), forKey: "StrataVPNConnectedBefore")
        return .result(value: "RUN")
    }
}
@available(iOS 17, *)
public struct StrataDisconnectTextGateIntent: AppIntent {
    public static var title: LocalizedStringResource = "Strata Disconnect Gate (Text)"
    public static var openAppWhenRun = false
    public init() {}
    public func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let d = StrataShortcutRefreshState.defaults, now = Date().timeIntervalSince1970
        // The Shortcut got past turning mobile data on again.
        UNUserNotificationCenter.current().removePendingNotificationRequests(withIdentifiers: [StrataMobileDataNotice.identifier])
        let owner = Int32(d.integer(forKey: "StrataJITVPNOwnerPID"))
        let alive = owner > 0 && (kill(owner, 0) == 0 || errno == EPERM)
        let safe = StrataAutomationPolicy.mayDisconnect(jitProcessAlive: alive, jitUntil: d.double(forKey: "StrataJITVPNActiveUntil"), refreshUntil: StrataShortcutRefreshState.runningUntil, connectedBefore: d.bool(forKey: "StrataVPNConnectedBefore"), now: Date(timeIntervalSince1970: now))
        return .result(value: safe ? "RUN" : "SKIP")
    }
}

// MARK: - Refreshing in two steps, so that a Shortcut can turn mobile data off in between

/// In case something stops the Shortcut while mobile data is off.
@available(iOS 17, *)
private enum StrataMobileDataNotice {
    static let identifier = "com.strata.refresh.mobiledata"
    static func plan() {
        let content = UNMutableNotificationContent()
        content.title = "Check mobile data"
        content.body = "Strata's refresh was interrupted, so mobile data may still be off."
        content.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: identifier, content: content, trigger: UNTimeIntervalNotificationTrigger(timeInterval: 120, repeats: false)))
    }
}

@available(iOS 17, *)
public struct StrataPrepareRefreshIntent: AppIntent {
    public static var title: LocalizedStringResource = "Get Strata Refresh Ready"
    public static var description = IntentDescription("Gets Strata's new signature from Apple and installs it when iOS lets it. Returns DONE, STOP, MORE (run this action again), or MOBILE: then turn mobile data off, run Finish Strata Refresh, and turn mobile data on again. Connect the VPN first.")
    public static var openAppWhenRun = false
    public init() {}
    @MainActor public func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let d = StrataShortcutRefreshState.defaults
        // Revalidate after the asynchronous network check. Only an outstanding poll
        // may join its native preparation; it cannot start a second operation.
        guard await StrataAutomationNetwork.allowed(), StrataNativeRefreshLink.isAvailable(), StrataNativeRefreshLink.isReady(),
              let id = StrataShortcutRefreshState.claim(.prepare, limit: 60) else { return .result(value: "STOP") }
        let (outcome, message) = await withCheckedContinuation { continuation in
            StrataNativeRefreshLink.prepare { outcome, message in continuation.resume(returning: (outcome, message)) }
        }
        d.set(outcome == "FAILED" ? "Refresh failed: " + message : message, forKey: "StrataRefreshStatus")
        if outcome == "MORE" {
            StrataShortcutRefreshState.release(id, next: "poll")
            return .result(value: "MORE")
        }
        if outcome == "MOBILE" {
            // Strata itself stays out of it until the second step.
            StrataShortcutRefreshState.release(id, next: "mobile")
            StrataMobileDataNotice.plan()
            return .result(value: "MOBILE")
        }
        StrataShortcutRefreshState.release(id)
        StrataShortcutNotice.show(outcome == "DONE" ? "Strata is refreshed" : outcome == "WAIT" ? "Strata waits for Wi-Fi" : "Strata wasn't refreshed", message)
        return .result(value: outcome == "DONE" ? "DONE" : "STOP")
    }
}

@available(iOS 17, *)
public struct StrataFinishRefreshIntent: AppIntent {
    public static var title: LocalizedStringResource = "Finish Strata Refresh"
    public static var description = IntentDescription("Installs the signature that Get Strata Refresh Ready got from Apple. Returns result text and never an error, so that your Shortcut goes on and turns mobile data on again.")
    public static var openAppWhenRun = false
    public init() {}
    @MainActor public func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let d = StrataShortcutRefreshState.defaults
        guard StrataNativeRefreshLink.isAvailable(), StrataNativeRefreshLink.isReady() else { return .result(value: "Skipped: Strata isn't ready.") }
        guard let (message, failed) = await StrataNativeRefresh.run(limit: 25, step: .finish) else {
            return .result(value: "Skipped: no current prepared handoff, or another refresh is running.")
        }
        let result = failed ? "Refresh failed: " + message : message
        d.set(result, forKey: "StrataRefreshStatus")
        StrataShortcutNotice.show(failed ? "Strata wasn't refreshed" : "Strata is refreshed", message)
        return .result(value: result)
    }
}
