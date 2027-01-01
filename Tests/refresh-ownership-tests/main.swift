import Foundation
let now = Date(timeIntervalSince1970: 1_800_000_000)
var state = StrataRefreshPreflight()
var checks = 0
func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    precondition(condition(), message); checks += 1
}
let first = state.begin(interactive: true, until: now.addingTimeInterval(120))!
expect(state.owns(first, phase: .checking), "tap acquires a checking request")
expect(state.begin(interactive: true, until: now) == nil, "double tap cannot acquire")
expect(state.claimResume(now: now) == nil, "network updates cannot consume a checking request")
expect(state.wait(first), "checking enters waiting")
expect(!state.wait(first), "waiting request not restarted by duplicate wait")
let resume = state.claimResume(now: now)!
expect(resume.id == first && resume.interactive && resume.phase == .resuming, "foreground consumes one exact request")
expect(state.claimResume(now: now) == nil, "duplicate network callback cannot consume twice")
expect(state.wait(first), "not yet connected returns to same wait")
expect(state.request?.until == now.addingTimeInterval(120), "a failed probe doesn't extend deadline")
expect(state.claimResume(now: now.addingTimeInterval(120)) == nil, "deadline equality expires")
expect(state.release(first), "cancel pending request")
expect(!state.owns(first), "late callback no longer owns canceled request")
let second = state.begin(interactive: false, until: now.addingTimeInterval(60))!
expect(first != second && state.owns(second, phase: .checking), "new request has distinct generation")
expect(!state.release(first) && !state.wait(first), "stale finish/callback cannot touch newer request")
expect(state.owns(second), "new request remains active")
expect(state.release(second) && state.request == nil, "release at transition to native owner")
expect(!state.release(second), "duplicate completion harmless")
for text in ["Refreshing through Shortcuts…", "Checking the VPN…", "Connecting WireGuard…", "Connecting LocalDevVPN…", "Waiting for WireGuard. Turn it on", "Waiting for LocalDevVPN. Turn it on", "Turn on “Strata” in the WireGuard app, then come back.", "Cancellation requested. Waiting for the current operation to return"] {
    expect(StrataRefreshPreflight.transientStatus(text), "interrupted status should be identified: " + text)
}
for text in ["Cancellation requested.", "Waiting for Wi-Fi.", "Set up Apple Account & Signing first.", "Refreshed and verified Strata"] {
    expect(!StrataRefreshPreflight.transientStatus(text), "final status should be preserved: " + text)
}
expect(StrataRefreshPreflight.automaticAllowed(until: nil, now: now), "automatic refresh allowed without pause")
expect(!StrataRefreshPreflight.automaticAllowed(until: now.addingTimeInterval(60), now: now), "late automatic callbacks blocked after cancel")
expect(StrataRefreshPreflight.automaticAllowed(until: now, now: now), "normal automatic retry resumes when pause expires")
let seconds = now.timeIntervalSince1970
expect(StrataRefreshPreflight.shortcutWakeDelay(until: seconds - 1, now: now) == nil, "expired external TTL does not keep a timer")
expect(StrataRefreshPreflight.shortcutWakeDelay(until: seconds, now: now) == 0.05, "deadline equality repaints just after expiry")
expect(StrataRefreshPreflight.shortcutWakeDelay(until: seconds + 2, now: now) == 2.05, "short external TTL repaints when due")
expect(StrataRefreshPreflight.shortcutWakeDelay(until: seconds + 10000, now: now) == 300, "unusual external TTL has a bounded wake")
expect(StrataRefreshPreflight.transientStatus("Opening Shortcuts…"), "abandoned opening is transient")
print("\(checks) ownership checks passed")
