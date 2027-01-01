"""Compile the exact production pending-ownership helper and exercise it offline."""
from pathlib import Path
import os, subprocess, tempfile
root=Path(__file__).resolve().parents[2]
controller=(root/'LiveContainerSwiftUI/Views/StrataAutoRefresh.swift').read_text()
bridge=(root/'LiveContainerSwiftUI/Views/StrataNativeRefresh.swift').read_text()
start=controller.index('struct StrataRefreshPreflight {')
end=controller.index('/// Refreshes Strata without being asked',start)
# The Swift tests exercise real helper transitions, not a mirrored algorithm.
with tempfile.TemporaryDirectory() as tmp:
    tmp=Path(tmp); source=tmp/'Preflight.swift'; source.write_text('import Foundation\n'+controller[start:end])
    out=tmp/'test'
    subprocess.run([os.environ.get('SWIFTC','swiftc'),'-swift-version','5',source,Path(__file__).with_name('main.swift'),'-o',out],check=True)
    subprocess.run([out],check=True)
# Source boundary checks: these are not device or SwiftUI interaction tests.
assert 'var isRequestActive: Bool { connecting || busy }' in controller
assert 'preflightTask?.cancel()' in controller and 'preflight.owns(id, phase: .resuming)' in controller
assert controller.index('preflight.begin(interactive:') < controller.index('preflightTask = Task',controller.index('preflight.begin(interactive:'))
start=controller.index('func cancel(message:')
end=controller.index('private func complete',start)
cancel=controller[start:end]
assert 'finishPreflight(request.id' in cancel and 'operation?.cancel()' in cancel
assert 'busy = false' not in cancel and 'releaseUI()' not in cancel
assert 'guard !Task.isCancelled, !isRequestActive, !anotherRefreshRunning' in controller
assert 'suppressAutomaticUntil = now.addingTimeInterval(StrataRefreshPolicy.retryInterval)' in cancel
assert controller.count('StrataRefreshPreflight.automaticAllowed(until: suppressAutomaticUntil, now: Date())')==2
assert 'suppressAutomaticUntil = nil\n        connectAndStart(interactive: true)' in controller
assert 'operation == nil && !account.refreshing && !account.busy && !StrataAutoRefresh.shared.isRequestActive' in bridge
assert bridge.count('guard canAcceptOperation else {')==2
assert 'var shortcutOpening: Bool { shortcutLaunchID != nil }' in controller
assert 'if shortcutOpening { return "Opening Shortcuts…" }' in controller
assert 'UserDefaults.didChangeNotification' in controller and 'shortcutTTLTask = nil\n                self.reloadStatus()' in controller
a=controller.index('private func observeShortcutTTL()')
b=controller.index('func reloadStatus()',a)
assert 'removeObject' not in controller[a:b] and 'releaseUI' not in controller[a:b]
assert '15_000_000_000' in controller
print('15 source ownership boundaries passed')
