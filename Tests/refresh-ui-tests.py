"""Source-level wiring checks; this does not simulate taps or claim iOS UI tests."""
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
views = root / "LiveContainerSwiftUI" / "Views"
account = (views / "StrataAppleAccount.swift").read_text()
auto = (views / "StrataAutoRefresh.swift").read_text()
legacy = (views / "StrataLegacyRefreshView.swift").read_text()
package = (views / "StrataPackageInstall.swift").read_text()

count = 0
def check(condition, description):
    global count
    if not condition:
        raise AssertionError(description)
    count += 1

def view(source, name):
    at = source.index("struct " + name + ": View")
    end = source.find("\nstruct ", at + 7)
    return source[at:] if end == -1 else source[at:end]

def target(source, identifier):
    at = source.index('.accessibilityIdentifier("' + identifier + '")')
    preceding = source[max(0, at - 600):at]
    check(".strataActionTarget()" in preceding, identifier + " uses the full-row target")

helper = account[account.index("func strataActionTarget()"):account.index("struct StrataSignInSection")]
check("minHeight: 44" in helper and "maxWidth: .infinity" in helper
      and ".contentShape(Rectangle())" in helper, "accessible rectangular target")
screens = [
    view(account, "StrataAppleAccountView"),
    view(auto, "StrataAutoRefreshSettings"),
    view(legacy, "StrataLegacyRefreshView"),
    view(package, "StrataHomeScreenAppsView"),
    view(package, "StrataUpdateView"),
]
for screen in screens:
    check("!account.canBeginAccountAction" in screen and "refresh.isRequestActive" in screen,
          "screen retains operation locks")
    check(".onLongPressGesture" not in screen, "ordinary tap, not hold")

for identifier in ("account.useInstalled", "account.reload", "account.reviewRevocation",
                   "account.createCertificate", "account.refresh", "account.cancelRefresh", "account.pairing"):
    target(screens[0], identifier)
for identifier in ("refresh.now", "refresh.shortcut", "refresh.cancel"):
    target(screens[1], identifier)
for identifier in ("homeapps.scanPrevious", "homeapps.previousCandidate", "homeapps.selectAllPrevious",
                   "homeapps.addPrevious", "homeapps.scanCompatibility", "homeapps.reviewCompatibility"):
    target(screens[2], identifier)
for identifier in ("homeapps.choose", "homeapps.install", "homeapps.importPrevious", "homeapps.remove"):
    target(screens[3], identifier)
for identifier in ("update.package", "update.choose"):
    target(screens[4], identifier)

for screen in screens[:2]:
    check("Connecting…" in screen and "Text(refresh.status)" in screen,
          "expose VPN and refresh status")
    check(re.search(r'if refresh\.isRequestActive && !refresh\.stopping\s*\{\s*Button\(role: \.cancel\)\s*\{\s*refresh\.cancel', screen),
          "Cancel is only for the controller-owned operation")
for screen in screens[2:]:
    check("refresh.cancel(" not in screen, "no cancellation of unrelated installs/imports")
check("!install.certificateSerials.contains(cert.serial)" in screens[0]
      and ".swipeActions(allowsFullSwipe: false)" in screens[0]
      and 'Button("Revoke", role: .destructive)' in screens[0]
      and "if !actionsLocked, let cert = confirmRevoke" in screens[0], "certificate revocation safeguards")
check(".disabled(!refresh.nativeReady || reading)" in screens[3]
      and "!reading, refresh.nativeReady" in screens[3], "installation readiness retained")
check("canOptIn(app), !refreshLocked" in screens[2]
      and "I have backups — Add this app" in screens[2], "compatibility remains explicit and rechecked")
check('Toggle("Stay signed in for refreshes", isOn: $staySignedIn)' in account and
      '.disabled(!account.canBeginAccountAction || refresh.isRequestActive)\n                .accessibilityIdentifier("account.staySignedIn")' in account,
      "saved-session persistence protected during active and pending operations")
print(f"{count} refresh control wiring checks passed (source-only)")
