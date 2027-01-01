"""Verify routing, fallback and control contracts against the pinned UI baseline.

These are source-level checks, not a simulator or iPhone interaction test.
The read-only test CI fetches the baseline explicitly before running this.
"""
from pathlib import Path
import re
import subprocess
import sys

root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
base = "5ff22b3c4182a84ddc27f5c3fc14a3b7e3991918"
views = Path("LiveContainerSwiftUI/Views")
settings = views / "StrataSettingsApp.swift"
account = views / "StrataAppleAccount.swift"
def old(file):
    return subprocess.check_output(["git", "show", f"{base}:{file.as_posix()}"], cwd=root, text=True)
def now(file):
    return (root / file).read_text()
def require(ok, name):
    if not ok:
        raise SystemExit("Settings UI contract failed: " + name)
    print("PASS:", name)
def routes(src):
    # In the pinned route table each destination builder occupies one line.
    return dict(re.findall(r'Entry\(id: "([^"]+)",[^\n]*?\)\s*\{\s*([^\n]+?)\s*\}\s*,?\s*$', src, re.M))
def ids(src):
    return set(re.findall(r'\.accessibilityIdentifier\(([^\n)]+)\)', src))
def swiftui(src):
    return src.split("struct StrataSignInSection: View", 1)
a,b = old(settings), now(settings)
c,d = old(account), now(account)
ra,rb = routes(a), routes(b)
require(len(ra) == 23 and ra == rb, "all 23 R88 Settings destination IDs and closures retained")
require(ids(a) <= ids(b) and ids(c) <= ids(d), "R88 Settings and account accessibility identifiers retained")
require(len(swiftui(d)) == 2 and swiftui(c)[0] == swiftui(d)[0], "account controller and signing operations unchanged")
require(re.search(r'StrataSettingsGlassKey:\s*EnvironmentKey\s*\{\s*static let defaultValue\s*=\s*false',b), "new Settings environment defaults off outside Settings")
require(r'.environment(\.strataSettingsGlassEnabled, true)' in b and 'navigationDestination(for: String.self)' in b, "glass opt-in scoped to Settings navigation")
require(re.search(r'#available\(iOS 26(?:\.0)?,\s*\*\)\s*\{[^{}]*\.glassEffect\(',b) and '.regularMaterial' in b, "iOS 26 native Liquid Glass guarded by availability, with material fallback")
require(all(x in b for x in ('accessibilityReduceTransparency','accessibilityReduceMotion','colorSchemeContrast','contrast == .increased')), "transparency, motion and high contrast considered")
backdrop=b.split("private struct StrataSettingsBackdrop:",1)[1].split("\nprivate struct",1)[0]
require('.allowsHitTesting(false)' in backdrop and '.accessibilityHidden(true)' in backdrop, "decorative backdrop cannot steal taps or accessibility focus")
require('struct StrataSettingsRowFill' in b and '.listRowBackground(StrataSettingsRowFill())' in b, "long native lists use grouped row fill instead of per-row interactive glass")
require('Form {' in d and '.swipeActions(allowsFullSwipe: false)' in d and '.onLongPressGesture' not in d, "account retains ordinary native tap/swipe actions")
require(all(x in d for x in ('if dynamicTypeSize.isAccessibilitySize', '.fixedSize(horizontal: false, vertical: true)')), "account values adapt to accessibility text sizes")
# Secondary screens share only the visual container. Normalizing the two added
# wrappers lets us compare each complete file, including any controller code in it.
def without_wrappers(src):
    src = re.sub(r'Group\s*\{|\}\.strataSettingsGlassRows\(\)|\.strataSettingsGlassPage\(\)', '', src)
    return re.sub(r'\s+', '', src)
changed = subprocess.check_output(["git", "diff", "--name-only", base, "--", "LiveContainerSwiftUI"],
                                  cwd=root, text=True).splitlines()
auxiliary = [Path(path) for path in changed if Path(path) not in (settings, account)]
require(bool(auxiliary) and all(without_wrappers(old(f)) == without_wrappers(now(f)) for f in auxiliary),
        f"all {len(auxiliary)} secondary view files retain baseline contents apart from visual grouping")
print("Verified Settings presentation source contracts; no device interactions simulated.")
