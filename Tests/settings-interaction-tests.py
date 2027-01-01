"""Static interaction regressions for Settings-only fixes; no simulator/device tap claims."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
VIEWS = ROOT / "LiveContainerSwiftUI" / "Views"
settings = (VIEWS / "StrataSettingsApp.swift").read_text()
sources = (VIEWS / "LCAltStoreSourcesView.swift").read_text()
time = (VIEWS / "StrataScreenTime.swift").read_text()
tweaks = (VIEWS / "LCTweaksView.swift").read_text()
artwork = (VIEWS / "StrataSteamGridDB.swift").read_text()

checks = 0
def check(ok, message):
    global checks
    assert ok, message
    checks += 1

apps_section = settings.split('actionRow("Manage Apps"', 1)[1].split('StrataSettingsSectionTitle("Apps"', 1)[0]
check('Entry(id: "playtime"' in settings and 'AnyView(StrataScreenTimeView(' in settings and
      'link("playtime")' in apps_section, "registered Screen Time route also reachable from Apps")
check('var searchText: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }' in settings and
      'let text = searchText' in settings and 'if searchText.isEmpty { mainSections }' in settings,
      "same normalized search query controls matching and display")
check('var visibleApps: [LCAppModel] { sharedModel.isHiddenAppUnlocked ? allApps : sharedModel.apps }' in settings,
      "locked hidden apps excluded, normal apps and unlocked hidden apps retained")
for route in ('StrataSwitcherSettings', 'StrataArtworkSettings'):
    check('AnyView(' + route + '(apps: visibleApps))' in settings and
          'AnyView(' + route + '(apps: allApps))' not in settings, route + " uses visible apps")
artwork_view = artwork.split("struct StrataArtworkSettings: View", 1)[1]
check('private var list: [LCAppModel] { apps.filter' in artwork_view and
      'list.filter { chosen.contains(liveBoardAppKey($0)) }' in artwork_view and
      'chosen = Set(games.isEmpty ? list.map(liveBoardAppKey) : games)' in artwork_view,
      "artwork preselection and action use the provided visible list")

sources_view = sources.split("struct LCSourcesView: View", 1)[1].split("private var isFiltering", 1)[0]
check('@StateObject private var searchContext = SearchContext()' in sources_view and
      '.searchable(text: $searchContext.query' in sources_view, "search state persists with its owning view")
check(re.search(r'\.onAppear\s*\{\s*(?://[^\n]*\n\s*)*viewModel\.loadSourcesIfNeeded\(\)', sources_view),
      "load sources on appearance independently of selected tab")
check('func loadSourcesIfNeeded() {\n        guard !hasLoadedSources else { return }' in sources,
      "appearance loader is idempotent")
for direction, action in (("earlier", "back += 1"), ("later", "back -= 1")):
    prefix = time[time.index("Button { " + action):time.index('.accessibilityIdentifier("screentime.' + direction + '")')]
    check('frame(width: 44, height: 44).contentShape(Rectangle())' in prefix,
          direction + " has 44pt accessible hit target")
check('if span != .day && !bar.future {' in time and 'Button { open(bar) } label:' in time and
      'guard span != .day, !bar.future else { return }' in time and
      '.onTapGesture { open(bar) }' not in time and
      '.accessibilityAddTraits(span == .day ? [] : .isButton)' not in time,
      "only supported chart bars use native Button, not advertised no-op gestures")
folder = tweaks.split("if tweakItem.isFolder && !tweakItem.isFramework {", 1)[1].split("} else if tweakItem.isFramework", 1)[0]
check("NavigationLink {" in folder and 'Label(tweakItem.displayName, systemImage: "folder.fill")' in folder and
      '.strataActionTarget()' in folder and '.buttonStyle(.plain)' in folder and
      'EmptyView()' not in folder and '.opacity(0)' not in folder,
      "folder has visible independent navigation hit target")
check('.accessibilityLabel(Text(tweakItem.displayName + " enabled"))' in tweaks,
      "adjacent switch identifies its own item")
print(f"{checks} Settings interaction checks passed (source-only)")
