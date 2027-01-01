import SwiftUI

/// Marketing version plus build revision, e.g. "4.0 (r43)", read from the packaged Info.plist.
enum StrataVersion {
    static var marketing: String { Bundle.main.object(forInfoDictionaryKey: "StrataMarketingVersion") as? String ?? "4.0" }
    static var revision: Int? { (Bundle.main.object(forInfoDictionaryKey: "StrataRevision") as? NSNumber)?.intValue }
    static var channel: String? { Bundle.main.object(forInfoDictionaryKey: "StrataBuildChannel") as? String }
    static var display: String { marketing + (revision.map { " (r\($0))" } ?? "") }
    static var full: String { "Strata " + display + (channel.map { " · " + $0 } ?? "") }
}

extension Notification.Name {
    /// Any interface posts this to open the Settings app.
    static let strataOpenSettings = Notification.Name("StrataOpenSettings")
    /// Settings posts this to show the app-management list.
    static let strataOpenAppManagement = Notification.Name("StrataOpenAppManagement")
}

// MARK: - Settings glass design language

/// Scoped to the built-in Settings cover. Other screens and guest apps retain their
/// own backgrounds, list styles, and appearance.
private struct StrataSettingsGlassKey: EnvironmentKey {
    static let defaultValue = false
}

extension EnvironmentValues {
    var strataSettingsGlassEnabled: Bool {
        get { self[StrataSettingsGlassKey.self] }
        set { self[StrataSettingsGlassKey.self] = newValue }
    }
}

private struct StrataSettingsBackdrop: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    var body: some View {
        ZStack {
            Color(uiColor: .systemGroupedBackground)
            // A stationary, low-cost field for the glass to refract. No animated
            // blur, wallpaper access, overlays above controls, or underlying guest UI.
            if !reduceTransparency && contrast != .increased {
                LinearGradient(colors: scheme == .dark
                    ? [Color(red: 0.035, green: 0.055, blue: 0.11), Color(red: 0.065, green: 0.10, blue: 0.16), Color(red: 0.025, green: 0.055, blue: 0.09)]
                    : [Color(red: 0.89, green: 0.94, blue: 1), Color(red: 0.96, green: 0.97, blue: 1), Color(red: 0.87, green: 0.97, blue: 0.96)],
                    startPoint: .topLeading, endPoint: .bottomTrailing)
                RadialGradient(colors: [Color.cyan.opacity(scheme == .dark ? 0.19 : 0.24), .clear],
                               center: .topTrailing, startRadius: 12, endRadius: 380)
                RadialGradient(colors: [Color.indigo.opacity(scheme == .dark ? 0.28 : 0.15), .clear],
                               center: .bottomLeading, startRadius: 18, endRadius: 430)
            }
        }
        .ignoresSafeArea()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

private struct StrataSettingsPageStyle: ViewModifier {
    @Environment(\.strataSettingsGlassEnabled) private var scoped
    var force: Bool
    @ViewBuilder func body(content: Content) -> some View {
        if scoped || force {
            if #available(iOS 16.0, *) {
                content.scrollContentBackground(.hidden)
                    .background { StrataSettingsBackdrop() }
            } else {
                content.background { StrataSettingsBackdrop() }
            }
        } else { content }
    }
}

/// Grouped native list rows keep their usual separators, swipe actions and controls.
/// A translucent fill lets the page's color field show through while preserving text
/// contrast. The shared fill is cheap even for long lists of app IDs.
private struct StrataSettingsRowFill: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    var body: some View {
        if reduceTransparency || contrast == .increased {
            Color(uiColor: .secondarySystemGroupedBackground)
        } else {
            Color(uiColor: .secondarySystemGroupedBackground).opacity(scheme == .dark ? 0.64 : 0.72)
        }
    }
}

private struct StrataSettingsGlassRows: ViewModifier {
    @Environment(\.strataSettingsGlassEnabled) private var scoped
    @ViewBuilder func body(content: Content) -> some View {
        if scoped {
            content.listRowBackground(StrataSettingsRowFill())
        } else { content }
    }
}

/// Real Liquid Glass on modern iOS, a legible material surface on older releases.
/// Only prominent cards/actual controls receive the relatively expensive effect.
private struct StrataSettingsGlassSurface: ViewModifier {
    let radius: CGFloat
    let interactive: Bool
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @ViewBuilder func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        if reduceTransparency || contrast == .increased {
            content.background(Color(uiColor: .secondarySystemGroupedBackground), in: shape)
                .overlay { shape.strokeBorder(Color.primary.opacity(0.17), lineWidth: 1).allowsHitTesting(false) }
        } else if #available(iOS 26.0, *) {
            content.glassEffect(.clear.interactive(interactive && !reduceMotion), in: shape)
        } else {
            content.background(.regularMaterial, in: shape)
                .overlay {
                    shape.strokeBorder(LinearGradient(colors: [.white.opacity(scheme == .dark ? 0.28 : 0.85), .white.opacity(0.08), Color.primary.opacity(0.08)], startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: 0.8)
                        .allowsHitTesting(false)
                }
        }
    }
}

extension View {
    /// Wrap page roots and nested native lists/forms; the environment confines the
    /// effect to settings. The Apple Account page also opts in from its other entry points.
    func strataSettingsGlassPage(force: Bool = false) -> some View {
        modifier(StrataSettingsPageStyle(force: force))
    }
    func strataSettingsGlassRows() -> some View { modifier(StrataSettingsGlassRows()) }
    func strataSettingsGlassSurface(radius: CGFloat = 22, interactive: Bool = false) -> some View {
        modifier(StrataSettingsGlassSurface(radius: radius, interactive: interactive))
    }
}

struct StrataSettingsSectionTitle: View {
    let title: String
    let symbol: String
    init(_ title: String, symbol: String) { self.title = title; self.symbol = symbol }
    var body: some View {
        Label(title, systemImage: symbol)
            .font(.caption.weight(.semibold))
            .foregroundStyle(.secondary)
            .textCase(nil)
            .accessibilityAddTraits(.isHeader)
    }
}

/// One place for every Strata setting: quick tiles (the same ones as the iOS Home tools page), search,
/// and grouped sections that open the existing settings screens.
struct StrataSettingsApp: View {
    let openInterface: () -> Void
    let close: () -> Void
    @EnvironmentObject private var sharedModel: SharedModel
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var query = ""
    @State private var errorInfo: String?
    @AppStorage(LiveBoardSharedCategories.enabledKey, store: LCUtils.appGroupUserDefault) private var universalCategories = true
    @AppStorage("LiveBoardConsoleSounds", store: LCUtils.appGroupUserDefault) private var sounds = true
    @AppStorage("StrataResumeAfterSystemClose", store: LCUtils.appGroupUserDefault) private var resumeAfterSystemClose = false
    @AppStorage("StrataKeepGuestAlive", store: LCUtils.appGroupUserDefault) private var keepGuestAlive = true
    @AppStorage("StrataSeamlessSwitching", store: LCUtils.appGroupUserDefault) private var seamlessSwitching = false
    @AppStorage(StrataMemoryOverlay.key, store: LCUtils.appGroupUserDefault) private var memoryOverlay = false

    private struct Entry: Identifiable {
        let id: String
        let title: String
        let symbol: String
        let tint: Color
        let section: String
        let keywords: String
        let destination: () -> AnyView
    }

    private var allApps: [LCAppModel] { sharedModel.apps + sharedModel.hiddenApps }
    // Settings lists must respect the same hidden-app visibility gate as Screen Time.
    private var visibleApps: [LCAppModel] { sharedModel.isHiddenAppUnlocked ? allApps : sharedModel.apps }

    private var entries: [Entry] {
        [
            Entry(id: "jit", title: "JIT", symbol: "bolt.fill", tint: .yellow, section: "Performance", keywords: "jit enabler stikjit debugger script universal localdevvpn wireguard vpn pairing") { AnyView(LiveBoardJITSetup()) },
            Entry(id: "memory", title: "Memory & Signing", symbol: "memorychip", tint: .green, section: "Performance", keywords: "ram memory limit bypass entitlement increased capability apple id") { AnyView(StrataMemorySettings()) },
            Entry(id: "framegen", title: "Frame Generation", symbol: "square.3.layers.3d", tint: .purple, section: "Performance", keywords: "fps frame generation metal 120hz") { AnyView(StrataFrameGenSettings(apps: sharedModel.apps)) },
            Entry(id: "storage", title: "Storage", symbol: "internaldrive", tint: .gray, section: "Performance", keywords: "storage space size cache data") { AnyView(LCStorageManagementView()) },
            Entry(id: "switcher", title: "App Switcher", symbol: "rectangle.stack", tint: .indigo, section: "Interface", keywords: "switcher three finger multitask pinned running cards") { AnyView(StrataSwitcherSettings(apps: visibleApps)) },
            Entry(id: "display", title: "External Display", symbol: "tv.fill", tint: .blue, section: "Interface", keywords: "external display tv monitor hdmi usb-c airplay mirror full screen aspect ratio") { AnyView(StrataExternalDisplaySettings()) },
            Entry(id: "playtime", title: "Screen Time", symbol: "hourglass", tint: .indigo, section: "Apps", keywords: "playtime screen time hours played tracking statistics week") { AnyView(StrataScreenTimeView(apps: sharedModel.isHiddenAppUnlocked ? allApps : sharedModel.apps)) },
            Entry(id: "artwork", title: "Game Artwork", symbol: "photo.stack.fill", tint: .indigo, section: "Interface", keywords: "steamgriddb artwork cover poster background games images api key") { AnyView(StrataArtworkSettings(apps: visibleApps)) },
            Entry(id: "account", title: "Apple Account & Signing", symbol: "person.crop.circle.badge.checkmark", tint: .blue, section: "System", keywords: "apple id sign in certificate signing app ids devices expiry revoke pairing file anisette server") { AnyView(StrataAppleAccountView()) },
            Entry(id: "update", title: "Update Strata", symbol: "arrow.down.app.fill", tint: .blue, section: "System", keywords: "update upgrade new version ipa install strata") { AnyView(StrataUpdateView()) },
            Entry(id: "homeapps", title: "Home Screen Apps", symbol: "plus.app.fill", tint: .green, section: "Apps", keywords: "install ipa native home screen sideload app sign ios") { AnyView(StrataHomeScreenAppsView()) },
            Entry(id: "pairing", title: "Pairing File", symbol: "link.badge.plus", tint: .green, section: "System", keywords: "pairing file jit developer mode pair") { AnyView(StrataPairingView()) },
            Entry(id: "forge", title: "Strata Forge", symbol: "sparkles", tint: .orange, section: "Apps", keywords: "forge ai debugging claude openai gemini deepseek builder logs patch") { AnyView(StrataForgeView()) },
            Entry(id: "addons", title: "Addons", symbol: "puzzlepiece.fill", tint: .purple, section: "Apps", keywords: "addons add-ons store wq files ryp0 file manager cache cleaner install update tools") { AnyView(StrataAddonsView()) },
            Entry(id: "iphone", title: "iPhone Apps", symbol: "iphone", tint: .blue, section: "Apps", keywords: "iphone native ios apps shortcut url add") { AnyView(StrataPhoneAppsView()) },
            Entry(id: "extensions", title: "App Extensions", symbol: "puzzlepiece.extension", tint: .teal, section: "Apps", keywords: "extensions share widgets plugins helper") { AnyView(StrataExtensionsView(apps: sharedModel.apps)) },
            Entry(id: "sources", title: "Sources", symbol: "books.vertical", tint: .orange, section: "Apps", keywords: "sources repositories install altstore") { AnyView(LCSourcesView()) },
            Entry(id: "tweaks", title: "Tweaks", symbol: "wrench.and.screwdriver", tint: .pink, section: "Apps", keywords: "tweaks dylib inject") { AnyView(LCTweaksView()) },
            Entry(id: "runtime", title: "Runtime Manager", symbol: "shippingbox.fill", tint: .brown, section: "System", keywords: "runtime guests files backups restore containers hostjit") { if #available(iOS 16.0, *) { return AnyView(runtimeCenter) } else { return AnyView(Text("Requires iOS 16 or later.")) } },
            Entry(id: "refresh", title: "Refresh", symbol: "arrow.triangle.2.circlepath", tint: .cyan, section: "System", keywords: "refresh automatic expiry certificate vpn wireguard shortcut automation") { AnyView(StrataAutoRefreshSettings()) },
            Entry(id: "identity", title: "Signing Identity", symbol: "signature", tint: .mint, section: "System", keywords: "signing identity certificate localsigner keychain") { if #available(iOS 16.0, *) { return AnyView(StrataIdentitySettings()) } else { return AnyView(Text("Requires iOS 16 or later.")) } },
            Entry(id: "advanced", title: "Advanced (LiveContainer)", symbol: "gearshape.2", tint: .gray, section: "System", keywords: "advanced livecontainer settings multitask jit enabler data management") { AnyView(LCSettingsView()) },
            Entry(id: "about", title: "About Strata", symbol: "info.circle", tint: .blue, section: "About", keywords: "about version credits github") { AnyView(StrataAboutView()) },
        ]
    }

    @available(iOS 16.0, *)
    private var runtimeCenter: some View {
        StrataRuntimeCenter(apps: allApps, launch: { app in Task { do {
            if app.uiIsLocked && !sharedModel.isHiddenAppUnlocked { guard try await LCUtils.authenticateUser() else { return } }
            try await app.runApp()
        } catch { errorInfo = error.localizedDescription } } }, manage: { _ in openManagement() })
    }

    private var quickTiles: [Entry] { ["jit", "memory", "storage", "refresh", "framegen", "switcher", "addons", "runtime"].compactMap { id in entries.first { $0.id == id } } }
    private var searchText: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var matches: [Entry] {
        let text = searchText
        guard !text.isEmpty else { return entries }
        return entries.filter { $0.title.localizedCaseInsensitiveContains(text) || $0.keywords.localizedCaseInsensitiveContains(text) || $0.section.localizedCaseInsensitiveContains(text) }
    }

    @State private var path: [String] = []

    var body: some View {
        Group {
            if #available(iOS 16.0, *) {
                // Value-based navigation: every row pushes its own destination reliably
                // (NavigationView links in a long List could highlight without opening).
                NavigationStack(path: $path) {
                    content.navigationDestination(for: String.self) { id in destination(id) }
                }
            } else {
                NavigationView { content }.navigationViewStyle(.stack)
            }
        }.environment(\.strataSettingsGlassEnabled, true)
    }

    private var content: some View {
        GeometryReader { geometry in list.modifier(StrataReadableWidth(width: geometry.size.width)) }
    }
    private var list: some View {
        List {
            Section {
                if #available(iOS 16.0, *) {
                    Button { open("account") } label: {
                        accountHero
                    }.buttonStyle(.plain).accessibilityIdentifier("settings.account")
                } else {
                    NavigationLink { destination("account") } label: { accountHero }
                        .buttonStyle(.plain).accessibilityIdentifier("settings.account")
                }
            }
            .listRowInsets(EdgeInsets(top: 5, leading: 0, bottom: 5, trailing: 0))
            .listRowBackground(Color.clear).listRowSeparator(.hidden)
            Section {
                HStack(spacing: 12) {
                    Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                    TextField("Search settings", text: $query).autocapitalization(.none).disableAutocorrection(true).submitLabel(.search).accessibilityIdentifier("settings.search")
                    if !query.isEmpty {
                        Button { query = "" } label: {
                            Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                                .frame(width: 44, height: 44).contentShape(Rectangle())
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Clear search")
                        .accessibilityIdentifier("settings.search.clear")
                    }
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
                .strataSettingsGlassSurface(radius: 18)
            }
            .listRowInsets(EdgeInsets()).listRowBackground(Color.clear).listRowSeparator(.hidden)
            Section { link("update") }.strataSettingsGlassRows()
            if searchText.isEmpty { mainSections } else {
                Section {
                    ForEach(matches) { entry in link(entry.id) }
                    if matches.isEmpty { Text("No settings match “\(query)”.").foregroundStyle(.secondary) }
                } header: { StrataSettingsSectionTitle("Results", symbol: "magnifyingglass") }
                .strataSettingsGlassRows()
            }
        }
        .listStyle(.insetGrouped)
        .strataSettingsGlassPage()
        .navigationTitle("Settings")
        .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { close() }.accessibilityIdentifier("settings.done") } }
        .alert("Launch", isPresented: Binding(get: { errorInfo != nil }, set: { if !$0 { errorInfo = nil } })) { Button("OK") { errorInfo = nil } } message: { Text(errorInfo ?? "") }
    }

    private var accountHero: some View {
        HStack(alignment: .center, spacing: 12) {
            StrataAccountCard()
            Spacer(minLength: 0)
            Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(.secondary)
                .accessibilityHidden(true)
        }
        .padding(16)
        .frame(maxWidth: .infinity, minHeight: 96, alignment: .leading)
        .contentShape(RoundedRectangle(cornerRadius: 26, style: .continuous))
        .strataSettingsGlassSurface(radius: 26, interactive: true)
    }

    @ViewBuilder private var mainSections: some View {
        Section {
            Group {
                if #available(iOS 26.0, *), !reduceMotion {
                    // One native container renders all eight glass tiles together.
                    // Spacing below the grid gap keeps the resting shapes distinct.
                    GlassEffectContainer(spacing: 6) { quickGrid }
                } else {
                    quickGrid
                }
            }
            .listRowInsets(EdgeInsets()).listRowBackground(Color.clear).listRowSeparator(.hidden)
        } header: { StrataSettingsSectionTitle("Quick Settings", symbol: "slider.horizontal.3") }
        Section {
            actionRow("Choose Interface", symbol: "square.grid.3x3.fill", tint: .indigo, id: "settings.interface") { close(); openInterface() }
            Toggle(isOn: Binding(get: { universalCategories }, set: { LiveBoardSharedCategories.setEnabled($0); universalCategories = $0 })) { row("Same categories everywhere", symbol: "tag.fill", tint: .orange) }
            Toggle(isOn: $sounds) { row("Navigation sounds", symbol: "speaker.wave.2.fill", tint: .pink) }
            link("switcher"); link("artwork"); link("display")
        } header: { StrataSettingsSectionTitle("Interface", symbol: "square.grid.2x2") }
        .strataSettingsGlassRows()
        Section {
            actionRow("Manage Apps", symbol: "square.stack.3d.up", tint: .blue, id: "settings.manage") { openManagement() }
            link("addons"); link("forge"); link("homeapps"); link("iphone"); link("extensions"); link("sources"); link("tweaks"); link("playtime")
        } header: { StrataSettingsSectionTitle("Apps", symbol: "app.badge") }
        .strataSettingsGlassRows()
        Section {
            Toggle(isOn: $seamlessSwitching) { row("Seamless app switching", symbol: "rectangle.stack.fill", tint: .indigo) }
        } header: { StrataSettingsSectionTitle("Multitasking", symbol: "rectangle.stack") } footer: { Text("Each app runs in its own process, full screen. Switching returns to it where you left it instead of restarting it. Turn off for apps that misbehave; HostJIT, Classic Mode and Request Game Mode always run inside Strata.") }
        .strataSettingsGlassRows()
        Section {
            Toggle(isOn: $keepGuestAlive) { row("Keep running app alive", symbol: "moon.zzz.fill", tint: .teal) }
            Toggle(isOn: $resumeAfterSystemClose) { row("Reopen app after iOS closes it", symbol: "arrow.uturn.backward.circle.fill", tint: .green) }
        } header: { StrataSettingsSectionTitle("Background", symbol: "moon") } footer: { Text("Keep alive plays silent audio while you're in another app so the game isn't suspended. Music and video apps keep their own audio, so their Lock Screen and Dynamic Island controls stay. Uses more battery.") }
        .strataSettingsGlassRows()
        Section {
            link("jit"); link("memory")
            Toggle(isOn: Binding(get: { memoryOverlay }, set: { memoryOverlay = $0; StrataMemoryOverlay.shared.apply() })) { row("Memory overlay", symbol: "gauge.with.needle", tint: .green) }
            link("framegen"); link("storage")
        } header: { StrataSettingsSectionTitle("Performance", symbol: "speedometer") } footer: { Text("The overlay shows memory used and the limit for Strata, each app and each helper (RAM donor) process, with peaks.") }
        .strataSettingsGlassRows()
        Section {
            link("pairing"); link("runtime"); link("refresh"); link("identity"); link("advanced")
            actionRow("Run Setup Again", symbol: "sparkles", tint: .pink, id: "settings.welcome") { close(); NotificationCenter.default.post(name: .strataOpenWelcome, object: nil) }
        } header: { StrataSettingsSectionTitle("System", symbol: "gearshape") }
        .strataSettingsGlassRows()
        Section {
            link("about")
            valueRow("Version", StrataVersion.full)
            valueRow("Runtime", "LiveContainer nightly 9d6ea09")
        } header: { StrataSettingsSectionTitle("About", symbol: "info.circle") }
        .strataSettingsGlassRows()
    }

    private var quickGrid: some View {
        LazyVGrid(columns: dynamicTypeSize.isAccessibilitySize
                  ? [GridItem(.flexible())]
                  : [GridItem(.adaptive(minimum: 140, maximum: 260), spacing: 12)], spacing: 12) {
            ForEach(quickTiles) { entry in tile(entry) }
        }
    }

    @ViewBuilder private func destination(_ id: String) -> some View {
        if let entry = entries.first(where: { $0.id == id }) { entry.destination().navigationTitle(entry.title) }
    }
    private func open(_ id: String) { path.append(id) }

    private func openManagement() {
        close()
        NotificationCenter.default.post(name: .strataOpenAppManagement, object: nil)
    }
    @ViewBuilder private func link(_ id: String) -> some View {
        if let entry = entries.first(where: { $0.id == id }) {
            if #available(iOS 16.0, *) {
                actionRow(entry.title, symbol: entry.symbol, tint: entry.tint, id: "settings.row." + id, chevron: true) { open(id) }
            } else {
                NavigationLink { destination(entry.id) } label: { row(entry.title, symbol: entry.symbol, tint: entry.tint) }
                    .accessibilityIdentifier("settings.row." + id)
            }
        }
    }
    /// A full-width row that looks like a settings cell (no blue link text).
    private func actionRow(_ title: String, symbol: String, tint: Color, id: String, chevron: Bool = true, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                row(title, symbol: symbol, tint: tint)
                Spacer(minLength: 8)
                if chevron { Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(.tertiary) }
            }.strataActionTarget()
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier(id)
    }
    private func valueRow(_ title: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) { Text(title); Spacer(minLength: 12); Text(value).foregroundStyle(.secondary).multilineTextAlignment(.trailing) }.frame(minHeight: 44)
    }
    private func row(_ title: String, symbol: String, tint: Color) -> some View {
        HStack(spacing: 12) {
            Image(systemName: symbol).font(.system(size: 15, weight: .semibold)).foregroundStyle(.white)
                .frame(width: 32, height: 32)
                .background(LinearGradient(colors: [tint.opacity(0.85), tint], startPoint: .topLeading, endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay { RoundedRectangle(cornerRadius: 10).strokeBorder(.white.opacity(0.22), lineWidth: 0.6).allowsHitTesting(false) }
                .accessibilityHidden(true)
            Text(title).foregroundStyle(.primary).fixedSize(horizontal: false, vertical: true)
        }
        .frame(minHeight: 44)
    }

    @ViewBuilder private func tile(_ entry: Entry) -> some View {
        if #available(iOS 16.0, *) {
            Button { open(entry.id) } label: { tileLabel(entry) }
                .buttonStyle(.plain)
                .accessibilityIdentifier("settings.tile." + entry.id)
        } else {
            NavigationLink { destination(entry.id) } label: { tileLabel(entry) }
                .buttonStyle(.plain)
                .accessibilityIdentifier("settings.tile." + entry.id)
        }
    }

    private func tileLabel(_ entry: Entry) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Image(systemName: entry.symbol).font(.system(size: 19, weight: .semibold)).foregroundStyle(.white)
                    .frame(width: 38, height: 38)
                    .background(LinearGradient(colors: [entry.tint.opacity(0.82), entry.tint], startPoint: .topLeading, endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: 13, style: .continuous))
                    .accessibilityHidden(true)
                Spacer(minLength: 2)
                Image(systemName: "arrow.up.right").font(.caption2.weight(.semibold)).foregroundStyle(.secondary).accessibilityHidden(true)
            }
            Text(entry.title).font(.subheadline.weight(.semibold)).foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, minHeight: 90, alignment: .topLeading)
        .padding(14)
        .contentShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
        .strataSettingsGlassSurface(radius: 22, interactive: true)
    }
}

/// The top of Settings: who is signed in and how long Strata's signature lasts, like the account row in iOS Settings.
/// Reads only what is saved on this iPhone, so opening Settings never contacts Apple.
private struct StrataAccountCard: View {
    @ObservedObject private var account = StrataAppleAccount.shared
    @ObservedObject private var refresh = StrataAutoRefresh.shared
    @State private var savedName: String?
    private var name: String? {
        if account.signedIn, !account.teamName.isEmpty { return account.teamName }
        return savedName.map { $0.isEmpty ? "Apple Account" : $0 }
    }
    private var signing: (text: String, warn: Bool) {
        guard let expires = refresh.installedExpiry else { return ("Strata's signature couldn't be read", true) }
        let left = expires.timeIntervalSinceNow
        if left <= 0 { return ("Strata's signature has expired", true) }
        return ("Signed until " + expires.formatted(date: .abbreviated, time: .shortened), left < 86_400)
    }
    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: name == nil ? "person.crop.circle.badge.plus" : "person.crop.circle.fill")
                .font(.system(size: 34, weight: .medium))
                .symbolRenderingMode(.hierarchical).foregroundStyle(.primary)
                .frame(width: 58, height: 58)
                .background(Color.blue.opacity(0.18), in: RoundedRectangle(cornerRadius: 19, style: .continuous))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                Text("APPLE ACCOUNT").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                Text(name ?? "Sign in to Strata").font(.title3.weight(.semibold)).foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                Text(name == nil ? "Use your Apple ID to sign apps, refresh and update" : "Apple Account & Signing")
                    .font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Label(signing.text, systemImage: signing.warn ? "exclamationmark.circle" : "checkmark.shield")
                    .font(.footnote.weight(.medium)).foregroundStyle(signing.warn ? Color.orange : Color.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Text("Strata " + StrataVersion.display + (StrataVersion.channel.map { " · " + $0 } ?? "")).font(.caption).foregroundStyle(.secondary)
                    .accessibilityIdentifier("settings.version")
            }
        }
        .onAppear { reload() }
        .onChange(of: account.signedIn) { _ in reload() }
    }
    private func reload() { savedName = StrataSavedSession.load()?.name; refresh.reloadStatus() }
}

/// Gear icon of the built-in Settings app tile.
enum StrataSettingsIcon {
    static let uiImage: UIImage = {
        let size = CGSize(width: 180, height: 180)
        let format = UIGraphicsImageRendererFormat(); format.scale = 1
        return UIGraphicsImageRenderer(size: size, format: format).image { context in
            let colors = [UIColor(white: 0.58, alpha: 1).cgColor, UIColor(white: 0.36, alpha: 1).cgColor] as CFArray
            if let gradient = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: colors, locations: [0, 1]) {
                context.cgContext.drawLinearGradient(gradient, start: .zero, end: CGPoint(x: 0, y: size.height), options: [])
            }
            let config = UIImage.SymbolConfiguration(pointSize: 112, weight: .regular)
            if let gear = UIImage(systemName: "gearshape.fill", withConfiguration: config)?.withTintColor(UIColor(white: 0.93, alpha: 1), renderingMode: .alwaysOriginal) {
                gear.draw(in: CGRect(x: (size.width - gear.size.width) / 2, y: (size.height - gear.size.height) / 2, width: gear.size.width, height: gear.size.height))
            }
        }
    }()
    static var image: Image { Image(uiImage: uiImage) }
}

/// Settings as an app in every interface. It reuses the iPhone-app entry type, which already skips
/// guest-only launch options (JIT, Game Mode, Multitask); launching it opens the Settings app.
final class StrataSettingsAppInfo: StrataPhoneAppInfo {
    override func iconIsDarkIcon(_ isDarkIcon: Bool) -> UIImage! { StrataSettingsIcon.uiImage }
}

@MainActor enum StrataBuiltInSettings {
    static let entryID = UUID(uuidString: "5E771465-5E77-4465-8000-5E7714655E77")!
    static let model: LCAppModel? = {
        let folder = LCPath.docPath.appendingPathComponent("Strata3/LauncherEntries/settings", isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let info: [String: Any] = ["CFBundleIdentifier": "com.strata.builtin.settings", "CFBundleDisplayName": "Settings", "CFBundleName": "Settings", "CFBundleShortVersionString": StrataVersion.marketing, "CFBundleExecutable": "Settings"]
            try PropertyListSerialization.data(fromPropertyList: info, format: .binary, options: 0).write(to: folder.appendingPathComponent("Info.plist"), options: .atomic)
            let entry = StrataPhoneAppEntry(id: entryID, name: "Settings", target: "", shortcut: false)
            return LCAppModel(appInfo: StrataSettingsAppInfo(entry: entry, path: folder.path))
        } catch { return nil }
    }()
}

/// Keeps long lists readable on iPad instead of stretching rows across the whole screen.
struct StrataReadableWidth: ViewModifier {
    let width: CGFloat
    @ViewBuilder func body(content: Content) -> some View {
        if #available(iOS 17.0, *), width > 820 { content.contentMargins(.horizontal, (width - 760) / 2, for: .scrollContent) } else { content }
    }
}
