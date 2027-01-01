import AppKit
import Darwin
import SwiftUI

struct VaultPresenceInfo: Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case detectedPaths(count: Int)
        case installedApplication
        case customPathUnavailable
        case preGuarded
    }

    let kind: Kind

    var isPrimarySection: Bool {
        switch kind {
        case .detectedPaths, .installedApplication, .customPathUnavailable:
            return true
        case .preGuarded:
            return false
        }
    }

    var existingPathCount: Int {
        if case .detectedPaths(let count) = kind {
            return count
        }
        return 0
    }

    private static let nonBlockingExcludedPrefixes = ["/Network/", "/net/"]
    private static let externalVolumePrefix = "/Volumes/"
    private static let maxSymlinkHops = 8

    private static func isExcludedPath(_ candidate: String, allowExternalVolumes: Bool) -> Bool {
        if nonBlockingExcludedPrefixes.contains(where: { candidate.hasPrefix($0) })
            || candidate == "/Network"
            || candidate == "/net" {
            return true
        }
        if !allowExternalVolumes && (candidate == "/Volumes" || candidate.hasPrefix(externalVolumePrefix)) {
            return true
        }
        return false
    }

    /// Checks path existence via bounded user-space `lstat` + `readlink` traversal without following automounts
    /// (`/Network/`, `/net/`), infinite symlink loops, or hanging `@MainActor` on external volumes (`CWE-59`, `CWE-400`).
    static func pathExistsSafely(_ rawPath: String, allowExternalVolumes: Bool) -> Bool {
        guard !rawPath.isEmpty, !rawPath.contains("\0") else { return false }
        var currentPath = rawPath
        for _ in 0..<maxSymlinkHops {
            if isExcludedPath(currentPath, allowExternalVolumes: allowExternalVolumes) {
                return false
            }
            var st = stat()
            guard Darwin.lstat(currentPath, &st) == 0 else { return false }
            guard (st.st_mode & S_IFMT) == S_IFLNK else {
                return true
            }
            var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
            let n = Darwin.readlink(currentPath, &buf, buf.count)
            guard n > 0, n < buf.count else { return false }
            let bytes = buf.prefix(n).map { UInt8(bitPattern: $0) }
            guard let target = String(bytes: bytes, encoding: .utf8),
                  !target.isEmpty,
                  !target.contains("\0") else {
                return false
            }
            if target.hasPrefix("/") {
                currentPath = (target as NSString).standardizingPath
            } else {
                let parent = (currentPath as NSString).deletingLastPathComponent
                currentPath = ((parent as NSString).appendingPathComponent(target) as NSString).standardizingPath
            }
        }
        return false
    }

    static func expandBundlePath(_ raw: String, homeDirectory: String, systemApplicationsRoot: String) -> String {
        if raw == "~" {
            return homeDirectory
        }
        if raw.hasPrefix("~/") {
            return homeDirectory + String(raw.dropFirst(1))
        }
        if systemApplicationsRoot != "/Applications", raw.hasPrefix("/Applications/") {
            let suffix = String(raw.dropFirst("/Applications".count))
            return systemApplicationsRoot + suffix
        }
        return raw
    }

    static func evaluate(
        for vault: ProtectedVault,
        homeDirectory: String,
        systemApplicationsRoot: String = "/Applications",
        allowExternalVolumes: Bool = true
    ) -> VaultPresenceInfo {
        let existingCount = vault.resolvedPaths(homeDirectory: homeDirectory).reduce(into: 0) { acc, path in
            if pathExistsSafely(path, allowExternalVolumes: allowExternalVolumes) {
                acc += 1
            }
        }
        if existingCount > 0 {
            return VaultPresenceInfo(kind: .detectedPaths(count: existingCount))
        }
        if vault.category == .custom {
            return VaultPresenceInfo(kind: .customPathUnavailable)
        }
        if vault.id == "pm.thieftblock" {
            return VaultPresenceInfo(kind: .installedApplication)
        }

        // Preinstalled macOS system apps (`/System/Applications/*.app`, `Safari.app`) exist on every Mac even when
        // unused; only treat non-preinstalled user/third-party `.app` bundles as active installation signals when no
        // data store exists yet on disk.
        let isPreinstalledAppleVendor = (vault.vendor == "Apple Inc." || vault.vendor == "Apple System Vault")
        if !isPreinstalledAppleVendor {
            let hasThirdPartyApp = vault.appBundlePaths.contains { rawBundle in
                guard !rawBundle.hasPrefix("/System/") else { return false }
                let expanded = expandBundlePath(
                    rawBundle,
                    homeDirectory: homeDirectory,
                    systemApplicationsRoot: systemApplicationsRoot
                )
                return pathExistsSafely(expanded, allowExternalVolumes: allowExternalVolumes)
            }
            if hasThirdPartyApp {
                return VaultPresenceInfo(kind: .installedApplication)
            }
        }

        return VaultPresenceInfo(kind: .preGuarded)
    }

}

struct VaultScanTarget: Equatable, Sendable {
    let id: String
    let category: VaultCategory
    let vendor: String
    let monitoredPaths: [String]
    let appBundlePaths: [String]

    init(_ vault: ProtectedVault) {
        self.id = vault.id
        self.category = vault.category
        self.vendor = vault.vendor
        self.monitoredPaths = vault.monitoredPaths
        self.appBundlePaths = vault.appBundlePaths
    }
}

struct VaultScanRequest: Equatable, Sendable {
    let home: String
    let targets: [VaultScanTarget]
    let canary: Bool
    let generation: UInt64
}

// Serialize scans so repeated refreshes cannot accumulate blocked filesystem workers.
actor VaultPresenceScanner {
    static let shared = VaultPresenceScanner()

    func scan(_ vaults: [ProtectedVault], home: String) throws -> [String: VaultPresenceInfo] {
        var result: [String: VaultPresenceInfo] = [:]
        result.reserveCapacity(vaults.count)
        for vault in vaults where vault.category != .agentWorkspace {
            try Task.checkCancellation()
            result[vault.id] = VaultPresenceInfo.evaluate(for: vault, homeDirectory: home)
        }
        try Task.checkCancellation()
        return result
    }
}

public struct VaultsView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @AppStorage("tb.vaults.preGuardedExpanded") private var isPreGuardedExpanded = false
    @State private var searchText = ""
    @State private var presenceByVaultID: [String: VaultPresenceInfo]
    @State private var presenceScanGeneration: UInt64 = 0
    @State private var showingCustomVaultSheet = false
    @State private var editingCustomVaultID: String?
    @State private var customName = ""
    @State private var customPath = ""
    @State private var customOwners = ""
    @State private var customOwnerApps: [String] = []
    @State private var customAllowMetadataIndexing = false
    @State private var customVaultError: String?

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
        self._presenceByVaultID = State(initialValue: [:])
    }

    init(coordinator: ProtectionCoordinator, initialPresence: [String: VaultPresenceInfo]) {
        self.coordinator = coordinator
        self._presenceByVaultID = State(initialValue: initialPresence)
    }

    private var displayCategories: [VaultCategory] {
        VaultCategory.allCases.filter { $0 != .agentWorkspace }
    }

    private var nonWorkspaceVaults: [ProtectedVault] {
        coordinator.vaults.filter { $0.category != .agentWorkspace }
    }

    static func makeScanRequest(
        home: String,
        vaults: [ProtectedVault],
        canary: Bool,
        generation: UInt64
    ) -> VaultScanRequest {
        VaultScanRequest(
            home: home,
            targets: vaults.filter { $0.category != .agentWorkspace }.map(VaultScanTarget.init),
            canary: canary,
            generation: generation
        )
    }

    private var scanRequest: VaultScanRequest {
        Self.makeScanRequest(
            home: coordinator.homeDirectory,
            vaults: nonWorkspaceVaults,
            canary: coordinator.isCanaryDeployed,
            generation: presenceScanGeneration
        )
    }

    static func fallbackPresence(for vault: ProtectedVault) -> VaultPresenceInfo {
        if vault.category == .custom {
            return VaultPresenceInfo(kind: .customPathUnavailable)
        }
        if vault.id == "pm.thieftblock" {
            return VaultPresenceInfo(kind: .installedApplication)
        }
        return VaultPresenceInfo(kind: .preGuarded)
    }

    private func presence(for vault: ProtectedVault) -> VaultPresenceInfo {
        presenceByVaultID[vault.id] ?? Self.fallbackPresence(for: vault)
    }

    static func matchesSearchQuery(_ vault: ProtectedVault, normalizedQuery: String, lang: ResolvedLanguage) -> Bool {
        guard !normalizedQuery.isEmpty else { return true }
        return vault.name.lowercased().contains(normalizedQuery)
            || L10n.localizedVaultName(id: vault.id, fallbackName: vault.name, lang: lang).lowercased().contains(normalizedQuery)
            || vault.vendor.lowercased().contains(normalizedQuery)
            || L10n.localizedVaultVendor(vault.vendor, lang: lang).lowercased().contains(normalizedQuery)
            || vault.category.rawValue.lowercased().contains(normalizedQuery)
            || vault.category.localizedTitle(lang: lang).lowercased().contains(normalizedQuery)
            || vault.monitoredPaths.contains(where: { $0.lowercased().contains(normalizedQuery) })
    }

    static func formatSummarySubtitle(
        detectedTotal: Int,
        detectedProtected: Int,
        preGuardedTotal: Int,
        preGuardedProtected: Int,
        globalMode: VaultProtectionMode,
        lang: ResolvedLanguage
    ) -> String {
        if globalMode == .disabled {
            return L10n.tr(
                "Detected on this Mac: \(detectedTotal) (protection paused) · Pre-guarded: \(preGuardedTotal)",
                "Wykryte na tym Macu: \(detectedTotal) (ochrona wstrzymana) · Prewencyjnie: \(preGuardedTotal)",
                lang: lang
            )
        }
        let detectedPart: String = {
            if detectedTotal == 0 {
                return L10n.tr("Detected on this Mac: 0", "Wykryte na tym Macu: 0", lang: lang)
            }
            if detectedProtected == detectedTotal {
                return L10n.tr(
                    "Detected & protected on this Mac: \(detectedTotal)",
                    "Wykryte i chronione na tym Macu: \(detectedTotal)",
                    lang: lang
                )
            }
            let offCount = max(0, detectedTotal - detectedProtected)
            return L10n.tr(
                "Detected on this Mac: \(detectedTotal) (\(detectedProtected) protected, \(offCount) off)",
                "Wykryte na tym Macu: \(detectedTotal) (chronione: \(detectedProtected), wył.: \(offCount))",
                lang: lang
            )
        }()

        let preGuardedPart: String = {
            if preGuardedProtected == preGuardedTotal || preGuardedTotal == 0 {
                return L10n.tr(
                    "Pre-guarded: \(preGuardedTotal)",
                    "Prewencyjnie: \(preGuardedTotal)",
                    lang: lang
                )
            }
            return L10n.tr(
                "Pre-guarded: \(preGuardedProtected)/\(preGuardedTotal) active",
                "Prewencyjnie: \(preGuardedProtected)/\(preGuardedTotal) aktywne",
                lang: lang
            )
        }()

        return "\(detectedPart) · \(preGuardedPart)"
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        let alert = coordinator.latestVaultAlert
        let trimmedQuery = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedQuery = trimmedQuery.lowercased()
        let isSearching = !normalizedQuery.isEmpty

        let allVaults = nonWorkspaceVaults
        let request = Self.makeScanRequest(
            home: coordinator.homeDirectory,
            vaults: allVaults,
            canary: coordinator.isCanaryDeployed,
            generation: presenceScanGeneration
        )
        let loading = presenceByVaultID.isEmpty && !allVaults.isEmpty
        let allDetected = allVaults.filter { presence(for: $0).isPrimarySection }
        let allPreGuarded = allVaults.filter { !presence(for: $0).isPrimarySection }

        let detectedProtectedCount = allDetected.filter {
            PolicyEngine.resolveEffectiveMode(globalMode: coordinator.globalMode, vaultMode: $0.mode) != .disabled
        }.count
        let preGuardedProtectedCount = allPreGuarded.filter {
            PolicyEngine.resolveEffectiveMode(globalMode: coordinator.globalMode, vaultMode: $0.mode) != .disabled
        }.count

        let filteredDetected = isSearching
            ? allDetected.filter { Self.matchesSearchQuery($0, normalizedQuery: normalizedQuery, lang: lang) }
            : allDetected
        let filteredPreGuarded = isSearching
            ? allPreGuarded.filter { Self.matchesSearchQuery($0, normalizedQuery: normalizedQuery, lang: lang) }
            : allPreGuarded

        let subtitle = Self.formatSummarySubtitle(
            detectedTotal: allDetected.count,
            detectedProtected: detectedProtectedCount,
            preGuardedTotal: allPreGuarded.count,
            preGuardedProtected: preGuardedProtectedCount,
            globalMode: coordinator.globalMode,
            lang: lang
        )

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(ControlCenterTab.vaults.localizedTitle(lang: lang))
                        .font(.title.bold())
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text(loading ? L10n.tr("Checking vaults…", "Sprawdzanie sejfów…", lang: lang) : subtitle)
                        .font(.callout)
                        .foregroundStyle(coordinator.globalMode == .disabled ? TBTheme.warning : TBTheme.textSecondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.88)
                }

                Spacer(minLength: 10)

                Button {
                    presenceScanGeneration &+= 1
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .help(L10n.tr("Rescan detected vault paths on disk", "Odśwież wykryte ścieżki sejfów na dysku", lang: lang))
                .accessibilityLabel(L10n.tr("Rescan vault paths", "Odśwież ścieżki sejfów", lang: lang))

                Button {
                    openAddCustomVaultSheet()
                } label: {
                    Label(L10n.tr("Add Vault", "Dodaj sejf", lang: lang), systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)

                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 12))
                        .foregroundStyle(TBTheme.textMuted)
                    TextField(L10n.tr("Search vaults…", "Szukaj sejfów…", lang: lang), text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(TBTheme.textPrimary)
                    if !searchText.isEmpty {
                        Button {
                            searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(TBTheme.textMuted)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(L10n.tr("Clear search", "Wyczyść wyszukiwanie", lang: lang))
                    }
                }
                .padding(.horizontal, 11)
                .frame(width: 230, height: 34)
                .background(TBTheme.panel, in: RoundedRectangle(cornerRadius: 9))
                .overlay(
                    RoundedRectangle(cornerRadius: 9)
                        .strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                )
            }
            .padding(.horizontal, 24)
            .padding(.top, 24)
            .padding(.bottom, 16)

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if loading {
                        ProgressView().frame(maxWidth: .infinity)
                    } else if isSearching && filteredDetected.isEmpty && filteredPreGuarded.isEmpty {
                        emptySearchCard(query: trimmedQuery, lang: lang)
                    } else {
                        detectedSectionCard(
                            vaults: filteredDetected,
                            alert: alert,
                            isSearching: isSearching,
                            searchQuery: trimmedQuery,
                            lang: lang
                        )

                        if !filteredPreGuarded.isEmpty {
                            preGuardedSectionCard(
                                vaults: filteredPreGuarded,
                                alert: alert,
                                isSearching: isSearching,
                                lang: lang
                            )
                        }
                    }
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 24)
            }
        }
        .task(id: request, priority: .utility) {
            let snapshotVaults = coordinator.vaults.filter { $0.category != .agentWorkspace }
            guard let computed = try? await VaultPresenceScanner.shared.scan(snapshotVaults, home: request.home),
                  !Task.isCancelled, request == scanRequest else { return }
            presenceByVaultID = computed
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            presenceScanGeneration &+= 1
        }
        .sheet(isPresented: $showingCustomVaultSheet, onDismiss: {
            resetCustomVaultForm()
        }) {
            customVaultSheet
        }
    }

    // MARK: - Section Cards

    private func detectedSectionCard(
        vaults: [ProtectedVault],
        alert: AccessEvent?,
        isSearching: Bool,
        searchQuery: String,
        lang: ResolvedLanguage
    ) -> some View {
        let activeCount = vaults.filter {
            PolicyEngine.resolveEffectiveMode(globalMode: coordinator.globalMode, vaultMode: $0.mode) != .disabled
        }.count
        let headerTint: Color = {
            guard !vaults.isEmpty else { return TBTheme.textMuted }
            if activeCount == 0 { return TBTheme.textMuted }
            return activeCount == vaults.count ? TBTheme.good : TBTheme.warning
        }()
        let badgeText: String = {
            if vaults.isEmpty {
                return "0"
            }
            if activeCount == vaults.count {
                return L10n.tr("\(activeCount) protected", "Chronione: \(activeCount)", lang: lang)
            }
            return L10n.tr("\(activeCount)/\(vaults.count) protected", "Chronione: \(activeCount)/\(vaults.count)", lang: lang)
        }()
        let lastVaultID = vaults.last?.id

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: activeCount > 0 ? "checkmark.shield.fill" : "shield.slash")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(headerTint)
                    .padding(.top, 2)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(L10n.tr("Detected on This Mac", "Wykryte na tym Macu", lang: lang))
                            .font(.headline)
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(1)

                        Text(badgeText)
                            .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                            .foregroundStyle(headerTint)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(headerTint.opacity(0.13), in: Capsule())
                    }

                    Text(
                        L10n.tr(
                            "Installed applications, local secret stores, and custom vaults present on this system.",
                            "Zainstalowane aplikacje, lokalne magazyny sekretów oraz własne sejfy obecne w tym systemie.",
                            lang: lang
                        )
                    )
                    .font(.caption)
                    .foregroundStyle(TBTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 0)
            }

            if vaults.isEmpty {
                Divider().overlay(TBTheme.hairline)
                let cleanQuery = String(L10n.sanitizeDisplayText(searchQuery).prefix(48))
                Text(
                    isSearching
                        ? L10n.tr(
                            "No detected vaults on this Mac match “\(cleanQuery)”. Matching pre-guarded vaults are shown below.",
                            "Brak wykrytych na tym Macu sejfów pasujących do „\(cleanQuery)”. Poniżej widoczne są pasujące pozycje prewencyjne.",
                            lang: lang
                        )
                        : L10n.tr(
                            "No local secret stores detected yet. Add a custom vault or enable decoy credentials.",
                            "Nie wykryto jeszcze lokalnych magazynów sekretów. Dodaj własny sejf lub włącz plik przynęty.",
                            lang: lang
                        )
                )
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundStyle(TBTheme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 4)
            } else {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(displayCategories) { category in
                        let items = vaults.filter { $0.category == category }
                        if !items.isEmpty {
                            groupHeader(
                                title: category.localizedTitle(lang: lang),
                                symbol: category.symbolName,
                                count: items.count,
                                muted: false
                            )
                            ForEach(items) { vault in
                                vaultRow(
                                    vault,
                                    presenceInfo: presence(for: vault),
                                    alert: alert?.vaultID == vault.id ? alert : nil,
                                    isPreGuardedSection: false,
                                    showsBottomDivider: vault.id != lastVaultID
                                )
                            }
                        }
                    }
                }
            }
        }
        .padding(.horizontal, 22)
        .padding(.vertical, 16)
        .tbGlassCard(cornerRadius: 14)
    }

    private func preGuardedSectionCard(
        vaults: [ProtectedVault],
        alert: AccessEvent?,
        isSearching: Bool,
        lang: ResolvedLanguage
    ) -> some View {
        let hasAlertInPreGuarded = alert.map { a in vaults.contains(where: { $0.id == a.vaultID }) } ?? false
        let forceExpanded = isSearching || hasAlertInPreGuarded
        let expanded = forceExpanded || isPreGuardedExpanded
        let activeCount = vaults.filter {
            PolicyEngine.resolveEffectiveMode(globalMode: coordinator.globalMode, vaultMode: $0.mode) != .disabled
        }.count
        let summaryBadge: String = {
            if coordinator.globalMode == .disabled || activeCount == 0 {
                return L10n.tr("\(vaults.count) paused", "Wstrzymane: \(vaults.count)", lang: lang)
            }
            if activeCount == vaults.count {
                return L10n.tr("\(activeCount) armed", "Aktywne: \(activeCount)", lang: lang)
            }
            return L10n.tr("\(activeCount)/\(vaults.count) armed", "Aktywne: \(activeCount)/\(vaults.count)", lang: lang)
        }()
        let lastVaultID = vaults.last?.id
        let categoryBreakdown: [(category: VaultCategory, count: Int)] = displayCategories.compactMap { cat in
            let c = vaults.filter { $0.category == cat }.count
            return c > 0 ? (cat, c) : nil
        }

        return VStack(alignment: .leading, spacing: 12) {
            Button {
                guard !forceExpanded else { return }
                isPreGuardedExpanded.toggle()
            } label: {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "shield.lefthalf.filled")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(hasAlertInPreGuarded ? TBTheme.warning : TBTheme.textMuted)
                        .padding(.top, 2)

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 8) {
                            Text(
                                L10n.tr(
                                    "Pre-guarded for Future Installs",
                                    "Ochrona prewencyjna (niewykryte na dysku)",
                                    lang: lang
                                )
                            )
                            .font(.headline)
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(1)

                            Text(summaryBadge)
                                .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2)
                                .background(Color.secondary.opacity(0.10), in: Capsule())

                            if hasAlertInPreGuarded {
                                Label(L10n.tr("Recent alert", "Nowy alert", lang: lang), systemImage: "exclamationmark.triangle.fill")
                                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                                    .foregroundStyle(TBTheme.warning)
                                    .lineLimit(1)
                                    .fixedSize(horizontal: true, vertical: false)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(TBTheme.warning.opacity(0.14), in: Capsule())
                            }
                        }

                        Text(
                            L10n.tr(
                                "Not currently detected on this Mac. Armed in advance so newly installed apps or info-stealer path probes are intercepted immediately.",
                                "Obecnie niewykryte na tym Macu. Uzbrojone z wyprzedzeniem, aby natychmiast przechwycić sondowanie ścieżek lub chronić nowo zainstalowane aplikacje.",
                                lang: lang
                            )
                        )
                        .font(.caption)
                        .foregroundStyle(TBTheme.textSecondary)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                    }

                    Spacer(minLength: 8)

                    if !forceExpanded {
                        HStack(spacing: 5) {
                            Text(
                                expanded
                                    ? L10n.tr("Hide", "Ukryj", lang: lang)
                                    : L10n.tr("Show all", "Pokaż listę", lang: lang)
                            )
                            Image(systemName: expanded ? "chevron.up" : "chevron.down")
                        }
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(Color.secondary.opacity(0.10), in: Capsule())
                        .fixedSize(horizontal: true, vertical: false)
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(
                L10n.tr(
                    "Pre-guarded for Future Installs (\(vaults.count))",
                    "Ochrona prewencyjna (\(vaults.count))",
                    lang: lang
                )
            )

            if !expanded && !categoryBreakdown.isEmpty {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) {
                        ForEach(categoryBreakdown, id: \.category) { entry in
                            preGuardedCategoryPill(category: entry.category, count: entry.count, lang: lang)
                        }
                    }
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 190), spacing: 8)], alignment: .leading, spacing: 6) {
                        ForEach(categoryBreakdown, id: \.category) { entry in
                            preGuardedCategoryPill(category: entry.category, count: entry.count, lang: lang)
                        }
                    }
                }
            }

            if expanded {
                Divider().overlay(TBTheme.hairline)

                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(displayCategories) { category in
                        let items = vaults.filter { $0.category == category }
                        if !items.isEmpty {
                            groupHeader(
                                title: category.localizedTitle(lang: lang),
                                symbol: category.symbolName,
                                count: items.count,
                                muted: true
                            )
                            ForEach(items) { vault in
                                vaultRow(
                                    vault,
                                    presenceInfo: presence(for: vault),
                                    alert: alert?.vaultID == vault.id ? alert : nil,
                                    isPreGuardedSection: true,
                                    showsBottomDivider: vault.id != lastVaultID
                                )
                            }
                        }
                    }
                }
            }
        }
        .padding(.horizontal, 22)
        .padding(.vertical, 16)
        .tbGlassCard(
            cornerRadius: 14,
            borderTint: hasAlertInPreGuarded ? TBTheme.warning.opacity(0.45) : TBTheme.glassBorder
        )
    }

    private func preGuardedCategoryPill(category: VaultCategory, count: Int, lang: ResolvedLanguage) -> some View {
        Button {
            isPreGuardedExpanded = true
        } label: {
            HStack(spacing: 6) {
                Image(systemName: category.symbolName)
                    .font(.system(size: 10.5))
                    .foregroundStyle(TBTheme.textMuted)
                Text(category.localizedTitle(lang: lang))
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)
                Text("\(count)")
                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Color.secondary.opacity(0.08), in: Capsule())
        }
        .buttonStyle(.plain)
    }

    private func emptySearchCard(query: String, lang: ResolvedLanguage) -> some View {
        let cleanQuery = String(L10n.sanitizeDisplayText(query).prefix(48))
        return HStack(spacing: 12) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(TBTheme.textMuted)
            Text(
                L10n.tr(
                    "No detected or pre-guarded vaults match “\(cleanQuery)”.",
                    "Brak wykrytych lub prewencyjnych sejfów pasujących do „\(cleanQuery)”.",
                    lang: lang
                )
            )
            .font(.callout)
            .foregroundStyle(TBTheme.textSecondary)
            .fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button(L10n.tr("Clear Search", "Wyczyść wyszukiwanie", lang: lang)) {
                searchText = ""
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    // MARK: - Form Helpers

    private func resetCustomVaultForm() {
        editingCustomVaultID = nil
        customName = ""
        customPath = ""
        customOwners = ""
        customOwnerApps = []
        customAllowMetadataIndexing = false
        customVaultError = nil
    }

    private func openAddCustomVaultSheet() {
        resetCustomVaultForm()
        showingCustomVaultSheet = true
    }

    private func openEditCustomVaultSheet(_ vault: ProtectedVault) {
        editingCustomVaultID = vault.id
        customName = vault.name
        customPath = vault.monitoredPaths.first ?? ""
        customOwners = vault.ownerMatcher.allowedExecutableNames.sorted().joined(separator: ", ")
        var apps = vault.appBundlePaths
        for pinnedPath in vault.ownerMatcher.pinnedExecutables.keys.sorted() {
            let coversBundle = apps.contains { rawApp in
                let expandedApp = rawApp.hasPrefix("~/")
                    ? coordinator.homeDirectory + String(rawApp.dropFirst(1))
                    : rawApp
                return pinnedPath == expandedApp || pinnedPath.hasPrefix(expandedApp + "/")
            }
            if !coversBundle {
                let abbreviated = (pinnedPath as NSString).abbreviatingWithTildeInPath
                let display = abbreviated.hasPrefix("~") ? abbreviated : pinnedPath
                if !apps.contains(display) {
                    apps.append(display)
                }
            }
        }
        customOwnerApps = apps
        customAllowMetadataIndexing = (vault.allowsSystemMetadataIndexing == true)
        showingCustomVaultSheet = true
    }

    // MARK: - Rows & Headers

    private func groupHeader(title: String, symbol: String, count: Int, muted: Bool) -> some View {
        HStack(spacing: 8) {
            Image(systemName: symbol)
                .font(.system(size: 11))
                .foregroundStyle(TBTheme.textMuted.opacity(muted ? 0.8 : 1.0))
            Text(title.uppercased())
                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                .tracking(1.1)
                .foregroundStyle(TBTheme.textMuted.opacity(muted ? 0.8 : 1.0))
            Rectangle()
                .fill(TBTheme.hairline)
                .frame(height: 1)
            Text("\(count)")
                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted.opacity(muted ? 0.8 : 1.0))
        }
        .padding(.top, 14)
        .padding(.bottom, 6)
    }

    private func vaultRow(
        _ vault: ProtectedVault,
        presenceInfo: VaultPresenceInfo,
        alert: AccessEvent?,
        isPreGuardedSection: Bool,
        showsBottomDivider: Bool
    ) -> some View {
        let lang = l10n.activeLanguage
        let effectiveMode = PolicyEngine.resolveEffectiveMode(globalMode: coordinator.globalMode, vaultMode: vault.mode)
        let isEffectivelyActive = (effectiveMode != .disabled)
        let isRecentlyHit = alert != nil

        let iconTint: Color = {
            if isRecentlyHit { return TBTheme.warning }
            if isPreGuardedSection || !isEffectivelyActive { return TBTheme.textMuted }
            if case .customPathUnavailable = presenceInfo.kind { return TBTheme.warning }
            return effectiveMode == .watchOnly ? Color(nsColor: .systemBlue) : TBTheme.accent
        }()

        let statusBadge: (text: String, fg: Color, bg: Color, help: String) = {
            switch presenceInfo.kind {
            case .detectedPaths(let count):
                let label: String
                if lang == .polish {
                    label = "Wykryto (\(count) \(L10n.polishPlural(count, one: "ścieżka", few: "ścieżki", many: "ścieżek")))"
                } else {
                    label = "Detected (\(count) path\(count == 1 ? "" : "s"))"
                }
                let fg = isEffectivelyActive ? TBTheme.good : TBTheme.textMuted
                let bg = isEffectivelyActive ? TBTheme.good.opacity(0.12) : Color.secondary.opacity(0.09)
                let tip = L10n.tr(
                    "Local vault files exist on disk and are monitored.",
                    "Pliki sejfu istnieją lokalnie na dysku i są objęte monitorowaniem.",
                    lang: lang
                )
                return (label, fg, bg, tip)

            case .installedApplication:
                let label = L10n.tr("App detected", "Wykryto aplikację", lang: lang)
                let fg = isEffectivelyActive ? TBTheme.accent : TBTheme.textMuted
                let bg = isEffectivelyActive ? TBTheme.accent.opacity(0.12) : Color.secondary.opacity(0.09)
                let tip = L10n.tr(
                    "Application bundle is installed on this Mac; its vault paths are armed.",
                    "Aplikacja jest zainstalowana na tym Macu; jej ścieżki sejfu są uzbrojone.",
                    lang: lang
                )
                return (label, fg, bg, tip)

            case .customPathUnavailable:
                let label = L10n.tr("Path offline", "Ścieżka niedostępna", lang: lang)
                let tip = L10n.tr(
                    "Custom path is not currently present or its external volume is unmounted. Protection remains configured.",
                    "Własna ścieżka nie jest obecnie obecna lub dysk zewnętrzny jest odłączony. Ochrona pozostaje skonfigurowana.",
                    lang: lang
                )
                return (label, TBTheme.warning, TBTheme.warning.opacity(0.13), tip)

            case .preGuarded:
                let label = L10n.tr("Pre-guarded", "Prewencyjnie", lang: lang)
                let tip = L10n.tr(
                    "Not currently detected on disk. Armed in advance for future installs or stealer path probes.",
                    "Obecnie niewykryte na dysku. Uzbrojone prewencyjnie na wypadek instalacji lub sondowania ścieżek.",
                    lang: lang
                )
                return (label, TBTheme.textMuted, Color.secondary.opacity(0.09), tip)
            }
        }()

        let cleanTitle = L10n.sanitizeDisplayText(
            L10n.localizedVaultName(id: vault.id, fallbackName: vault.name, lang: lang)
        )
        let cleanVendor = L10n.sanitizeDisplayText(
            L10n.localizedVaultVendor(vault.vendor, lang: lang)
        )
        let cleanPaths = L10n.sanitizeDisplayText(vault.monitoredPaths.joined(separator: " · "))

        return HStack(spacing: 14) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(iconTint.opacity(isPreGuardedSection ? 0.10 : 0.15))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(
                                isRecentlyHit ? TBTheme.warning : iconTint.opacity(isPreGuardedSection ? 0.25 : 0.40),
                                lineWidth: isRecentlyHit ? 1.6 : 1
                            )
                    )
                Image(systemName: vault.iconSymbol)
                    .font(.system(size: 16.5, weight: .semibold))
                    .foregroundStyle(iconTint)
            }
            .frame(width: 38, height: 38)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(cleanTitle)
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(isPreGuardedSection ? TBTheme.textPrimary.opacity(0.84) : TBTheme.textPrimary)
                        .lineLimit(1)

                    Text(statusBadge.text)
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .foregroundStyle(statusBadge.fg)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(statusBadge.bg, in: Capsule())
                        .help(statusBadge.help)

                    if let alert {
                        Button {
                            coordinator.focusEventInAccessLog(alert.id)
                        } label: {
                            Label(L10n.tr("View alert", "Zobacz alert", lang: lang), systemImage: "arrow.up.right")
                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                .foregroundStyle(TBTheme.warning)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 3)
                                .background(TBTheme.warning.opacity(0.14), in: Capsule())
                        }
                        .buttonStyle(.plain)
                        .help(alert.localizedAlertHeadline(lang: lang))
                        .accessibilityHint(alert.localizedAlertHeadline(lang: lang))
                    }
                }

                Text("\(cleanVendor) · \(cleanPaths)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(isPreGuardedSection ? TBTheme.textMuted.opacity(0.85) : TBTheme.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Text(L10n.sanitizeDisplayText(ownerSummary(for: vault, lang: lang)))
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                .lineLimit(1)
                .frame(maxWidth: 215, alignment: .trailing)
                .layoutPriority(1)

            let isGlobalOverride = (effectiveMode != vault.mode)
            let overrideHelpText = isGlobalOverride
                ? L10n.tr(
                    "Effective mode: \(effectiveMode.localizedTitle(lang: lang)) (overridden by Global Mode: \(coordinator.globalMode.localizedTitle(lang: lang))). Saved vault mode: \(vault.mode.localizedTitle(lang: lang)).",
                    "Aktywny tryb: \(effectiveMode.localizedTitle(lang: lang)) (wymuszony trybem globalnym: \(coordinator.globalMode.localizedTitle(lang: lang))). Zapisany tryb sejfu: \(vault.mode.localizedTitle(lang: lang)).",
                    lang: lang
                )
                : vault.mode.localizedTitle(lang: lang)

            Menu {
                if isGlobalOverride {
                    Text(
                        L10n.tr(
                            "Effective: \(effectiveMode.localizedShortLabel(lang: lang)) (Global \(coordinator.globalMode.localizedShortLabel(lang: lang)))",
                            "Aktywny: \(effectiveMode.localizedShortLabel(lang: lang)) (globalny: \(coordinator.globalMode.localizedShortLabel(lang: lang)))",
                            lang: lang
                        )
                    )
                    Divider()
                }
                ForEach(VaultProtectionMode.allCases) { mode in
                    Button {
                        coordinator.setVaultMode(vaultID: vault.id, mode: mode, triggerEvent: NSApp.currentEvent)
                    } label: {
                        HStack {
                            Text(mode.localizedTitle(lang: lang))
                            if vault.mode == mode {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
                if vault.category == .custom {
                    Divider()
                    Button(L10n.tr("Edit Custom Vault…", "Edytuj własny sejf…", lang: lang)) {
                        openEditCustomVaultSheet(vault)
                    }
                    Button(L10n.tr("Remove Custom Vault", "Usuń własny sejf", lang: lang), role: .destructive) {
                        coordinator.removeCustomVault(id: vault.id, triggerEvent: NSApp.currentEvent)
                    }
                }
            } label: {
                HStack(spacing: 5) {
                    Circle()
                        .fill(effectiveMode.modeTint)
                        .frame(width: 6, height: 6)
                    Text(isGlobalOverride ? "\(effectiveMode.localizedShortLabel(lang: lang))*" : vault.mode.localizedShortLabel(lang: lang))
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .lineLimit(1)
                }
                .frame(minWidth: 108)
            }
            .menuStyle(.borderedButton)
            .fixedSize()
            .help(overrideHelpText)
        }
        .padding(.vertical, 10)
        .overlay(alignment: .bottom) {
            if showsBottomDivider {
                Divider().overlay(TBTheme.hairline)
            }
        }
    }

    private func ownerSummary(for vault: ProtectedVault, lang: ResolvedLanguage) -> String {
        if vault.category == .canaryTrap {
            return L10n.tr("Zero owners (Tripwire)", "Brak właścicieli (pułapka)", lang: lang)
        }
        if !vault.ownerMatcher.allowedTeamIDs.isEmpty {
            return "\(L10n.tr("Team", "Zespół", lang: lang)) \(vault.ownerMatcher.allowedTeamIDs.sorted().joined(separator: ","))"
        }
        if !vault.ownerMatcher.allowedExecutableNames.isEmpty {
            return "CLI: \(vault.ownerMatcher.allowedExecutableNames.sorted().prefix(3).joined(separator: ", "))"
        }
        if !vault.ownerMatcher.allowedBundleIDPrefixes.isEmpty {
            return vault.ownerMatcher.allowedBundleIDPrefixes[0]
        }
        if !vault.ownerMatcher.pinnedExecutables.isEmpty {
            let names = Set(vault.ownerMatcher.pinnedExecutables.keys.map {
                ProcessInspector.fastLastPathComponent($0)
            }).sorted()
            return "\(L10n.tr("Pinned", "Przypięto", lang: lang)): \(names.prefix(2).joined(separator: ", "))"
        }
        if vault.ownerMatcher.allowedAppleProcessNames.isEmpty {
            return L10n.tr("No automatic approval", "Brak automatycznej zgody", lang: lang)
        }
        return L10n.tr("Signed owner only", "Tylko podpisany właściciel", lang: lang)
    }

    private var customVaultSheet: some View {
        let lang = l10n.activeLanguage
        let isEditing = (editingCustomVaultID != nil)
        return VStack(alignment: .leading, spacing: 16) {
            Text(
                isEditing
                    ? L10n.tr("Edit Custom Secret Vault", "Edytuj własny sejf z sekretami", lang: lang)
                    : L10n.tr("Protect Custom Secret File or Folder", "Chroń własny plik lub katalog z sekretami", lang: lang)
            )
            .font(.system(size: 17, weight: .bold))
            .foregroundStyle(TBTheme.textPrimary)

            Text(
                L10n.tr(
                    "Choose the applications or binaries allowed to read this secret, or leave owners empty to hold every access.",
                    "Wskaż aplikacje lub programy uprawnione do odczytu tego sekretu albo pozostaw puste, aby wstrzymywać każdy dostęp.",
                    lang: lang
                )
            )
            .font(.system(size: 12))
            .foregroundStyle(TBTheme.textSecondary)

            VStack(alignment: .leading, spacing: 6) {
                Text(L10n.tr("DISPLAY NAME", "NAZWA WYŚWIETLANA", lang: lang))
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                TextField(L10n.tr("e.g. Production .env Secrets", "np. Sekrety produkcyjne .env", lang: lang), text: $customName)
                    .textFieldStyle(.roundedBorder)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text(L10n.tr("PATH (SUPPORTS ~/ EXPANSION)", "ŚCIEŻKA (OBSŁUGUJE ROZWINIĘCIE ~/)", lang: lang))
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                HStack {
                    TextField(L10n.tr("e.g. ~/Work/myapp/.env", "np. ~/Work/aplikacja/.env", lang: lang), text: $customPath)
                        .textFieldStyle(.roundedBorder)
                    Button(L10n.tr("Browse…", "Wybierz…", lang: lang)) {
                        let panel = NSOpenPanel()
                        panel.canChooseFiles = true
                        panel.canChooseDirectories = true
                        panel.allowsMultipleSelection = false
                        panel.showsHiddenFiles = true
                        if panel.runModal() == .OK, let url = panel.url {
                            customPath = url.path
                        }
                    }
                }
                if !customPath.isEmpty && !ProtectionCoordinator.isSupportedCustomVaultPath(customPath, homeDirectory: coordinator.homeDirectory) {
                    Text(L10n.tr("Unsupported path. Broad system/home roots, ThieftBlock internal storage, or untrimmed whitespace are not allowed.",
                                 "Nieobsługiwana ścieżka. Zbyt szerokie katalogi główne, pamięć wewnętrzna ThieftBlock lub białe znaki nie są dozwolone.",
                                 lang: lang))
                        .font(.callout)
                        .foregroundStyle(TBTheme.critical)
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(
                        L10n.tr(
                            "AUTHORIZED APPLICATIONS & BINARIES (PINNED BY SIGNATURE / HASH)",
                            "AUTORYZOWANE APLIKACJE I PROGRAMY (PODPIS / SKRÓT KODU)",
                            lang: lang
                        )
                    )
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                    Spacer()
                    Button {
                        let panel = NSOpenPanel()
                        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
                        panel.canChooseFiles = true
                        panel.canChooseDirectories = false
                        panel.treatsFilePackagesAsDirectories = false
                        panel.allowsMultipleSelection = true
                        panel.showsHiddenFiles = true
                        if panel.runModal() == .OK {
                            for url in panel.urls {
                                let info = coordinator.inspectCustomOwnerCandidate(at: url.path, lang: lang)
                                if !customOwnerApps.contains(info.rawPath) {
                                    customOwnerApps.append(info.rawPath)
                                }
                            }
                        }
                    } label: {
                        Label(
                            L10n.tr("Add App or Binary…", "Dodaj aplikację lub program…", lang: lang),
                            systemImage: "plus.app"
                        )
                        .font(.system(size: 11, weight: .medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                if customOwnerApps.isEmpty {
                    Text(
                        L10n.tr(
                            "No applications selected. Pick `.app` bundles or binaries, or leave empty to hold all readers.",
                            "Nie wybrano aplikacji. Wskaż pakiety `.app` lub pliki wykonywalne albo pozostaw puste, aby wstrzymywać każdy odczyt.",
                            lang: lang
                        )
                    )
                    .font(.system(size: 11))
                    .foregroundStyle(TBTheme.textMuted)
                } else {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(customOwnerApps, id: \.self) { ownerPath in
                            let info = coordinator.inspectCustomOwnerCandidate(at: ownerPath, lang: lang)
                            let cleanOwnerName = L10n.sanitizeDisplayText(info.displayName)
                            let cleanOwnerBadge = L10n.sanitizeDisplayText(info.badge)
                            let cleanOwnerPath = L10n.sanitizeDisplayText(ownerPath)
                            HStack(spacing: 8) {
                                Image(systemName: info.isAppBundle ? "app.badge.checkmark" : "terminal")
                                    .font(.system(size: 12))
                                    .foregroundStyle(TBTheme.accent)
                                Text(cleanOwnerName)
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(TBTheme.textPrimary)
                                    .lineLimit(1)
                                Text(cleanOwnerBadge)
                                    .font(.system(size: 10, weight: .medium, design: .monospaced))
                                    .foregroundStyle(TBTheme.textSecondary)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.secondary.opacity(0.12), in: Capsule())
                                Spacer()
                                Button {
                                    customOwnerApps.removeAll { $0 == ownerPath }
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .foregroundStyle(TBTheme.textMuted)
                                }
                                .buttonStyle(.plain)
                                .help(cleanOwnerPath)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(TBTheme.panel, in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text(
                    L10n.tr(
                        "ADDITIONAL CLI TOOL NAMES OR PATHS (COMMA-SEPARATED, OPTIONAL)",
                        "DODATKOWE NAZWY LUB ŚCIEŻKI NARZĘDZI CLI (PO PRZECINKU, OPCJONALNE)",
                        lang: lang
                    )
                )
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                TextField(L10n.tr("e.g. git, ssh, sqlite3", "np. git, ssh, sqlite3", lang: lang), text: $customOwners)
                    .textFieldStyle(.roundedBorder)
            }

            Toggle(isOn: $customAllowMetadataIndexing) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(
                        L10n.tr(
                            "Allow macOS Spotlight & XProtect metadata scans",
                            "Zezwalaj na indeksowanie Spotlight i skany metadanych XProtect",
                            lang: lang
                        )
                    )
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(TBTheme.textPrimary)
                    Text(
                        L10n.tr(
                            "Reduces background system-service noise on external drives while still blocking all unauthorized readers.",
                            "Ogranicza powiadomienia usług systemowych na dyskach zewnętrznych, nadal blokując nieautoryzowane procesy.",
                            lang: lang
                        )
                    )
                    .font(.system(size: 11))
                    .foregroundStyle(TBTheme.textSecondary)
                }
            }
            .toggleStyle(.checkbox)

            if let customVaultError {
                Text(customVaultError)
                    .font(.caption)
                    .foregroundStyle(TBTheme.critical)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Spacer()
                Button(L10n.tr("Cancel", "Anuluj", lang: lang)) {
                    showingCustomVaultSheet = false
                }
                Button(
                    isEditing
                        ? L10n.tr("Save Changes", "Zapisz zmiany", lang: lang)
                        : L10n.tr("Add Protected Secret", "Dodaj chroniony sekret", lang: lang)
                ) {
                    customVaultError = nil
                    let owners = customOwners.components(separatedBy: ",")
                    let handleCompletion: @MainActor (Bool) -> Void = { ok in
                        if ok {
                            showingCustomVaultSheet = false
                        } else {
                            customVaultError = L10n.tr(
                                "Could not save custom vault. Verify the path and Self-Guard authorization.",
                                "Nie udało się zapisać własnego sejfu. Sprawdź ścieżkę oraz autoryzację Self-Guard.",
                                lang: lang
                            )
                        }
                    }
                    if let editID = editingCustomVaultID {
                        _ = coordinator.updateCustomVault(
                            id: editID,
                            name: customName,
                            path: customPath,
                            allowedExecutables: owners,
                            ownerApplications: customOwnerApps,
                            allowsSystemMetadataIndexing: customAllowMetadataIndexing,
                            triggerEvent: NSApp.currentEvent,
                            onCompletion: handleCompletion
                        )
                    } else {
                        _ = coordinator.addCustomVault(
                            name: customName,
                            path: customPath,
                            allowedExecutables: owners,
                            ownerApplications: customOwnerApps,
                            allowsSystemMetadataIndexing: customAllowMetadataIndexing,
                            triggerEvent: NSApp.currentEvent,
                            onCompletion: handleCompletion
                        )
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(customName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !ProtectionCoordinator.isSupportedCustomVaultPath(customPath, homeDirectory: coordinator.homeDirectory))
            }
        }
        .padding(22)
        .frame(width: 540)
        .background(TBTheme.canvas)
    }
}
