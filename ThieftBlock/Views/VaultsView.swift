import AppKit
import SwiftUI

public struct VaultsView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @State private var searchText = ""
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
    }

    private var filteredVaults: [ProtectedVault] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return coordinator.vaults }
        let lang = l10n.activeLanguage
        return coordinator.vaults.filter { v in
            v.name.lowercased().contains(q)
                || L10n.localizedVaultName(id: v.id, fallbackName: v.name, lang: lang).lowercased().contains(q)
                || v.vendor.lowercased().contains(q)
                || L10n.localizedVaultVendor(v.vendor, lang: lang).lowercased().contains(q)
                || v.category.rawValue.lowercased().contains(q)
                || v.category.localizedTitle(lang: lang).lowercased().contains(q)
                || v.monitoredPaths.contains(where: { $0.lowercased().contains(q) })
        }
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        let alert = coordinator.latestVaultAlert
        return VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(ControlCenterTab.vaults.localizedTitle(lang: lang))
                        .font(.title.bold())
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text(vaultSummarySubtitle)
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.9)
                }

                Spacer()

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
                }
                .padding(.horizontal, 11)
                .frame(width: 240, height: 34)
                .background(TBTheme.panel, in: RoundedRectangle(cornerRadius: 9))
                .overlay(
                    RoundedRectangle(cornerRadius: 9)
                        .strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                )
            }

            // Grouped Vault List Panel (.aw-panel)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 4) {
                    ForEach(VaultCategory.allCases.filter { $0 != .agentWorkspace }) { category in
                        let items = filteredVaults.filter { $0.category == category }
                        if !items.isEmpty {
                            groupHeader(title: category.localizedTitle(lang: lang), symbol: category.symbolName, count: items.count)
                            ForEach(items) { vault in
                                vaultRow(vault, alert: alert?.vaultID == vault.id ? alert : nil)
                            }
                        }
                    }
                }
                .padding(.horizontal, 22)
                .padding(.vertical, 14)
            }
            .tbGlassCard(cornerRadius: 14)
        }
        .padding(24)
        .sheet(isPresented: $showingCustomVaultSheet, onDismiss: {
            resetCustomVaultForm()
        }) {
            customVaultSheet
        }
    }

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

    private var vaultSummarySubtitle: String {
        let lang = l10n.activeLanguage
        let browsers = coordinator.vaults.filter { $0.category == .browser && $0.mode != .disabled }.count
        let mails = coordinator.vaults.filter { $0.category == .mailClient && $0.mode != .disabled }.count
        let pms = coordinator.vaults.filter { $0.category == .passwordManager && $0.mode != .disabled }.count
        let shells = coordinator.vaults.filter { $0.category == .shellCredential && $0.mode != .disabled }.count
        if lang == .polish {
            return "Przeglądarki: \(browsers) · Poczta: \(mails) · Sejfy i Pęk: \(pms) · Powłoka: \(shells)"
        }
        return "Browsers: \(browsers) · Mail: \(mails) · Vaults & Keychain: \(pms) · Shell: \(shells)"
    }

    private func groupHeader(title: String, symbol: String, count: Int) -> some View {
        HStack(spacing: 8) {
            Image(systemName: symbol)
                .font(.system(size: 11))
                .foregroundStyle(TBTheme.textMuted)
            Text(title.uppercased())
                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                .tracking(1.1)
                .foregroundStyle(TBTheme.textMuted)
            Rectangle()
                .fill(TBTheme.hairline)
                .frame(height: 1)
            Text("\(count)")
                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
        }
        .padding(.top, 16)
        .padding(.bottom, 6)
    }

    private func vaultRow(_ vault: ProtectedVault, alert: AccessEvent?) -> some View {
        let lang = l10n.activeLanguage
        let accent = TBTheme.textSecondary
        let existingCount = vault.existingPaths(homeDirectory: coordinator.homeDirectory).count
        let installed = existingCount > 0 || vault.isAgentWorkspace && vault.isInstalled(homeDirectory: coordinator.homeDirectory)
        let isRecentlyHit = alert != nil
        let detectedBadgeText: String = {
            guard installed else {
                return L10n.tr("Pre-guarded", "Prewencyjnie", lang: lang)
            }
            let c = max(existingCount, 1)
            if lang == .polish {
                return "Wykryto (\(c) \(L10n.polishPlural(c, one: "ścieżka", few: "ścieżki", many: "ścieżek")))"
            }
            return "Detected (\(c) path\(existingCount == 1 ? "" : "s"))"
        }()

        return HStack(spacing: 14) {
            // App / Vault Icon Badge
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(accent.opacity(0.18))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(isRecentlyHit ? TBTheme.warning : accent.opacity(0.45), lineWidth: isRecentlyHit ? 1.6 : 1)
                    )
                Image(systemName: vault.iconSymbol)
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(accent)
            }
            .frame(width: 38, height: 38)

            // Vault Name & Monitored Paths Metadata
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(L10n.localizedVaultName(id: vault.id, fallbackName: vault.name, lang: lang))
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)

                    Text(detectedBadgeText)
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.09), in: Capsule())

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

                Text("\(L10n.localizedVaultVendor(vault.vendor, lang: lang)) · \(vault.monitoredPaths.joined(separator: " · "))")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            // Allowed Owner Summary
            Text(ownerSummary(for: vault, lang: lang))
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                .lineLimit(1)
                .frame(maxWidth: 215, alignment: .trailing)
                .layoutPriority(1)

            // Protection Mode Selector (widened to 108pt + single-line locked so Polish "Uzbrojony" never wraps,
            // surfacing effective mode whenever Global Mode overrides the saved per-vault mode)
            let effectiveMode = PolicyEngine.resolveEffectiveMode(globalMode: coordinator.globalMode, vaultMode: vault.mode)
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
            Divider().overlay(TBTheme.hairline)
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
                            HStack(spacing: 8) {
                                Image(systemName: info.isAppBundle ? "app.badge.checkmark" : "terminal")
                                    .font(.system(size: 12))
                                    .foregroundStyle(TBTheme.accent)
                                Text(info.displayName)
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(TBTheme.textPrimary)
                                    .lineLimit(1)
                                Text(info.badge)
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
                                .help(ownerPath)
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
