import SwiftUI

public struct VaultsView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @State private var searchText = ""
    @State private var showingAddCustomSheet = false
    @State private var customName = ""
    @State private var customPath = "~/Projects/.env"
    @State private var customOwners = "node, python3"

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
            // Header (matches antitheft.pro "Your vault")
            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(L10n.tr("Your vault", "Chronione sejfy", lang: lang))
                        .font(.system(size: 23, weight: .bold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text(vaultSummarySubtitle)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.9)
                }

                Spacer()

                Button {
                    showingAddCustomSheet = true
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "plus.circle.fill")
                        Text(L10n.tr("Protect Custom Secret", "Chroń własny sekret", lang: lang))
                            .lineLimit(1)
                    }
                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                    .fixedSize(horizontal: true, vertical: false)
                    .foregroundStyle(TBTheme.textPrimary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(TBTheme.accent.opacity(0.22), in: RoundedRectangle(cornerRadius: 9))
                    .overlay(
                        RoundedRectangle(cornerRadius: 9)
                            .strokeBorder(TBTheme.accent.opacity(0.5), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)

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
                .background(Color.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 9))
                .overlay(
                    RoundedRectangle(cornerRadius: 9)
                        .strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                )
            }

            // Grouped Vault List Panel (.aw-panel)
            ScrollView {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(VaultCategory.allCases) { category in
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
        .sheet(isPresented: $showingAddCustomSheet) {
            addCustomVaultSheet
        }
    }

    private var vaultSummarySubtitle: String {
        let lang = l10n.activeLanguage
        let browsers = coordinator.vaults.filter { $0.category == .browser && $0.mode != .disabled }.count
        let pms = coordinator.vaults.filter { $0.category == .passwordManager && $0.mode != .disabled }.count
        let shells = coordinator.vaults.filter { $0.category == .shellCredential && $0.mode != .disabled }.count
        if lang == .polish {
            return "Ochrona: \(browsers) przeglądarek, \(pms) menedżerów haseł i Pęku kluczy, \(shells) magazynów kluczy powłoki"
        }
        return "Guarding \(browsers) browsers, \(pms) password vaults & Keychain, \(shells) shell credential stores"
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
        let accent = TBTheme.color(fromHex: vault.accentHex)
        let installed = vault.isInstalled(homeDirectory: coordinator.homeDirectory)
        let existingCount = vault.existingPaths(homeDirectory: coordinator.homeDirectory).count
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
                        .foregroundStyle(installed ? TBTheme.good : TBTheme.textMuted)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background((installed ? TBTheme.good : Color.white).opacity(0.09), in: Capsule())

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

            // Protection Mode Selector (widened to 108pt + single-line locked so Polish "Uzbrojony" never wraps)
            Menu {
                ForEach(VaultProtectionMode.allCases) { mode in
                    Button {
                        coordinator.setVaultMode(vaultID: vault.id, mode: mode)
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
                    Button(L10n.tr("Remove Custom Vault", "Usuń własny sejf", lang: lang), role: .destructive) {
                        coordinator.removeCustomVault(id: vault.id)
                    }
                }
            } label: {
                HStack(spacing: 5) {
                    Circle()
                        .fill(modeTint(vault.mode))
                        .frame(width: 6, height: 6)
                    Text(vault.mode.localizedShortLabel(lang: lang))
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .lineLimit(1)
                }
                .frame(minWidth: 108)
            }
            .menuStyle(.borderedButton)
            .fixedSize()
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
        if vault.ownerMatcher.allowedAppleProcessNames.isEmpty {
            return L10n.tr("No automatic approval", "Brak automatycznej zgody", lang: lang)
        }
        return L10n.tr("Signed owner only", "Tylko podpisany właściciel", lang: lang)
    }

    private func modeTint(_ mode: VaultProtectionMode) -> Color {
        switch mode {
        case .armedHold: return TBTheme.good
        case .strictStop: return TBTheme.critical
        case .watchOnly: return TBTheme.accent
        case .disabled: return TBTheme.textMuted
        }
    }

    private var addCustomVaultSheet: some View {
        let lang = l10n.activeLanguage
        return VStack(alignment: .leading, spacing: 16) {
            Text(L10n.tr("Protect Custom Secret File or Folder", "Chroń własny plik lub katalog z sekretami", lang: lang))
                .font(.system(size: 17, weight: .bold))
                .foregroundStyle(TBTheme.textPrimary)

            Text(
                L10n.tr(
                    "Add a project `.env` file, private certificate directory, or custom vault path to monitor and block unauthorized processes.",
                    "Dodaj plik `.env` projektu, katalog prywatnych certyfikatów lub własną ścieżkę sejfu, aby monitorować i blokować nieautoryzowane procesy.",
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
                TextField(L10n.tr("e.g. ~/Work/myapp/.env", "np. ~/Work/aplikacja/.env", lang: lang), text: $customPath)
                    .textFieldStyle(.roundedBorder)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text(
                    L10n.tr(
                        "ALLOWED OWNER EXECUTABLES (COMMA-SEPARATED, LEAVE EMPTY TO HOLD ALL)",
                        "DOZWOLONE PROGRAMY WŁAŚCICIELA (PO PRZECINKU; PUSTE = WSTRZYMUJ WSZYSTKIE)",
                        lang: lang
                    )
                )
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                TextField(L10n.tr("e.g. node, dotenv", "np. node, dotenv", lang: lang), text: $customOwners)
                    .textFieldStyle(.roundedBorder)
            }

            HStack {
                Spacer()
                Button(L10n.tr("Cancel", "Anuluj", lang: lang)) {
                    showingAddCustomSheet = false
                }
                Button(L10n.tr("Add Protected Secret", "Dodaj chroniony sekret", lang: lang)) {
                    let owners = customOwners.components(separatedBy: ",")
                    coordinator.addCustomVault(name: customName, path: customPath, allowedExecutables: owners)
                    customName = ""
                    showingAddCustomSheet = false
                }
                .buttonStyle(.borderedProminent)
                .disabled(customName.trimmingCharacters(in: .whitespaces).isEmpty || customPath.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(22)
        .frame(width: 520)
        .background(TBTheme.canvas)
        .preferredColorScheme(.dark)
    }
}
