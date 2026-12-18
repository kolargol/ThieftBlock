import SwiftUI

public struct HardeningAndIdentityView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @State private var lastHardenedCount: Int?
    @State private var showAllPersistenceEntries = false

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        return ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                // Header
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(L10n.tr("Identity, Hardening & Tripwires", "Tożsamość, utwardzanie i pułapki", lang: lang))
                            .font(.system(size: 23, weight: .bold))
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(1)
                        Text(
                            L10n.tr(
                                "Cryptographic anti-hijack verification, SSH/cloud permission locking, canary honeypots & persistence watch",
                                "Kryptograficzna weryfikacja aplikacji, blokada uprawnień SSH/chmury, pułapki Canary i nadzór autostartu",
                                lang: lang
                            )
                        )
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(TBTheme.textSecondary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.9)
                    }
                    Spacer()
                    Button {
                        coordinator.refreshSecurityPosture()
                    } label: {
                        Label(L10n.tr("Re-Scan System", "Skanuj ponownie", lang: lang), systemImage: "arrow.clockwise")
                            .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                            .lineLimit(1)
                    }
                    .buttonStyle(.bordered)
                    .fixedSize(horizontal: true, vertical: false)
                }

                // 1. Canary Honeypot Tripwire Card
                canaryCard(lang: lang)

                // 2. Installed Browser & Password Manager Cryptographic Identity Check
                identityCard(lang: lang)

                // 3. Shell & Cloud Credential Hardening (.ssh, .aws, .azure, .gnupg, .kube)
                credentialHardeningCard(lang: lang)

                // 4. macOS LaunchAgents & Shell Profile Persistence Watch
                persistenceWatchCard(lang: lang)
            }
            .padding(24)
        }
    }

    private func canaryCard(lang: ResolvedLanguage) -> some View {
        HStack(spacing: 16) {
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(TBTheme.critical.opacity(0.16))
                Image(systemName: "sensor.tag.radiowaves.forward.fill")
                    .font(.system(size: 22, weight: .semibold))
                    .foregroundStyle(TBTheme.critical)
            }
            .frame(width: 48, height: 48)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(L10n.tr("Canary Honeypot Secret Trap", "Pułapka sekretów Canary (Honeypot)", lang: lang))
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text(
                        coordinator.isCanaryDeployed
                            ? L10n.tr("ARMED", "UZBROJONA", lang: lang)
                            : L10n.tr("INACTIVE", "NIEAKTYWNA", lang: lang)
                    )
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(coordinator.isCanaryDeployed ? TBTheme.good : TBTheme.textMuted)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background((coordinator.isCanaryDeployed ? TBTheme.good : Color.white).opacity(0.12), in: Capsule())
                }
                Text(
                    L10n.tr(
                        "Monitors decoy credentials in ~/.thieftblock-canary. Detection is best effort. Watch Only logs activity without stopping processes.",
                        "Monitoruje przynętę w ~/.thieftblock-canary. Wykrycie nie jest gwarantowane. Tryb nadzoru tylko zapisuje zdarzenia.",
                        lang: lang
                    )
                )
                    .font(.system(size: 11.5))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Toggle("", isOn: Binding(
                get: { coordinator.isCanaryDeployed },
                set: { coordinator.setCanaryTrapEnabled($0) }
            ))
            .toggleStyle(.switch)
            .labelsHidden()
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14, borderTint: coordinator.isCanaryDeployed ? TBTheme.good.opacity(0.4) : TBTheme.glassBorder)
    }

    private func identityCard(lang: ResolvedLanguage) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(
                    L10n.tr("APP IDENTITY & ANTI-HIJACK VERIFICATION", "WERYFIKACJA TOŻSAMOŚCI APLIKACJI I OCHRONA PRZED PODMIANĄ", lang: lang),
                    systemImage: "checkmark.seal.fill"
                )
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .tracking(1.0)
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
                Spacer()
                Text(L10n.tr("Security.framework SecStaticCode Check", "Kontrola Security.framework SecStaticCode", lang: lang))
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
            }

            VStack(spacing: 0) {
                ForEach(Array(coordinator.identityReports.enumerated()), id: \.element.id) { idx, report in
                    HStack(spacing: 12) {
                        Image(systemName: report.iconSymbol)
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(healthColor(report.health))
                            .frame(width: 28)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(L10n.localizedVaultName(id: report.id, fallbackName: report.vaultName, lang: lang))
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(TBTheme.textPrimary)
                                    .lineLimit(1)
                                Text(L10n.localizedVaultVendor(report.vendor, lang: lang))
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(TBTheme.textMuted)
                                    .lineLimit(1)
                            }
                            Text(report.appPath)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            if let sha = report.signature.sha256 {
                                Text("SHA-256: \(sha.prefix(24))… · \(report.signature.signingAuthority ?? report.signature.localizedStatusBadge(lang: lang))")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(TBTheme.textMuted)
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                            }
                            ForEach(report.issues, id: \.self) { issue in
                                Text("⚠ \(L10n.localizedIdentityIssue(issue, lang: lang))")
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(TBTheme.critical)
                                    .lineLimit(2)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        Text(report.health.localizedTitle(lang: lang).uppercased())
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(healthColor(report.health))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .layoutPriority(1)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(healthColor(report.health).opacity(0.14), in: RoundedRectangle(cornerRadius: 7))
                            .overlay(
                                RoundedRectangle(cornerRadius: 7)
                                    .strokeBorder(healthColor(report.health).opacity(0.38), lineWidth: 1)
                            )
                    }
                    .padding(.vertical, 10)

                    if idx < coordinator.identityReports.count - 1 {
                        Divider().overlay(TBTheme.hairline)
                    }
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private func credentialHardeningCard(lang: ResolvedLanguage) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(
                    L10n.tr(
                        "SHELL & CLOUD CREDENTIAL HARDENING (POSIX + BSD IMMUTABLE LOCK)",
                        "UTWARDZANIE POŚWIADCZEŃ POWŁOKI I CHMURY (POSIX + BLOKADA BSD UCHG)",
                        lang: lang
                    ),
                    systemImage: "key.horizontal.fill"
                )
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .tracking(1.0)
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)

                Spacer()

                if let count = lastHardenedCount {
                    let bannerText = lang == .polish
                        ? "Zabezpieczono \(count) \(L10n.polishPlural(count, one: "element", few: "elementy", many: "elementów")) (0700/0600)"
                        : "Locked \(count) item\(count == 1 ? "" : "s") to 0700/0600"
                    Text(bannerText)
                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.good)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }

                Button {
                    lastHardenedCount = coordinator.hardenAllShellCredentials()
                } label: {
                    Label(
                        L10n.tr("Harden Permissions (0700/0600)", "Utwardź uprawnienia (0700/0600)", lang: lang),
                        systemImage: "lock.fill"
                    )
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .lineLimit(1)
                }
                .buttonStyle(.borderedProminent)
                .tint(TBTheme.accent)
                .fixedSize(horizontal: true, vertical: false)
            }

            let existingItems = coordinator.credentialAuditItems.filter(\.exists)
            if existingItems.isEmpty {
                Text(
                    L10n.tr(
                        "No local shell credential files (~/.ssh, ~/.aws, ~/.azure, ~/.kube, ~/.gnupg) detected yet.",
                        "Nie wykryto jeszcze lokalnych plików poświadczeń powłoki (~/.ssh, ~/.aws, ~/.azure, ~/.kube, ~/.gnupg).",
                        lang: lang
                    )
                )
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .padding(.vertical, 8)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(existingItems.enumerated()), id: \.element.id) { idx, item in
                        HStack(spacing: 12) {
                            Image(systemName: item.isSecure ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(item.isSecure ? TBTheme.good : TBTheme.warning)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(L10n.localizedCredentialAuditLabel(id: item.id, fallback: item.label, lang: lang))
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .foregroundStyle(TBTheme.textPrimary)
                                    .lineLimit(1)
                                Text("\(item.path) · \(L10n.localizedCredentialRecommendation(item.recommendation, lang: lang))")
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(item.isSecure ? TBTheme.textSecondary : TBTheme.warning)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            Text("\(L10n.tr("MODE", "TRYB", lang: lang)) \(item.posixPermissionsOctal)")
                                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                .foregroundStyle(item.isSecure ? TBTheme.good : TBTheme.warning)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))

                            Button {
                                coordinator.toggleImmutableLock(for: item)
                            } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: item.isImmutableLocked ? "lock.shield.fill" : "lock.open")
                                    Text(
                                        item.isImmutableLocked
                                            ? L10n.tr("Immutable (uchg)", "Niezmienny (uchg)", lang: lang)
                                            : L10n.tr("Mutable", "Zapisywalny", lang: lang)
                                    )
                                        .lineLimit(1)
                                }
                                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                            }
                            .buttonStyle(.bordered)
                            .fixedSize(horizontal: true, vertical: false)
                            .tint(item.isImmutableLocked ? TBTheme.good : nil)
                        }
                        .padding(.vertical, 9)

                        if idx < existingItems.count - 1 {
                            Divider().overlay(TBTheme.hairline)
                        }
                    }
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private func persistenceWatchCard(lang: ResolvedLanguage) -> some View {
        let sortedEntries = coordinator.persistenceEntries.sorted { lhs, rhs in
            if lhs.isNewlyAddedOrChanged != rhs.isNewlyAddedOrChanged {
                return lhs.isNewlyAddedOrChanged && !rhs.isNewlyAddedOrChanged
            }
            if lhs.isNewlyAddedOrChanged && lhs.modifiedAt != rhs.modifiedAt {
                return lhs.modifiedAt > rhs.modifiedAt
            }
            return lhs.path < rhs.path
        }
        let changedCount = sortedEntries.filter(\.isNewlyAddedOrChanged).count
        let defaultLimit = max(10, changedCount)
        let visibleEntries = showAllPersistenceEntries ? sortedEntries : Array(sortedEntries.prefix(defaultLimit))

        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Label(
                    L10n.tr(
                        "AUTOSTART & PERSISTENCE WATCH (LAUNCHAGENTS & SHELL PROFILES)",
                        "NADZÓR AUTOSTARTU I TRWAŁOŚCI (LAUNCHAGENTS I PROFILE POWŁOKI)",
                        lang: lang
                    ),
                    systemImage: "clock.badge.checkmark.fill"
                )
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .tracking(1.0)
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
                Spacer()

                if sortedEntries.count > defaultLimit {
                    Button(
                        showAllPersistenceEntries
                            ? L10n.tr("Show Less", "Pokaż mniej", lang: lang)
                            : L10n.tr("Show All (\(sortedEntries.count))", "Pokaż wszystkie (\(sortedEntries.count))", lang: lang)
                    ) {
                        withAnimation(.snappy(duration: 0.16)) {
                            showAllPersistenceEntries.toggle()
                        }
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(TBTheme.accent)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                }

                if changedCount > 0 {
                    let buttonTitle = lang == .polish
                        ? "Oznacz \(changedCount) \(L10n.polishPlural(changedCount, one: "zmianę", few: "zmiany", many: "zmian")) jako sprawdzone"
                        : "Mark \(changedCount) Change\(changedCount == 1 ? "" : "s") Reviewed"
                    Button(buttonTitle) {
                        coordinator.acknowledgePersistenceChanges()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(TBTheme.warning)
                    .controlSize(.small)
                    .fixedSize(horizontal: true, vertical: false)
                } else {
                    let total = sortedEntries.count
                    let statusText = lang == .polish
                        ? "\(total) \(L10n.polishPlural(total, one: "wpis zgodny", few: "wpisy zgodne", many: "wpisów zgodnych")) z bazą"
                        : "\(total) entries match baseline"
                    Text(statusText)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(TBTheme.good)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }
            }

            ForEach(visibleEntries) { entry in
                HStack(spacing: 10) {
                    Image(systemName: entry.isNewlyAddedOrChanged ? "exclamationmark.triangle.fill" : "checkmark.circle")
                        .foregroundStyle(entry.isNewlyAddedOrChanged ? TBTheme.warning : TBTheme.good)
                        .font(.system(size: 12))

                    Text(L10n.localizedPersistenceLocationType(entry.locationType, lang: lang))
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)
                        .frame(width: 175, alignment: .leading)

                    Text((entry.path as NSString).abbreviatingWithTildeInPath)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(entry.isNewlyAddedOrChanged ? TBTheme.warning : TBTheme.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    Text(persistenceStatus(entry, lang: lang))
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(entry.isNewlyAddedOrChanged ? TBTheme.warning : TBTheme.good)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .layoutPriority(1)
                }
                .padding(.vertical, 4)
                .padding(.horizontal, 6)
                .background(
                    entry.isNewlyAddedOrChanged ? TBTheme.warning.opacity(0.08) : Color.clear,
                    in: RoundedRectangle(cornerRadius: 6)
                )
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14, borderTint: changedCount > 0 ? TBTheme.warning.opacity(0.45) : TBTheme.glassBorder)
    }

    private func persistenceStatus(_ entry: PersistenceWatchEntry, lang: ResolvedLanguage) -> String {
        switch entry.availability {
        case .missing: return L10n.tr("MISSING", "BRAK", lang: lang)
        case .unreadable: return L10n.tr("UNREADABLE", "BRAK ODCZYTU", lang: lang)
        case nil:
            if entry.isNewlyAdded { return L10n.tr("NEW", "NOWY", lang: lang) }
            if entry.isNewlyAddedOrChanged { return L10n.tr("MODIFIED", "ZMIENIONO", lang: lang) }
            return L10n.tr("CLEAR", "OK", lang: lang)
        }
    }

    private func healthColor(_ health: IdentityHealth) -> Color {
        switch health {
        case .verified: return TBTheme.good
        case .notInstalled: return TBTheme.textMuted
        case .tamperedOrHijacked: return TBTheme.critical
        }
    }
}
