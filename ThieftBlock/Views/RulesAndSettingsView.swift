import AppKit
import ServiceManagement
import SwiftUI

private extension MonitorHealth {
    func badge(_ lang: ResolvedLanguage) -> String {
        switch self {
        case .paused: return L10n.tr("PAUSED", "WSTRZYMANY", lang: lang)
        case .unknown: return L10n.tr("UNKNOWN", "NIEZNANY", lang: lang)
        case .running: return L10n.tr("RUNNING", "DZIAŁA", lang: lang)
        case .degraded: return L10n.tr("DEGRADED", "OGRANICZONY", lang: lang)
        }
    }

    var tint: Color {
        switch self {
        case .paused, .unknown: return TBTheme.textMuted
        case .running: return TBTheme.good
        case .degraded: return TBTheme.warning
        }
    }
}

struct EngineStatusView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            engineLayersCard(lang: l10n.activeLanguage)
        }
    }

    private func engineLayersCard(lang: ResolvedLanguage) -> some View {
        let health = coordinator.monitorSnapshot()
        let scanner = health.scannerHealth()
        let lastScan = health.lastScan?.formatted(date: .omitted, time: .standard) ?? "—"

        return VStack(alignment: .leading, spacing: 14) {
            Text(L10n.tr("Monitoring status", "Stan monitorowania", lang: lang))
                .font(.headline)

            layerRow(
                icon: "cpu.fill",
                title: "Apple EndpointSecurity",
                detail: coordinator.endpointSecurityStatus.localizedDisplayTitle(lang: lang),
                badge: coordinator.endpointSecurityStatus.isKernelBlockingActive
                    ? L10n.tr("KERNEL PRE-OPEN", "BLOKADA JĄDRA", lang: lang)
                    : L10n.tr("INACTIVE", "NIEAKTYWNE", lang: lang),
                tint: coordinator.endpointSecurityStatus.isKernelBlockingActive ? TBTheme.good : TBTheme.textMuted
            )
            Divider().overlay(TBTheme.hairline)

            layerRow(
                icon: "terminal.fill",
                title: L10n.tr(
                    "Process and script monitoring",
                    "Monitorowanie procesów i skryptów",
                    lang: lang
                ),
                detail: L10n.tr(
                    "Checks commands and scripts on fork/exec. Fast reads may finish before suspension.",
                    "Sprawdza polecenia i skrypty przy fork/exec. Odczyt może zakończyć się przed wstrzymaniem.",
                    lang: lang
                ),
                badge: health.processes.badge(lang),
                tint: health.processes.tint
            )
            Divider().overlay(TBTheme.hairline)

            layerRow(
                icon: "waveform.path.ecg.rectangle.fill",
                title: L10n.tr(
                    "Open files and sockets",
                    "Otwarte pliki i gniazda",
                    lang: lang
                ),
                detail: L10n.tr(
                    "Last FD scan: \(lastScan) · VNode change watchers: \(health.watcherCount) · Unavailable: \(health.unavailableWatchers)",
                    "Ostatni skan FD: \(lastScan) · Czujki zmian VNode: \(health.watcherCount) · Niedostępne: \(health.unavailableWatchers)",
                    lang: lang
                ),
                badge: scanner.badge(lang),
                tint: scanner.tint
            )
            Divider().overlay(TBTheme.hairline)

            HStack(spacing: 12) {
                Image(systemName: coordinator.hasFullDiskAccess ? "externaldrive.fill.badge.checkmark" : "externaldrive.fill.badge.exclamationmark")
                    .font(.system(size: 18))
                    .foregroundStyle(.secondary)
                    .frame(width: 28)

                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.tr("Full Disk Access", "Pełny dostęp do dysku", lang: lang))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text(
                        coordinator.hasFullDiskAccess
                            ? L10n.tr(
                                "Directory probe passed. This does not verify access to every vault.",
                                "Test katalogu powiódł się. Nie potwierdza to dostępu do każdego sejfu.",
                                lang: lang
                            )
                            : L10n.tr(
                                "Directory access not confirmed. Some vaults may be inaccessible.",
                                "Nie potwierdzono dostępu do katalogu. Część sejfów może być niedostępna.",
                                lang: lang
                            )
                    )
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                if !coordinator.hasFullDiskAccess {
                    Button(L10n.tr("Open Privacy Settings", "Otwórz ustawienia prywatności", lang: lang)) {
                        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
                            NSWorkspace.shared.open(url)
                        }
                    }
                    .buttonStyle(.bordered)
                    .fixedSize(horizontal: true, vertical: false)
                }
                ProtectionStatusBadge(
                    title: coordinator.hasFullDiskAccess
                        ? L10n.tr("Probe passed", "Test zaliczony", lang: lang)
                        : L10n.tr("Unconfirmed", "Niepotwierdzony", lang: lang),
                    tint: coordinator.hasFullDiskAccess ? TBTheme.good : TBTheme.warning
                )
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private func layerRow(icon: String, title: String, detail: String, badge: String, tint: Color) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 17))
                .foregroundStyle(.secondary)
                .frame(width: 28)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                Text(detail)
                    .font(.callout)
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            ProtectionStatusBadge(title: badge, tint: tint)
        }
    }

}

public struct RulesAndSettingsView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @State private var showingAddRuleSheet = false
    @State private var showingLearningResetSheet = false

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        let rules = coordinator.selectedTab == .rules
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text((rules ? ControlCenterTab.rules : .settings).localizedTitle(lang: lang))
                    .font(.title.bold())
                if rules {
                    trustRulesCard(lang: lang)
                    mutedAlertsCard(lang: lang)
                } else {
                    preferencesCard(lang: lang)
                    if let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String,
                       let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String {
                        Text("ThieftBlock \(version) (\(build))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .frame(maxWidth: rules ? .infinity : 780, alignment: .leading)
            .padding(24)
        }
        .sheet(isPresented: $showingAddRuleSheet) {
            ManualTrustRuleSheet(coordinator: coordinator, isPresented: $showingAddRuleSheet)
        }
        .sheet(isPresented: $showingLearningResetSheet) {
            LearningResetSheet(coordinator: coordinator, isPresented: $showingLearningResetSheet, lang: lang)
        }
    }

    private func preferencesCard(lang: ResolvedLanguage) -> some View {
        let systemDetected = LocalizationManager.detectSystemLanguage()

        return VStack(alignment: .leading, spacing: 14) {
            // Interface Language Selector (defaults to Automatic macOS System Language)
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.tr("Interface Language", "Język interfejsu", lang: lang))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(
                        L10n.tr(
                            "Automatically follows your macOS language by default, or lets you pin English or Polish.",
                            "Domyślnie dopasowuje się automatycznie do języka systemu macOS lub pozwala wybrać Polski / English.",
                            lang: lang
                        )
                    )
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Picker(L10n.tr("Language", "Język", lang: lang), selection: $coordinator.appLanguage) {
                    ForEach(AppLanguage.allCases) { option in
                        Text(option.pickerTitle(in: lang, systemDetected: systemDetected))
                            .tag(option)
                    }
                }
                .labelsHidden()
                .frame(width: 265)
                .layoutPriority(1)
            }

            Divider().overlay(TBTheme.hairline)

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.tr("Activity Log Retention", "Przechowywanie dziennika aktywności", lang: lang))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(
                        L10n.tr(
                            "Shortening retention deletes older history. Pending decisions are kept until resolved.",
                            "Skrócenie okresu usuwa starszą historię. Oczekujące decyzje pozostają w dzienniku do rozstrzygnięcia.",
                            lang: lang
                        )
                    )
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                VStack(alignment: .trailing, spacing: 6) {
                    Picker(L10n.tr("Activity retention", "Okres przechowywania aktywności", lang: lang),
                           selection: Binding(
                               get: { coordinator.activityLogRetention },
                               set: { coordinator.requestActivityLogRetentionChange($0, triggerEvent: NSApp.currentEvent) }
                           )) {
                        ForEach(ActivityLogRetention.allCases, id: \.self) { retention in
                            Text(retention.title(lang: lang)).tag(retention)
                        }
                    }
                    .labelsHidden()
                    ActivityLogPurgeButton(coordinator: coordinator, lang: lang)
                }
                .frame(width: 265)
                .layoutPriority(1)
            }

            Divider().overlay(TBTheme.hairline)

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.tr("Unattended Held Processes", "Nierozstrzygnięte wstrzymane procesy", lang: lang))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(
                        L10n.tr(
                            "Keep suspended processes waiting indefinitely, or automatically terminate (SIGKILL) unanswered holds so background locks are released.",
                            "Pozostaw wstrzymane procesy do decyzji bez limitu czasu lub automatycznie kończ (SIGKILL) nierozstrzygnięte wstrzymania, zwalniając blokady plików.",
                            lang: lang
                        )
                    )
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(3)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Picker(
                    L10n.tr("Unattended hold timeout", "Limit czasu wstrzymania", lang: lang),
                    selection: Binding(
                        get: { coordinator.unattendedHoldTimeout },
                        set: { coordinator.requestUnattendedHoldTimeoutChange($0, triggerEvent: NSApp.currentEvent) }
                    )
                ) {
                    ForEach(UnattendedHoldTimeout.allCases) { option in
                        Text(option.localizedTitle(lang: lang)).tag(option)
                    }
                }
                .labelsHidden()
                .frame(width: 265)
                .layoutPriority(1)
            }

            Divider().overlay(TBTheme.hairline)

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(
                        L10n.tr(
                            "Launch at Login",
                            "Uruchamiaj przy logowaniu",
                            lang: lang
                        )
                    )
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(coordinator.launchAtLoginStatusNote)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Toggle(L10n.tr("Launch at Login", "Uruchamiaj przy logowaniu", lang: lang), isOn: Binding(
                    get: { coordinator.launchAtLoginEnabled },
                    set: { coordinator.setLaunchAtLoginEnabled($0, triggerEvent: NSApp.currentEvent) }
                ))
                .toggleStyle(.switch)
                .labelsHidden()
                .layoutPriority(1)
            }

            Divider().overlay(TBTheme.hairline)

            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(
                            L10n.tr(
                                "Learning Mode & Rule Baseline",
                                "Tryb nauki i baza reguł",
                                lang: lang
                            )
                        )
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)

                        if coordinator.isLearningModeActive {
                            ProtectionStatusBadge(
                                title: L10n.tr("Active", "Aktywny", lang: lang),
                                tint: TBTheme.accent
                            )
                        } else if coordinator.isLearningReviewPending {
                            ProtectionStatusBadge(
                                title: L10n.tr("Review Ready", "Do przeglądu", lang: lang),
                                tint: TBTheme.good
                            )
                        }
                    }

                    Text(
                        L10n.tr(
                            "Observe your normal workflow without holds, or clear existing custom rules and learn a fresh least-privilege baseline from scratch.",
                            "Obserwuj codzienną pracę bez wstrzymań lub wyczyść istniejące reguły użytkownika i zbuduj nową bazę reguł od zera.",
                            lang: lang
                        )
                    )
                    .font(.callout)
                    .foregroundStyle(TBTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                VStack(alignment: .trailing, spacing: 6) {
                    Button {
                        coordinator.selectedTab = .learning
                    } label: {
                        Text(
                            coordinator.isLearningReviewPending
                                ? L10n.tr("Review Learned Rules…", "Przejrzyj wykryte reguły…", lang: lang)
                                : L10n.tr("Open Learning Mode…", "Otwórz Tryb nauki…", lang: lang)
                        )
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button {
                        showingLearningResetSheet = true
                    } label: {
                        Text(
                            L10n.tr(
                                "Reset Rules & Learn from Scratch…",
                                "Wyczyść reguły i ucz się od nowa…",
                                lang: lang
                            )
                        )
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .layoutPriority(1)
            }

            Divider().overlay(TBTheme.hairline)

            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(
                            L10n.tr(
                                "Self-Guard (Automatic Recovery)",
                                "Self-Guard (Automatyczny restart)",
                                lang: lang
                            )
                        )
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(1)

                        ProtectionStatusBadge(
                            title: coordinator.selfGuardStatus.localizedBadge(lang: lang),
                            tint: selfGuardStatusTint
                        )
                    }

                    Text(coordinator.selfGuardStatus.localizedSummary(lang: lang))
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)

                    Text(L10n.tr(
                        "Self-Guard can restart ThieftBlock after a crash or force quit. It cannot prevent SIGKILL. File access during recovery may go undetected.",
                        "Self-Guard może ponownie uruchomić ThieftBlock po awarii lub wymuszonym zamknięciu. Nie może zablokować SIGKILL. Dostęp do plików podczas przerwy może pozostać niewykryty.",
                        lang: lang
                    ))
                    .font(.callout)
                    .foregroundStyle(TBTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)

                    if let err = coordinator.lastSelfGuardError {
                        Text(err.localizedMessage(lang: lang))
                            .font(.callout)
                            .foregroundStyle(TBTheme.critical)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                HStack(spacing: 8) {
                    if case .degraded = coordinator.selfGuardStatus {
                        Button(L10n.tr("Repair…", "Napraw…", lang: lang)) {
                            Task { @MainActor in
                                await coordinator.repairSelfGuardDaemon()
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                    }

                    Toggle(L10n.tr("Self-Guard", "Self-Guard", lang: lang), isOn: Binding(
                        get: { coordinator.selfGuardEnabled },
                        set: { newValue in
                            let triggerEvent = NSApp.currentEvent
                            Task { @MainActor in
                                await coordinator.setSelfGuardEnabled(newValue, triggerEvent: triggerEvent)
                            }
                        }
                    ))
                    .toggleStyle(.switch)
                    .labelsHidden()
                    .disabled(coordinator.selfGuardStatus == .transitioning)
                }
                .layoutPriority(1)
            }
            .onAppear {
                coordinator.refreshSelfGuardStatus()
            }

            Divider().overlay(TBTheme.hairline)

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.tr("Confirm Before Quitting ThieftBlock", "Potwierdzaj przed zamknięciem ThieftBlock", lang: lang))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(
                        coordinator.selfGuardEnabled
                            ? L10n.tr(
                                "Always enforced with Touch ID / macOS password while Self-Guard is active.",
                                "Zawsze wymuszane z weryfikacją Touch ID / hasła macOS, gdy Self-Guard jest aktywny.",
                                lang: lang
                            )
                            : L10n.tr(
                                "Shows a confirmation prompt before disarming protection and exiting the menu bar tray.",
                                "Wyświetla okno potwierdzenia przed wyłączeniem ochrony i zamknięciem ikony w pasku menu.",
                                lang: lang
                            )
                    )
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Toggle(
                    L10n.tr("Confirm before quitting", "Potwierdzaj przed zamknięciem", lang: lang),
                    isOn: coordinator.selfGuardEnabled ? .constant(true) : $coordinator.confirmBeforeQuit
                )
                    .toggleStyle(.switch)
                    .labelsHidden()
                    .disabled(coordinator.selfGuardEnabled)
                    .layoutPriority(1)
            }

            Divider().overlay(TBTheme.hairline)

            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(
                        L10n.tr(
                            "Automatically Check & Download Signed Updates",
                            "Automatycznie sprawdzaj i pobieraj podpisane aktualizacje",
                            lang: lang
                        )
                    )
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(coordinator.autoUpdateStatus.localizedSummaryText(lang: lang))
                        .font(.callout)
                        .foregroundStyle(updateStatusTint)
                        .lineLimit(3)
                        .truncationMode(.tail)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(L10n.tr("Installation requires your approval.", "Instalacja wymaga Twojej zgody.", lang: lang))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .help(coordinator.updateManifestFeedURLString)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                HStack(spacing: 8) {
                    if case .error = coordinator.autoUpdateStatus,
                       coordinator.lastAutoUpdateError?.requiresAppManagementSettings == true {
                        Button(L10n.tr("App Management", "Zarządzanie aplikacjami", lang: lang)) {
                            coordinator.openAppManagementPrivacySettings()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                    }

                    if case .error = coordinator.autoUpdateStatus, coordinator.hasStagedVerifiedUpdate {
                        Button(L10n.tr("Show in Finder", "Pokaż w Finderze", lang: lang)) {
                            coordinator.revealStagedUpdateInFinder()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)

                        Button(L10n.tr("Install & Restart", "Zainstaluj i uruchom ponownie", lang: lang)) {
                            coordinator.installStagedUpdateNow()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                    } else if case .deferredPendingHeldAlerts = coordinator.autoUpdateStatus {
                        Button(L10n.tr("Install & Restart", "Zainstaluj i uruchom ponownie", lang: lang)) {
                            coordinator.installStagedUpdateNow()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                    } else if case .readyToInstall = coordinator.autoUpdateStatus {
                        Button(L10n.tr("Install & Restart", "Zainstaluj i uruchom ponownie", lang: lang)) {
                            coordinator.installStagedUpdateNow()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                    } else {
                        Button(L10n.tr("Check Now", "Sprawdź teraz", lang: lang)) {
                            coordinator.checkForUpdates(userInitiated: true)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                        .disabled(coordinator.autoUpdateStatus == .checking)
                    }

                    Spacer()
                    Toggle(L10n.tr("Automatic updates", "Automatyczne aktualizacje", lang: lang), isOn: $coordinator.autoUpdateEnabled)
                        .toggleStyle(.switch)
                        .labelsHidden()
                }
                .frame(maxWidth: .infinity)
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private var selfGuardStatusTint: Color {
        switch coordinator.selfGuardStatus {
        case .active:
            return TBTheme.good
        case .pausedUntilNextLaunch, .transitioning:
            return TBTheme.warning
        case .degraded:
            return TBTheme.critical
        case .disabled:
            return TBTheme.textMuted
        }
    }

    private var updateStatusTint: Color {
        switch coordinator.autoUpdateStatus {
        case .error:
            return TBTheme.critical
        case .upToDate, .readyToInstall, .installing:
            return TBTheme.good
        case .downloading, .verifyingSignature, .updateAvailable, .deferredPendingHeldAlerts:
            return TBTheme.warning
        case .idle, .checking:
            return TBTheme.textSecondary
        }
    }

    private func trustRulesCard(lang: ResolvedLanguage) -> some View {
        let displayRules = coordinator.trustRules.filter { $0.allowedPID == nil }

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(
                    L10n.tr(
                        "Allow and deny rules (\(displayRules.count))",
                        "Reguły dostępu i blokady (\(displayRules.count))",
                        lang: lang
                    )
                )
                    .font(.headline)
                Spacer()
                if !displayRules.isEmpty {
                    Button(L10n.tr("Purge Expired", "Usuń wygasłe", lang: lang)) {
                        coordinator.purgeExpiredRules()
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11, design: .monospaced))
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .foregroundStyle(TBTheme.accent)
                }
                Button {
                    showingAddRuleSheet = true
                } label: {
                    Label(L10n.tr("Add Rule…", "Dodaj regułę…", lang: lang), systemImage: "plus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if displayRules.isEmpty {
                Text(
                    L10n.tr(
                        "No custom rules. Approvals and blocks you create in alerts will appear here.",
                        "Brak własnych reguł. Tutaj pojawią się zezwolenia i blokady utworzone w alertach.",
                        lang: lang
                    )
                )
                    .font(.body)
                    .foregroundStyle(TBTheme.textSecondary)
                    .padding(.vertical, 10)
            } else {
                ForEach(displayRules) { rule in
                    let targetVaultDisplay: String = {
                        guard let vid = rule.vaultID else {
                            return L10n.tr("All Vaults", "Wszystkie sejfy", lang: lang)
                        }
                        let rawName = coordinator.vaults.first(where: { $0.id == vid })?.name ?? vid
                        return L10n.localizedVaultName(id: vid, fallbackName: rawName, lang: lang)
                    }()

                    HStack(spacing: 12) {
                        Text(rule.action.localizedTitle(lang: lang).uppercased())
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(rule.action == .allow ? TBTheme.good : TBTheme.critical)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background((rule.action == .allow ? TBTheme.good : TBTheme.critical).opacity(0.15), in: RoundedRectangle(cornerRadius: 6))

                        VStack(alignment: .leading, spacing: 2) {
                            let primaryTitle: String = {
                                if let ws = rule.workspaceScope,
                                   ws.allowDescendantToolsOfIdentifiedAgent,
                                   let agentName = ws.attributedAgentName {
                                    return "\(agentName) → \(targetVaultDisplay)"
                                }
                                if let script = rule.pinnedScriptPath, !script.isEmpty {
                                    return "\(rule.processName) (\(ProcessInspector.fastLastPathComponent(script))) → \(targetVaultDisplay)"
                                }
                                return "\(rule.processName) → \(targetVaultDisplay)"
                            }()
                            Text(primaryTitle)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(TBTheme.textPrimary)
                                .lineLimit(1)
                            let subtitleText: String = {
                                if let ws = rule.workspaceScope {
                                    if ws.allowDescendantToolsOfIdentifiedAgent {
                                        return ws.scopeSummary(lang: lang)
                                    }
                                    return "\(ws.scopeSummary(lang: lang)) → \(rule.executablePath)"
                                }
                                if let lookup = rule.keychainLookup {
                                    if let agent = lookup.sessionAnchor {
                                        return "\(agent.name) (PID \(agent.pid)) → \(lookup.caller.name) → \(rule.executablePath)"
                                    }
                                    return "\(lookup.caller.name) (PID \(lookup.caller.pid)) → \(rule.executablePath)"
                                }
                                if let script = rule.pinnedScriptPath, !script.isEmpty {
                                    let shortScript = (script as NSString).abbreviatingWithTildeInPath
                                    return "\(rule.executablePath) · \(shortScript)"
                                }
                                return rule.executablePath
                            }()
                            Text(subtitleText)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            if rule.hitCount > 0 {
                                let lastText = rule.lastMatchedAt.map {
                                    $0.formatted(date: .abbreviated, time: .shortened)
                                } ?? "—"
                                Text(
                                    L10n.tr(
                                        "Matches: \(rule.hitCount) · Last: \(lastText)",
                                        "Dopasowania: \(rule.hitCount) · Ostatnio: \(lastText)",
                                        lang: lang
                                    )
                                )
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(TBTheme.textMuted)
                                .lineLimit(1)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        if rule.isBlockedInterpreterAllow {
                            Text(L10n.tr("Inactive: interpreter", "Nieaktywna: interpreter", lang: lang))
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.warning)
                        } else if (rule.keychainLookup != nil || rule.workspaceScope?.isSessionBound == true) && rule.expiresAt == nil {
                            Text(RuleDuration.session.localizedTitle(lang: lang))
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                        } else if let exp = rule.expiresAt {
                            Text(
                                L10n.tr(
                                    "Expires \(exp.formatted(date: .omitted, time: .shortened))",
                                    "Wygasa \(exp.formatted(date: .omitted, time: .shortened))",
                                    lang: lang
                                )
                            )
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textMuted)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                        } else {
                            Text(L10n.tr("Permanent", "Stała", lang: lang))
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textMuted)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                        }

                        Button {
                            coordinator.removeTrustRule(id: rule.id, triggerEvent: NSApp.currentEvent)
                        } label: {
                            Image(systemName: "trash")
                                .foregroundStyle(TBTheme.critical)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.vertical, 6)
                    Divider().overlay(TBTheme.hairline)
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private func mutedAlertsCard(lang: ResolvedLanguage) -> some View {
        let muted = coordinator.mutedAlerts

        return VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(
                    L10n.tr(
                        "Muted alert-only notifications (\(muted.count))",
                        "Wyciszone powiadomienia 'tylko alert' (\(muted.count))",
                        lang: lang
                    )
                )
                    .font(.headline)
                Text(
                    L10n.tr(
                        "Silences non-blocking 'alert only' popups (such as unknown-reader access time changes). Active process holds and blocks always alert.",
                        "Wycisza nieblokujące okna 'tylko alert' (np. zmiany czasu dostępu bez znanego procesu). Wstrzymania i blokady procesów zawsze wyświetlają alert.",
                        lang: lang
                    )
                )
                    .font(.callout)
                    .foregroundStyle(TBTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if muted.isEmpty {
                Text(
                    L10n.tr(
                        "No muted alerts. Alert-only notifications you mute from an alert popup or Activity will appear here.",
                        "Brak wyciszonych alertów. Tutaj pojawią się powiadomienia 'tylko alert' wyciszone w oknie alertu lub w Aktywności.",
                        lang: lang
                    )
                )
                    .font(.body)
                    .foregroundStyle(TBTheme.textSecondary)
                    .padding(.vertical, 10)
            } else {
                ForEach(muted) { rule in
                    let vaultDisplay: String = {
                        let rawName = coordinator.vaults.first(where: { $0.id == rule.vaultID })?.name ?? rule.vaultName
                        return L10n.localizedVaultName(id: rule.vaultID, fallbackName: rawName, lang: lang)
                    }()

                    HStack(spacing: 12) {
                        Text(L10n.tr("MUTED", "WYCISZONO", lang: lang))
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(TBTheme.warning)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(TBTheme.warning.opacity(0.15), in: RoundedRectangle(cornerRadius: 6))

                        VStack(alignment: .leading, spacing: 2) {
                            let primaryTitle: String = {
                                if rule.scope == .targetPath, let path = rule.targetPath, !path.isEmpty {
                                    let shortTarget = AccessEvent.shortTargetLabel(for: path)
                                    if !shortTarget.isEmpty && shortTarget != vaultDisplay {
                                        return "\(vaultDisplay) · \(shortTarget)"
                                    }
                                }
                                return L10n.tr(
                                    "\(vaultDisplay) — All alert-only notifications",
                                    "\(vaultDisplay) — Wszystkie powiadomienia 'tylko alert'",
                                    lang: lang
                                )
                            }()
                            Text(primaryTitle)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(TBTheme.textPrimary)
                                .lineLimit(1)

                            let subtitleText: String = {
                                if rule.scope == .targetPath, let path = rule.targetPath, !path.isEmpty {
                                    return (path as NSString).abbreviatingWithTildeInPath
                                }
                                return L10n.tr(
                                    "Entire vault (alert-only / unknown reader)",
                                    "Cały sejf (tylko alert / nieznany czytelnik)",
                                    lang: lang
                                )
                            }()
                            Text(subtitleText)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        Text(L10n.tr("Permanent", "Stałe", lang: lang))
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(TBTheme.textMuted)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)

                        Button {
                            coordinator.removeMutedAlert(id: rule.id)
                        } label: {
                            Image(systemName: "trash")
                                .foregroundStyle(TBTheme.critical)
                        }
                        .buttonStyle(.plain)
                        .help(L10n.tr("Unmute alert", "Przywróć alert", lang: lang))
                    }
                    .padding(.vertical, 6)
                    Divider().overlay(TBTheme.hairline)
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }
}

private struct ManualTrustRuleSheet: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @Binding var isPresented: Bool
    @ObservedObject private var l10n = LocalizationManager.shared

    @State private var targetPath = ""
    @State private var cachedCandidate: ProtectionCoordinator.ManualRuleCandidateInspection?
    @State private var selectedAction: RuleAction = .allow
    @State private var selectedVaultID = "__all__"
    @State private var selectedDuration: RuleDuration = .forever
    @State private var errorMessage: String?

    private var eligibleVaults: [ProtectedVault] {
        coordinator.vaults.filter { $0.category != .agentWorkspace }
    }

    var body: some View {
        let lang = l10n.activeLanguage
        let candidate = cachedCandidate
        let selectedVaultIsCanary = coordinator.vaults.first(where: { $0.id == selectedVaultID })?.category == .canaryTrap
        let allowsAllVaults = selectedAction == .deny || (candidate?.canAllowAllVaults ?? true)
        let allowsPermanent = selectedAction == .deny || (!selectedVaultIsCanary && (candidate?.canCreatePermanentAllow ?? true))

        VStack(alignment: .leading, spacing: 14) {
            Text(L10n.tr("Add Custom Access Rule", "Dodaj własną regułę dostępu", lang: lang))
                .font(.title3.bold())
                .foregroundStyle(TBTheme.textPrimary)

            Text(
                L10n.tr(
                    "Choose a macOS application (.app), CLI executable, or #! script file to pre-authorize or permanently block.",
                    "Wybierz aplikację macOS (.app), program CLI lub skrypt #!, aby z góry zezwolić na dostęp lub trwale go zablokować.",
                    lang: lang
                )
            )
            .font(.callout)
            .foregroundStyle(TBTheme.textSecondary)
            .fixedSize(horizontal: false, vertical: true)

            VStack(alignment: .leading, spacing: 6) {
                Text(L10n.tr("Application or Executable", "Aplikacja lub plik wykonywalny", lang: lang))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(TBTheme.textSecondary)
                HStack(spacing: 8) {
                    TextField("/Applications/App.app or /opt/homebrew/bin/tool", text: $targetPath)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 12, design: .monospaced))
                        .onChange(of: targetPath) { _, _ in
                            errorMessage = nil
                            reconcileOptionsWithCandidate()
                        }
                    Button(L10n.tr("Browse…", "Wybierz…", lang: lang)) {
                        chooseTargetViaOpenPanel(lang: lang)
                    }
                    .buttonStyle(.bordered)
                }

                if let candidate {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("\(candidate.processName) · \(candidate.signature.localizedStatusBadge(lang: lang))")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(TBTheme.textPrimary)
                        Text(candidate.resolvedExecutablePath)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(TBTheme.textSecondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        if let script = candidate.pinnedScriptPath {
                            Text(
                                L10n.tr(
                                    "Pinned script: \((script as NSString).abbreviatingWithTildeInPath) (SHA-256 verified)",
                                    "Przypięty skrypt: \((script as NSString).abbreviatingWithTildeInPath) (weryfikacja SHA-256)",
                                    lang: lang
                                )
                            )
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(TBTheme.accent)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        } else if candidate.isBareInterpreter && selectedAction == .allow {
                            Text(
                                L10n.tr(
                                    "Interpreter runtime: select a specific #! script file for permanent trust, or use a timed rule.",
                                    "Interpreter: wybierz konkretny plik skryptu #! dla stałego zaufania lub użyj reguły czasowej.",
                                    lang: lang
                                )
                            )
                            .font(.caption)
                            .foregroundStyle(TBTheme.warning)
                            .fixedSize(horizontal: false, vertical: true)
                        } else if candidate.isGenericSystemUtility && selectedAction == .allow {
                            Text(
                                L10n.tr(
                                    "Generic system file/network utility: permanent or All Vaults trust is disabled; use a timed vault-scoped rule.",
                                    "Ogólne narzędzie systemowe/sieciowe: stałe zaufanie i zakres 'Wszystkie sejfy' są wyłączone; użyj reguły czasowej dla konkretnego sejfu.",
                                    lang: lang
                                )
                            )
                            .font(.caption)
                            .foregroundStyle(TBTheme.warning)
                            .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(TBTheme.panel, in: RoundedRectangle(cornerRadius: 8))
                }
            }

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(L10n.tr("Action", "Działanie", lang: lang))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(TBTheme.textSecondary)
                    Picker("", selection: $selectedAction) {
                        ForEach(RuleAction.allCases, id: \.self) { action in
                            Text(action.localizedTitle(lang: lang)).tag(action)
                        }
                    }
                    .labelsHidden()
                    .onChange(of: selectedAction) { _, _ in reconcileOptionsWithCandidate() }
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(L10n.tr("Vault Scope", "Zakres sejfu", lang: lang))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(TBTheme.textSecondary)
                    Picker("", selection: $selectedVaultID) {
                        if allowsAllVaults {
                            Text(L10n.tr("All Vaults", "Wszystkie sejfy", lang: lang)).tag("__all__")
                        }
                        ForEach(eligibleVaults) { vault in
                            Text(L10n.localizedVaultName(id: vault.id, fallbackName: vault.name, lang: lang))
                                .tag(vault.id)
                        }
                    }
                    .labelsHidden()
                    .onChange(of: selectedVaultID) { _, newID in
                        if selectedAction == .allow,
                           selectedDuration == .forever,
                           coordinator.vaults.first(where: { $0.id == newID })?.category == .canaryTrap {
                            selectedDuration = .oneHour
                        }
                    }
                }

                if selectedAction == .allow {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(L10n.tr("Duration", "Czas trwania", lang: lang))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(TBTheme.textSecondary)
                        Picker("", selection: $selectedDuration) {
                            if allowsPermanent {
                                Text(RuleDuration.forever.localizedTitle(lang: lang)).tag(RuleDuration.forever)
                            }
                            Text(RuleDuration.oneHour.localizedTitle(lang: lang)).tag(RuleDuration.oneHour)
                            Text(RuleDuration.fifteenMinutes.localizedTitle(lang: lang)).tag(RuleDuration.fifteenMinutes)
                            Text(RuleDuration.fiveMinutes.localizedTitle(lang: lang)).tag(RuleDuration.fiveMinutes)
                        }
                        .labelsHidden()
                    }
                }
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(TBTheme.critical)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Spacer()
                Button(L10n.tr("Cancel", "Anuluj", lang: lang)) {
                    isPresented = false
                }
                .buttonStyle(.bordered)

                Button(L10n.tr("Add Rule", "Dodaj regułę", lang: lang)) {
                    errorMessage = nil
                    let vaultParam: String? = (selectedVaultID == "__all__") ? nil : selectedVaultID
                    _ = coordinator.addManualTrustRule(
                        rawPath: targetPath,
                        action: selectedAction,
                        vaultID: vaultParam,
                        duration: selectedAction == .allow ? selectedDuration : .forever,
                        triggerEvent: NSApp.currentEvent,
                        onCompletion: { ok in
                            if ok {
                                isPresented = false
                            } else {
                                errorMessage = L10n.tr(
                                    "Could not add rule. Verify the selected executable path, scope, and Self-Guard authorization.",
                                    "Nie udało się dodać reguły. Sprawdź ścieżkę programu, wybrany sejf oraz autoryzację Self-Guard.",
                                    lang: lang
                                )
                            }
                        }
                    )
                }
                .buttonStyle(.borderedProminent)
                .disabled(candidate == nil)
            }
        }
        .padding(20)
        .frame(width: 520)
        .onAppear {
            if selectedVaultID == "__all__", let first = eligibleVaults.first {
                selectedVaultID = first.id
            }
            if !targetPath.isEmpty {
                reconcileOptionsWithCandidate()
            }
        }
    }

    private func reconcileOptionsWithCandidate() {
        cachedCandidate = coordinator.inspectManualRuleCandidate(rawPath: targetPath)
        guard let candidate = cachedCandidate else { return }
        if selectedAction == .allow {
            if !candidate.canAllowAllVaults && selectedVaultID == "__all__",
               let first = eligibleVaults.first {
                selectedVaultID = first.id
            }
            if !candidate.canCreatePermanentAllow && selectedDuration == .forever {
                selectedDuration = .oneHour
            }
        }
    }

    private func chooseTargetViaOpenPanel(lang: ResolvedLanguage) {
        let panel = NSOpenPanel()
        panel.title = L10n.tr("Choose Application or Executable", "Wybierz aplikację lub plik wykonywalny", lang: lang)
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        if panel.runModal() == .OK, let url = panel.url {
            targetPath = url.path
            reconcileOptionsWithCandidate()
        }
    }
}
