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

public struct RulesAndSettingsView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        return ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(L10n.tr("Rules & macOS Security Engine", "Reguły i silnik bezpieczeństwa macOS", lang: lang))
                        .font(.system(size: 23, weight: .bold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text(
                        L10n.tr(
                            "Review protection status and manage trust exceptions, language, and login startup",
                            "Sprawdź stan ochrony i zarządzaj wyjątkami zaufania, językiem interfejsu i autostartem",
                            lang: lang
                        )
                    )
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.9)
                }

                // 1. macOS Native Defense Engine Status
                TimelineView(.periodic(from: .now, by: 1)) { _ in
                    engineLayersCard(lang: lang)
                }

                // 2. Global Protection Mode, Language & Tray Preferences
                preferencesCard(lang: lang)

                // 3. Active User Trust & Deny Rules
                trustRulesCard(lang: lang)
            }
            .padding(24)
        }
    }

    private func engineLayersCard(lang: ResolvedLanguage) -> some View {
        let health = coordinator.monitorSnapshot()
        let scanner = health.scannerHealth()
        let lastScan = health.lastScan?.formatted(date: .omitted, time: .standard) ?? "—"

        return VStack(alignment: .leading, spacing: 14) {
            Text(L10n.tr("MACOS NATIVE PROTECTION LAYERS", "NATYWNE WARSTWY OCHRONY MACOS", lang: lang))
                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                .tracking(1.0)
                .foregroundStyle(TBTheme.textMuted)

            layerRow(
                icon: "cpu.fill",
                title: "Apple EndpointSecurity Framework (ES_EVENT_TYPE_AUTH_OPEN)",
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
                    "XNU EVFILT_PROC Fork/Exec + Script & Symlink Analyzer + APFS Atime Sentinel",
                    "XNU EVFILT_PROC Fork/Exec + Analizator skryptów i dowiązań + Strażnik APFS Atime",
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
                    "Darwin VNode kqueue + libproc FD & CLI Inspector",
                    "Darwin VNode kqueue + Inspektor deskryptorów libproc, CLI i SSH_AUTH_SOCK",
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

            layerRow(
                icon: "pause.circle.fill",
                title: L10n.tr(
                    "POSIX SIGSTOP Process Hold & SIGCONT / SIGKILL Gate",
                    "Bramka wstrzymywania procesów POSIX SIGSTOP oraz SIGCONT / SIGKILL",
                    lang: lang
                ),
                detail: L10n.tr(
                    "In Armed mode, attempts to hold unauthorized processes for your decision",
                    "W trybie uzbrojonym próbuje wstrzymać nieautoryzowane procesy do czasu Twojej decyzji",
                    lang: lang
                ),
                badge: coordinator.globalMode.localizedShortLabel(lang: lang).uppercased(),
                tint: coordinator.globalMode == .disabled ? TBTheme.textMuted : TBTheme.good
            )
            Divider().overlay(TBTheme.hairline)

            HStack(spacing: 12) {
                Image(systemName: coordinator.hasFullDiskAccess ? "externaldrive.fill.badge.checkmark" : "externaldrive.fill.badge.exclamationmark")
                    .font(.system(size: 18))
                    .foregroundStyle(coordinator.hasFullDiskAccess ? TBTheme.good : TBTheme.warning)
                    .frame(width: 28)

                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.tr("macOS Full Disk Access (TCC Permission)", "Pełny dostęp do dysku macOS (uprawnienie TCC)", lang: lang))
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
                        .font(.system(size: 11, design: .monospaced))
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
                } else {
                    Text(L10n.tr("GRANTED", "PRZYZNANO", lang: lang))
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(TBTheme.good)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private func layerRow(icon: String, title: String, detail: String, badge: String, tint: Color) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 17))
                .foregroundStyle(tint)
                .frame(width: 28)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                Text(detail)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Text(badge)
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundStyle(tint)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .layoutPriority(1)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 6))
        }
    }

    private func preferencesCard(lang: ResolvedLanguage) -> some View {
        let systemDetected = LocalizationManager.detectSystemLanguage()
        var logCapChoices = ProtectionCoordinator.supportedMaxAccessLogEventLimits
        if !logCapChoices.contains(coordinator.maxAccessLogEvents) {
            logCapChoices.append(coordinator.maxAccessLogEvents)
            logCapChoices.sort()
        }

        return VStack(alignment: .leading, spacing: 14) {
            Text(L10n.tr("TRAY, LANGUAGE & ENFORCEMENT PREFERENCES", "PREFERENCJE ZASOBNIKA, JĘZYKA I OCHRONY", lang: lang))
                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                .tracking(1.0)
                .foregroundStyle(TBTheme.textMuted)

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
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Picker("", selection: $coordinator.appLanguage) {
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
                    Text(L10n.tr("Default Enforcement Policy", "Domyślny tryb egzekwowania ochrony", lang: lang))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(
                        L10n.tr(
                            "Armed requests a hold and prompts you. Strict requests termination. Neither guarantees prevention.",
                            "Tryb uzbrojony żąda wstrzymania i pyta o decyzję, a ścisły żąda zakończenia. Brak gwarancji blokady.",
                            lang: lang
                        )
                    )
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Picker("", selection: Binding(
                    get: { coordinator.globalMode },
                    set: { coordinator.setGlobalProtectionMode($0) }
                )) {
                    ForEach(VaultProtectionMode.allCases) { mode in
                        Text(mode.localizedTitle(lang: lang)).tag(mode)
                    }
                }
                .labelsHidden()
                .frame(width: 265)
                .layoutPriority(1)
            }

            Divider().overlay(TBTheme.hairline)

            // Activity Log Retention Limit (max 3 days or N events, ring-buffer overwrite)
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.tr("Activity Log Retention Limit", "Limit pamięci dziennika dostępu", lang: lang))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(
                        L10n.tr(
                            "Keeps events for at most 3 days or up to the chosen limit, automatically overwriting oldest entries.",
                            "Przechowuje zdarzenia maksymalnie przez 3 dni lub do wybranego limitu, nadpisując najstarsze wpisy.",
                            lang: lang
                        )
                    )
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Picker("", selection: $coordinator.maxAccessLogEvents) {
                    ForEach(logCapChoices, id: \.self) { limit in
                        Text(
                            L10n.tr(
                                "\(limit) events · max 3 days",
                                "\(limit) zdarzeń · maks. 3 dni",
                                lang: lang
                            )
                        )
                        .tag(limit)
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
                            "Start ThieftBlock Automatically When macOS Starts",
                            "Uruchamiaj ThieftBlock automatycznie wraz ze startem macOS",
                            lang: lang
                        )
                    )
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(coordinator.launchAtLoginStatusNote)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(coordinator.launchAtLoginEnabled ? TBTheme.good : TBTheme.textSecondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Toggle("", isOn: Binding(
                    get: { coordinator.launchAtLoginEnabled },
                    set: { coordinator.setLaunchAtLoginEnabled($0) }
                ))
                .toggleStyle(.switch)
                .labelsHidden()
                .layoutPriority(1)
            }

            Divider().overlay(TBTheme.hairline)

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.tr("Confirm Before Quitting ThieftBlock", "Potwierdzaj przed zamknięciem ThieftBlock", lang: lang))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(
                        L10n.tr(
                            "Shows a confirmation prompt before disarming protection and exiting the menu bar tray.",
                            "Wyświetla okno potwierdzenia przed wyłączeniem ochrony i zamknięciem ikony w pasku menu.",
                            lang: lang
                        )
                    )
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Toggle("", isOn: $coordinator.confirmBeforeQuit)
                    .toggleStyle(.switch)
                    .labelsHidden()
                    .layoutPriority(1)
            }

            Divider().overlay(TBTheme.hairline)

            HStack(alignment: .center, spacing: 12) {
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
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(updateStatusTint)
                        .lineLimit(3)
                        .truncationMode(.tail)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(
                        L10n.tr(
                            "Feed: \(coordinator.updateManifestFeedURLString) · Developer ID 74K56878JF + SHA-256 · Never restarts without your click",
                            "Kanał: \(coordinator.updateManifestFeedURLString) · Developer ID 74K56878JF + SHA-256 · Nigdy nie restartuje bez Twojej zgody",
                            lang: lang
                        )
                    )
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .fixedSize(horizontal: false, vertical: true)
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

                    Toggle("", isOn: $coordinator.autoUpdateEnabled)
                        .toggleStyle(.switch)
                        .labelsHidden()
                }
                .fixedSize(horizontal: true, vertical: false)
                .layoutPriority(1)
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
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
                        "ACTIVE USER ALLOW / DENY RULES (\(displayRules.count))",
                        "AKTYWNE REGUŁY UŻYTKOWNIKA ZEZWÓL / BLOKUJ (\(displayRules.count))",
                        lang: lang
                    )
                )
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .tracking(1.0)
                    .foregroundStyle(TBTheme.textMuted)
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
            }

            if displayRules.isEmpty {
                Text(
                    L10n.tr(
                        "No custom overrides active — only verified vault owner applications and CLI tools are permitted.",
                        "Brak własnych wyjątków — dostęp mają wyłącznie zweryfikowane aplikacje właścicieli sejfów i narzędzia CLI.",
                        lang: lang
                    )
                )
                    .font(.system(size: 11.5, design: .monospaced))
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
                            Text("\(rule.processName) → \(targetVaultDisplay)")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(TBTheme.textPrimary)
                                .lineLimit(1)
                            Text(rule.keychainLookup.map { "\($0.caller.name) (PID \($0.caller.pid)) → \(rule.executablePath)" } ?? rule.executablePath)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        if rule.isBlockedInterpreterAllow {
                            Text(L10n.tr("Inactive: interpreter", "Nieaktywna: interpreter", lang: lang))
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.warning)
                        } else if rule.keychainLookup != nil && rule.expiresAt == nil {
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
                            coordinator.removeTrustRule(id: rule.id)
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
}
