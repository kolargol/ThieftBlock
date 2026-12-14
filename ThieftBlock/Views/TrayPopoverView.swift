import SwiftUI

public struct TrayPopoverView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    let onOpenControlCenter: (ControlCenterTab) -> Void
    let onQuit: () -> Void

    public init(
        coordinator: ProtectionCoordinator,
        onOpenControlCenter: @escaping (ControlCenterTab) -> Void,
        onQuit: @escaping () -> Void
    ) {
        self.coordinator = coordinator
        self.onOpenControlCenter = onOpenControlCenter
        self.onQuit = onQuit
    }

    private var statusTint: Color {
        if !coordinator.pendingHeldEvents.isEmpty {
            return TBTheme.warning
        }
        switch coordinator.globalMode {
        case .armedHold, .strictStop: return TBTheme.good
        case .watchOnly: return TBTheme.accent
        case .disabled: return TBTheme.textMuted
        }
    }

    private var statusHeadline: String {
        let lang = l10n.activeLanguage
        let heldCount = coordinator.pendingHeldEvents.count
        if heldCount > 0 {
            if lang == .polish {
                let phrase = L10n.polishPlural(
                    heldCount,
                    one: "proces wstrzymany — czeka na decyzję",
                    few: "procesy wstrzymane — czekają na decyzję",
                    many: "procesów wstrzymanych — czeka na decyzję"
                )
                return "\(heldCount) \(phrase)"
            }
            return "\(heldCount) process\(heldCount == 1 ? "" : "es") held for your verdict"
        }
        switch coordinator.globalMode {
        case .armedHold:
            return L10n.tr("Armed · Vaults locked to owners", "Uzbrojony · Sejfy chronione przed obcymi", lang: lang)
        case .strictStop:
            return L10n.tr("Strict · Unauthorized readers auto-stopped", "Ścisły · Obcy dostęp automatycznie blokowany", lang: lang)
        case .watchOnly:
            return L10n.tr("Watch Only · Auditing secret reads", "Tylko nadzór · Audyt odczytu sekretów", lang: lang)
        case .disabled:
            return L10n.tr("Protection Paused", "Ochrona wstrzymana", lang: lang)
        }
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        return VStack(alignment: .leading, spacing: 12) {
            // Header
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(statusTint.opacity(0.16))
                    Image(systemName: coordinator.globalMode == .disabled ? "shield.slash.fill" : "lock.shield.fill")
                        .font(.system(size: 16, weight: .bold))
                        .foregroundStyle(statusTint)
                }
                .frame(width: 34, height: 34)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("thieftblock")
                            .font(.system(size: 15, weight: .bold, design: .rounded))
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(1)
                        Text("macOS")
                            .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                            .foregroundStyle(TBTheme.textMuted)
                            .lineLimit(1)
                    }
                    Text(statusHeadline)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(statusTint)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Menu {
                    ForEach(VaultProtectionMode.allCases) { mode in
                        Button {
                            coordinator.setGlobalProtectionMode(mode)
                        } label: {
                            HStack {
                                Text(mode.localizedTitle(lang: lang))
                                if coordinator.globalMode == mode {
                                    Image(systemName: "checkmark")
                                }
                            }
                        }
                    }
                } label: {
                    Text(coordinator.globalMode.localizedShortLabel(lang: lang).uppercased())
                        .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                        .lineLimit(1)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                }
                .menuStyle(.borderedButton)
                .fixedSize()
            }

            // Staged Signed Update Banner (always waits for explicit user click)
            if case .readyToInstall(let ver, _) = coordinator.autoUpdateStatus {
                updateReadyBanner(version: ver, lang: lang)
            } else if case .deferredPendingHeldAlerts(let ver, _) = coordinator.autoUpdateStatus {
                updateReadyBanner(version: ver, lang: lang)
            } else if case .error(let errMsg) = coordinator.autoUpdateStatus, coordinator.hasStagedVerifiedUpdate {
                updateErrorRecoveryBanner(message: errMsg, lang: lang)
            }

            // Urgent Held Process Banner (if any process is currently SIGSTOP'd)
            if let held = coordinator.pendingHeldEvents.first {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 6) {
                        PulsingStatusDot(color: TBTheme.warning, size: 7)
                        Text(L10n.tr("HELD PROCESS (PID \(held.actor.pid))", "WSTRZYMANY PROCES (PID \(held.actor.pid))", lang: lang))
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(TBTheme.warning)
                            .lineLimit(1)
                        Spacer()
                        Button(L10n.tr("Inspect →", "Szczegóły →", lang: lang)) {
                            coordinator.focusEventInAccessLog(held.id)
                            onOpenControlCenter(.accessLog)
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.accent)
                        .fixedSize(horizontal: true, vertical: false)
                    }
                    Text(
                        L10n.tr(
                            "\(held.actor.displayChain) tried to access \(held.targetSummary)",
                            "\(held.actor.displayChain) próbował uzyskać dostęp do: \(held.localizedTargetSummary(lang: lang))",
                            lang: lang
                        )
                    )
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: 8) {
                        Button {
                            coordinator.allowEvent(held, duration: .once, applyToAllVaults: false)
                        } label: {
                            Label(L10n.tr("Allow Once", "Zezwól raz", lang: lang), systemImage: "play.fill")
                                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(TBTheme.accent)

                        Button {
                            coordinator.denyAndKillEvent(held, createPermanentBlockRule: false)
                        } label: {
                            Label(L10n.tr("Deny & Kill", "Odrzuć i zakończ", lang: lang), systemImage: "xmark.octagon.fill")
                                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(TBTheme.critical)
                    }
                }
                .padding(12)
                .tbGlassCard(cornerRadius: 11, borderTint: TBTheme.warning.opacity(0.45))
            }

            // Quick Stats Strip
            HStack(spacing: 8) {
                statTile(
                    value: "\(coordinator.activeProtectedVaultCount)",
                    label: L10n.tr("Vaults Guarded", "Chronione sejfy", lang: lang),
                    tint: TBTheme.accent
                ) {
                    onOpenControlCenter(.vaults)
                }
                statTile(
                    value: "\(coordinator.threatsBlockedTodayCount)",
                    label: L10n.tr("Held / Stopped", "Wstrzymane dziś", lang: lang),
                    tint: coordinator.threatsBlockedTodayCount > 0 ? TBTheme.critical : TBTheme.good
                ) {
                    onOpenControlCenter(.accessLog)
                }
                statTile(
                    value: coordinator.isCanaryDeployed
                        ? L10n.tr("ON", "WŁ.", lang: lang)
                        : L10n.tr("OFF", "WYŁ.", lang: lang),
                    label: L10n.tr("Canary Trap", "Pułapka Canary", lang: lang),
                    tint: coordinator.isCanaryDeployed ? TBTheme.good : TBTheme.textSecondary
                ) {
                    onOpenControlCenter(.hardening)
                }
            }

            // Live Mini Access Log (clean header without redundant "Full Log" button)
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(L10n.tr("LIVE ACCESS LOG", "DZIENNIK DOSTĘPU NA ŻYWO", lang: lang))
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .tracking(1.0)
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)
                    Spacer()
                    if !coordinator.accessLog.isEmpty {
                        let evCount = coordinator.accessLog.count
                        let evLabel = lang == .polish
                            ? "\(evCount)/\(coordinator.maxAccessLogEvents) · maks. 3 dni"
                            : "\(evCount)/\(coordinator.maxAccessLogEvents) · max 3d"
                        Text(evLabel)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(TBTheme.textMuted)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                    }
                }

                if coordinator.accessLog.isEmpty {
                    VStack(spacing: 6) {
                        Image(systemName: "waveform.path.ecg")
                            .font(.system(size: 18))
                            .foregroundStyle(TBTheme.textMuted)
                        Text(
                            L10n.tr(
                                "Watching browsers, password vaults, Keychain & shell keys…",
                                "Ochrona przeglądarek, sejfów haseł, Pęku kluczy i kluczy powłoki…",
                                lang: lang
                            )
                        )
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(TBTheme.textSecondary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.9)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 22)
                    .tbGlassCard(cornerRadius: 10)
                } else {
                    let groupedPreview = Array(AccessLogGrouping.group(events: coordinator.accessLog).prefix(6))
                    VStack(spacing: 0) {
                        ForEach(Array(groupedPreview.enumerated()), id: \.element.id) { idx, item in
                            switch item {
                            case .single(let entry):
                                HStack(spacing: 8) {
                                    Text(Self.shortClock(entry.timestamp))
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(TBTheme.textMuted)
                                        .fixedSize(horizontal: true, vertical: false)

                                    Text(entry.actor.effectiveDisplayName)
                                        .font(.system(size: 11.5, weight: .semibold))
                                        .foregroundStyle(TBTheme.textPrimary)
                                        .lineLimit(1)
                                        .truncationMode(.tail)

                                    Text(entry.localizedVaultDisplayName(lang: lang))
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(TBTheme.textSecondary)
                                        .lineLimit(1)
                                        .truncationMode(.tail)

                                    Spacer(minLength: 6)

                                    VerdictChip(verdict: entry.verdict)
                                        .layoutPriority(1)
                                }
                                .padding(.horizontal, 11)
                                .padding(.vertical, 7)
                                .contentShape(Rectangle())
                                .onTapGesture {
                                    coordinator.focusEventInAccessLog(entry.id)
                                    onOpenControlCenter(.accessLog)
                                }

                            case .allowedFolder(let group):
                                HStack(spacing: 8) {
                                    Text(Self.shortClock(group.latestTimestamp))
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(TBTheme.textMuted)
                                        .fixedSize(horizontal: true, vertical: false)

                                    Image(systemName: "folder.fill")
                                        .font(.system(size: 10.5))
                                        .foregroundStyle(TBTheme.good)

                                    Text(group.primaryProcessName)
                                        .font(.system(size: 11.5, weight: .semibold))
                                        .foregroundStyle(TBTheme.textPrimary)
                                        .lineLimit(1)

                                    Text("\(group.events.count)×")
                                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                                        .foregroundStyle(TBTheme.textSecondary)
                                        .lineLimit(1)
                                        .fixedSize(horizontal: true, vertical: false)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.white.opacity(0.08), in: Capsule())

                                    Spacer(minLength: 6)

                                    VerdictChip(verdict: .allowed)
                                        .layoutPriority(1)
                                }
                                .padding(.horizontal, 11)
                                .padding(.vertical, 7)
                                .contentShape(Rectangle())
                                .onTapGesture {
                                    coordinator.focusEventInAccessLog(group.latestEvent.id)
                                    onOpenControlCenter(.accessLog)
                                }
                            }

                            if idx < groupedPreview.count - 1 {
                                Divider().overlay(TBTheme.hairline)
                            }
                        }
                    }
                    .tbGlassCard(cornerRadius: 10)
                }
            }

            Divider().overlay(TBTheme.hairline)

            // Footer Actions — single-line locked across generous 500pt width so English & Polish words never wrap
            HStack(spacing: 8) {
                Button {
                    onOpenControlCenter(.accessLog)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "macwindow")
                        Text(L10n.tr("Control Center", "Centrum sterowania", lang: lang))
                            .lineLimit(1)
                    }
                    .font(.system(size: 11.5, weight: .semibold))
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(TBTheme.accent.opacity(0.22), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .strokeBorder(TBTheme.accent.opacity(0.48), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
                .foregroundStyle(TBTheme.textPrimary)

                Button {
                    coordinator.runLiveProtectionSelfTest()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "bolt.shield.fill")
                        Text(L10n.tr("Self-Test", "Autotest", lang: lang))
                            .lineLimit(1)
                    }
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .foregroundStyle(TBTheme.textSecondary)

                Button {
                    coordinator.setLaunchAtLoginEnabled(!coordinator.launchAtLoginEnabled)
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: coordinator.launchAtLoginEnabled ? "checkmark.circle.fill" : "circle")
                            .foregroundStyle(coordinator.launchAtLoginEnabled ? TBTheme.good : TBTheme.textMuted)
                        Text(L10n.tr("Autostart", "Autostart", lang: lang))
                            .lineLimit(1)
                    }
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(
                        (coordinator.launchAtLoginEnabled ? TBTheme.good : Color.white).opacity(0.08),
                        in: RoundedRectangle(cornerRadius: 8)
                    )
                }
                .buttonStyle(.plain)
                .foregroundStyle(coordinator.launchAtLoginEnabled ? TBTheme.textPrimary : TBTheme.textSecondary)
                .help(L10n.tr("Start ThieftBlock automatically when macOS logs in", "Uruchamiaj ThieftBlock automatycznie po zalogowaniu w macOS", lang: lang))

                Spacer(minLength: 6)

                Button(action: onQuit) {
                    Image(systemName: "power")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(TBTheme.textMuted)
                        .frame(width: 30, height: 30)
                        .background(Color.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 7))
                }
                .buttonStyle(.plain)
                .help(L10n.tr("Quit ThieftBlock", "Zakończ ThieftBlock", lang: lang))
            }
        }
        .padding(16)
        .frame(width: 500)
        .background(TBTheme.canvas)
        .preferredColorScheme(.dark)
    }

    private func updateReadyBanner(version: String, lang: ResolvedLanguage) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.down.circle.fill")
                .font(.system(size: 17, weight: .semibold))
                .foregroundStyle(TBTheme.good)

            VStack(alignment: .leading, spacing: 2) {
                Text(L10n.tr("Update v\(version) Ready", "Aktualizacja v\(version) gotowa", lang: lang))
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)
                Text(
                    L10n.tr(
                        "Verified SHA-256 & Developer ID · Waiting for your action",
                        "Zweryfikowano SHA-256 i Developer ID · Czeka na decyzję",
                        lang: lang
                    )
                )
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Button {
                coordinator.installStagedUpdateNow()
            } label: {
                Text(L10n.tr("Install & Restart", "Zainstaluj", lang: lang))
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .lineLimit(1)
            }
            .buttonStyle(.borderedProminent)
            .tint(TBTheme.good)
            .controlSize(.small)
            .fixedSize(horizontal: true, vertical: false)
            .layoutPriority(1)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .tbGlassCard(cornerRadius: 10, borderTint: TBTheme.good.opacity(0.42))
    }

    private func updateErrorRecoveryBanner(message: String, lang: ResolvedLanguage) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(message)
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(TBTheme.critical)
                .lineLimit(3)
                .truncationMode(.tail)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 8) {
                if coordinator.lastAutoUpdateError?.requiresAppManagementSettings == true {
                    Button(L10n.tr("App Management", "Zarządzanie aplikacjami", lang: lang)) {
                        coordinator.openAppManagementPrivacySettings()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .fixedSize(horizontal: true, vertical: false)
                }

                Button(L10n.tr("Show in Finder", "Pokaż w Finderze", lang: lang)) {
                    coordinator.revealStagedUpdateInFinder()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .fixedSize(horizontal: true, vertical: false)

                Spacer(minLength: 4)

                Button(L10n.tr("Retry Install", "Ponów instalację", lang: lang)) {
                    coordinator.installStagedUpdateNow()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.mini)
                .fixedSize(horizontal: true, vertical: false)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .tbGlassCard(cornerRadius: 10, borderTint: TBTheme.critical.opacity(0.42))
    }

    private func statTile(value: String, label: String, tint: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 3) {
                Text(value)
                    .font(.system(size: 16, weight: .bold, design: .monospaced))
                    .foregroundStyle(tint)
                    .lineLimit(1)
                Text(label)
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 11)
            .padding(.vertical, 8)
            .tbGlassCard(cornerRadius: 9)
        }
        .buttonStyle(.plain)
    }

    private static func shortClock(_ date: Date) -> String {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f.string(from: date)
    }
}

#Preview("Menu Bar Tray Popover") {
    TrayPopoverView(
        coordinator: ProtectionCoordinator(autoStartMonitoring: false),
        onOpenControlCenter: { _ in },
        onQuit: {}
    )
}
