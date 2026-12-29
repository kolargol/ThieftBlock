import SwiftUI

struct AlertActionState: Equatable {
    let canResumeHeldPID: Bool
    let canAllowRepeat: Bool
    let canAllowAlways: Bool
    let canAllowKeychainSession: Bool
    let inlineNotice: String?
    let allowMenuTooltip: String?

    var hasAnyAllowAction: Bool {
        canResumeHeldPID || canAllowRepeat
    }

    var isAllowOnceOnly: Bool {
        canResumeHeldPID && !canAllowRepeat
    }

    init(event: AccessEvent, lang: ResolvedLanguage = L10n.current) {
        let attribution = event.agentAttribution
        let isWorkspace = (event.vaultCategory == .agentWorkspace)
        let canTimedWorkspaceGrant = event.supportsWorkspaceTask(attribution)
        let lookup = event.actor.isKeychainPasswordLookup
        let localizedVault = event.localizedVaultDisplayName(lang: lang)

        if event.readerUnconfirmed {
            self.canResumeHeldPID = false
            self.canAllowRepeat = false
            self.canAllowAlways = false
            self.canAllowKeychainSession = false
            self.inlineNotice = L10n.tr(
                "Process exited before identification — only access timestamp change was observed.",
                "Proces zakończył się przed identyfikacją — wykryto tylko zmianę czasu dostępu.",
                lang: lang
            )
            self.allowMenuTooltip = nil
            return
        }

        let canResume = event.isProcessCurrentlyHeld
        let repeatOK = isWorkspace
            ? canTimedWorkspaceGrant
            : (event.hasRepeatApprovalIdentity && (!lookup || event.actor.keychainCaller != nil))

        self.canResumeHeldPID = canResume
        self.canAllowRepeat = repeatOK
        self.canAllowAlways = repeatOK && !isWorkspace && !lookup && !event.actor.isScriptRunner
        self.canAllowKeychainSession = repeatOK && !isWorkspace && event.actor.keychainCaller != nil && event.detectionLayer == "CLI Guard"

        if !repeatOK {
            if !canResume {
                if !event.hasRepeatApprovalIdentity {
                    self.inlineNotice = L10n.tr(
                        "Process already exited and has no verified code identity — cannot resume or create an allow rule.",
                        "Proces już się zakończył i nie ma zweryfikowanej tożsamości kodu — nie można go wznowić ani utworzyć reguły.",
                        lang: lang
                    )
                } else if isWorkspace {
                    if event.threatKind == .symlinkOrAliasBypass {
                        self.inlineNotice = L10n.tr(
                            "Process exited and link escapes workspace boundary — task grant unavailable.",
                            "Proces zakończył się, a dowiązanie wychodzi poza obszar — zgoda niedostępna.",
                            lang: lang
                        )
                    } else if attribution.hasAmbiguousAncestry {
                        self.inlineNotice = L10n.tr(
                            "Process exited with ambiguous ancestry — timed workspace grant unavailable.",
                            "Proces zakończył się przy niejednoznacznym pochodzeniu — zgoda czasowa niedostępna.",
                            lang: lang
                        )
                    } else {
                        self.inlineNotice = L10n.tr(
                            "Process exited without verifiable script identity — timed workspace grant unavailable.",
                            "Proces zakończył się bez weryfikowalnej tożsamości skryptu — zgoda czasowa niedostępna.",
                            lang: lang
                        )
                    }
                } else {
                    self.inlineNotice = L10n.tr(
                        "Process exited and requesting caller is unknown — repeat approval unavailable.",
                        "Proces zakończył się, a wywołujący program jest nieznany — ponowna zgoda niedostępna.",
                        lang: lang
                    )
                }
            } else {
                if !event.hasRepeatApprovalIdentity {
                    self.inlineNotice = L10n.tr(
                        "Code identity unavailable — only one-time resume is permitted.",
                        "Brak zweryfikowanej tożsamości kodu — dostępne tylko jednorazowe wznowienie.",
                        lang: lang
                    )
                } else if isWorkspace {
                    if event.threatKind == .symlinkOrAliasBypass {
                        self.inlineNotice = L10n.tr(
                            "Link escapes workspace boundary — only one-time resume is permitted.",
                            "Dowiązanie wychodzi poza obszar — dostępne tylko jednorazowe wznowienie.",
                            lang: lang
                        )
                    } else {
                        self.inlineNotice = L10n.tr(
                            "Ambiguous ancestry — only one-time resume is permitted.",
                            "Niejednoznaczne pochodzenie — dostępne tylko jednorazowe wznowienie.",
                            lang: lang
                        )
                    }
                } else {
                    self.inlineNotice = L10n.tr(
                        "Requesting caller exited — only one-time resume is permitted.",
                        "Proces wywołujący zakończył się — dostępne tylko jednorazowe wznowienie.",
                        lang: lang
                    )
                }
            }
            self.allowMenuTooltip = nil
        } else {
            self.inlineNotice = nil
            if isWorkspace {
                self.allowMenuTooltip = L10n.tr(
                    "Workspace grants are temporary and scoped to \(localizedVault).",
                    "Zgody obszaru są tymczasowe i ograniczone do \(localizedVault).",
                    lang: lang
                )
            } else if lookup {
                self.allowMenuTooltip = L10n.tr(
                    "Scoped to this caller and lookup; a restarted caller requires new approval.",
                    "Zgoda obejmuje ten proces i zapytanie; po restarcie procesu wymagana jest nowa zgoda.",
                    lang: lang
                )
            } else if event.actor.isScriptRunner {
                self.allowMenuTooltip = L10n.tr(
                    "Timed rules only — permanent trust is disabled so it cannot cover every script.",
                    "Tylko zgody czasowe — stałe zaufanie jest wyłączone, aby nie objęło wszystkich skryptów.",
                    lang: lang
                )
            } else {
                self.allowMenuTooltip = nil
            }
        }
    }
}

public struct CriticalAlertCardView: View {
    public let event: AccessEvent
    private let recentLookupCount: Int
    public let onAllow: (RuleDuration, Bool) -> Void
    public let onDenyKill: (Bool) -> Void
    public let onViewDetails: () -> Void
    public let onDismiss: () -> Void
    @ObservedObject private var l10n = LocalizationManager.shared

    public init(
        event: AccessEvent,
        recentLookupCount: Int = 0,
        onAllow: @escaping (RuleDuration, Bool) -> Void,
        onDenyKill: @escaping (Bool) -> Void,
        onViewDetails: @escaping () -> Void,
        onDismiss: @escaping () -> Void
    ) {
        self.event = event
        self.recentLookupCount = recentLookupCount
        self.onAllow = onAllow
        self.onDenyKill = onDenyKill
        self.onViewDetails = onViewDetails
        self.onDismiss = onDismiss
    }

    private var severityColor: Color {
        event.verdict == .stopped ? TBTheme.critical : TBTheme.warning
    }

    private var severityLabel: String {
        let lang = l10n.activeLanguage
        return event.statusLabel(lang).uppercased()
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        return VStack(alignment: .leading, spacing: 0) {
            // Top Header Bar (matches antitheft.pro .notif-head)
            HStack(spacing: 10) {
                Text("thieftblock")
                    .font(.system(size: 14, weight: .bold, design: .rounded))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)

                HStack(spacing: 6) {
                    PulsingStatusDot(color: severityColor, size: 7)
                    Text(severityLabel)
                        .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                        .tracking(0.8)
                        .foregroundStyle(severityColor)
                        .lineLimit(1)
                }
                .fixedSize(horizontal: true, vertical: false)

                Spacer()

                Text(Self.timeString(event.timestamp))
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)

                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(TBTheme.textSecondary)
                        .frame(width: 24, height: 24)
                        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
                .help(event.isProcessCurrentlyHeld
                      ? L10n.tr("Keep on hold and decide later in the menu bar or Activity",
                                "Pozostaw wstrzymany i zdecyduj później na pasku menu lub w Aktywności", lang: lang)
                      : L10n.tr("Dismiss", "Zamknij", lang: lang))
            }
            .padding(.horizontal, 18)
            .padding(.top, 14)

            // Main Body
            VStack(alignment: .leading, spacing: 14) {
                Text(event.resolutionNote ?? event.localizedAlertHeadline(lang: lang))
                    .font(.system(size: 16.5, weight: .bold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(3)
                    .truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)

                if recentLookupCount > 1 {
                    Text(L10n.tr("Same lookup from this caller in the last minute: \(recentLookupCount)",
                                 "Identyczne zapytania tego procesu w ostatniej minucie: \(recentLookupCount)", lang: lang))
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(TBTheme.warning)
                        .fixedSize(horizontal: false, vertical: true)
                }

                // Actor Card
                HStack(spacing: 12) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .fill(severityColor.opacity(0.14))
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(severityColor.opacity(0.35), lineWidth: 1)
                            )
                        Image(systemName: event.actor.supplyChainManager != nil ? "shippingbox.fill" : "terminal.fill")
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(severityColor)
                    }
                    .frame(width: 38, height: 38)

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(event.actor.displayChain)
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(TBTheme.textPrimary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Text("PID \(event.actor.pid)")
                                .font(.system(size: 10, weight: .medium, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .layoutPriority(1)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.secondary.opacity(0.08), in: Capsule())
                        }
                        Text(event.actor.executablePath)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(TBTheme.textSecondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                // Facts Table (TOUCHED / AGENT / EVIDENCE / SIGNING)
                let localizedVault = event.localizedVaultDisplayName(lang: lang)
                let attribution = event.agentAttribution
                VStack(spacing: 0) {
                    Divider().overlay(TBTheme.hairline)
                    factRow(
                        label: L10n.tr("TARGET", "ZASÓB", lang: lang),
                        icon: event.vaultCategory.symbolName,
                        value: "\(localizedVault) · \(AccessEvent.shortTargetLabel(for: event.touchedPath))"
                    )
                    if let transfer = event.transferObservation {
                        Divider().overlay(TBTheme.hairline)
                        factRow(
                            label: L10n.tr("DEST", "CEL", lang: lang),
                            icon: transfer.destinationKind.symbolName,
                            value: "\(transfer.destinationLabel) · \(transfer.confidence.localizedBadge(lang: lang))"
                        )
                    }
                    if event.vaultCategory == .agentWorkspace || attribution.hasRoleSeparationContext {
                        Divider().overlay(TBTheme.hairline)
                        factRow(
                            label: L10n.tr("AGENT", "AGENT", lang: lang),
                            icon: "sparkles.rectangle.stack",
                            value: attribution.agentState.displaySummary(lang: lang)
                        )
                        if let host = attribution.pluginHost {
                            Divider().overlay(TBTheme.hairline)
                            factRow(
                                label: L10n.tr("HOST", "HOST", lang: lang),
                                icon: "puzzlepiece.extension",
                                value: host.summaryLabel(lang: lang)
                            )
                        }
                    }
                    Divider().overlay(TBTheme.hairline)
                    factRow(
                        label: L10n.tr("EVIDENCE", "OBSERWACJA", lang: lang),
                        icon: event.threatKind.symbolName,
                        value: event.evidenceLabel(lang)
                    )
                    Divider().overlay(TBTheme.hairline)
                    factRow(
                        label: L10n.tr("SIGNING", "PODPIS", lang: lang),
                        icon: "checkmark.seal",
                        value: event.actor.codeSignature.localizedStatusBadge(lang: lang)
                    )
                    Divider().overlay(TBTheme.hairline)
                }
            }
            .padding(.horizontal, 18)
            .padding(.top, 12)
            .padding(.bottom, 14)

            // Action Buttons Row (matches antitheft.pro macOS Held Controls: ALLOW ▾ / DENY ▾ / DETAILS)
            let localizedVault = event.localizedVaultDisplayName(lang: lang)
            let isWorkspace = (event.vaultCategory == .agentWorkspace)
            let lookup = event.actor.isKeychainPasswordLookup
            let actionState = AlertActionState(event: event, lang: lang)
            let scope = lookup ? L10n.tr("same caller & lookup", "ten sam proces i zapytanie", lang: lang) : localizedVault

            if let notice = actionState.inlineNotice {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: actionState.hasAnyAllowAction ? "info.circle.fill" : "exclamationmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(actionState.hasAnyAllowAction ? TBTheme.textSecondary : TBTheme.warning)
                        .padding(.top, 1)
                    Text(notice)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(TBTheme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(TBTheme.hairline, lineWidth: 1)
                )
                .padding(.horizontal, 16)
                .padding(.bottom, 10)
            }

            HStack(spacing: 8) {
                if !actionState.hasAnyAllowAction {
                    Button(action: {}) {
                        HStack(spacing: 5) {
                            Image(systemName: "slash.circle")
                                .font(.system(size: 10))
                            Text(L10n.tr("ALLOW", "ZEZWÓL", lang: lang))
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                        }
                        .foregroundStyle(TBTheme.textMuted.opacity(0.65))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 9)
                        .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .strokeBorder(TBTheme.hairline.opacity(0.5), lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                    .disabled(true)
                    .help(actionState.inlineNotice ?? "")
                } else if actionState.isAllowOnceOnly {
                    Button {
                        onAllow(.once, false)
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "play.fill")
                                .font(.system(size: 10))
                            Text(L10n.tr("ALLOW ONCE", "ZEZWÓL RAZ", lang: lang))
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                        }
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 9)
                        .background(TBTheme.accent, in: RoundedRectangle(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)
                    .help(L10n.tr("Resume PID \(event.actor.pid) once", "Wznów jednorazowo PID \(event.actor.pid)", lang: lang))
                } else {
                    Menu {
                        if actionState.canResumeHeldPID {
                            Button(L10n.tr("Allow Once (Resume PID \(event.actor.pid))", "Zezwól raz (wznów PID \(event.actor.pid))", lang: lang)) {
                                onAllow(.once, false)
                            }
                        } else {
                            Button(L10n.tr("Allow Next Run Once (30s)", "Zezwól na kolejne uruchomienie (30 s)", lang: lang)) {
                                onAllow(.once, false)
                            }
                        }

                        if isWorkspace {
                            Button(L10n.tr("Allow Task for This Session (\(localizedVault))",
                                           "Zezwól na zadanie w tej sesji (\(localizedVault))", lang: lang)) {
                                onAllow(.session, false)
                            }
                            Button(L10n.tr("Allow Task for 5 Minutes (\(localizedVault))",
                                           "Zezwól na zadanie na 5 minut (\(localizedVault))", lang: lang)) {
                                onAllow(.fiveMinutes, false)
                            }
                            Button(L10n.tr("Allow Task for 15 Minutes (\(localizedVault))",
                                           "Zezwól na zadanie na 15 minut (\(localizedVault))", lang: lang)) {
                                onAllow(.fifteenMinutes, false)
                            }
                            Button(L10n.tr("Allow Task for 1 Hour (\(localizedVault))",
                                           "Zezwól na zadanie na 1 godzinę (\(localizedVault))", lang: lang)) {
                                onAllow(.oneHour, false)
                            }
                        } else {
                            if actionState.canAllowKeychainSession, let caller = event.actor.keychainCaller {
                                let session = KeychainLookupScope.gitHubSessionCandidate(event.actor) ?? caller
                                Button(L10n.tr("Allow for This Session (until \(session.name) exits)",
                                               "Zezwól na tę sesję (do zakończenia procesu \(session.name))", lang: lang)) {
                                    onAllow(.session, false)
                                }
                            }
                            Button(L10n.tr("Allow for 5 Minutes (\(scope))", "Zezwól na 5 minut (\(scope))", lang: lang)) {
                                onAllow(.fiveMinutes, false)
                            }
                            Button(L10n.tr("Allow for 1 Hour (\(scope))", "Zezwól na 1 godzinę (\(scope))", lang: lang)) {
                                onAllow(.oneHour, false)
                            }
                            if actionState.canAllowAlways {
                                Divider()
                                Button(L10n.tr("Always Trust \(event.actor.processName) for \(localizedVault)", "Zawsze ufaj \(event.actor.processName) dla \(localizedVault)", lang: lang)) {
                                    onAllow(.forever, false)
                                }
                                Button(L10n.tr("Always Trust \(event.actor.processName) for All Vaults", "Zawsze ufaj \(event.actor.processName) dla wszystkich sejfów", lang: lang)) {
                                    onAllow(.forever, true)
                                }
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "play.fill")
                                .font(.system(size: 10))
                            Text(L10n.tr("ALLOW", "ZEZWÓL", lang: lang))
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                    }
                    .menuStyle(.borderedButton)
                    .tint(TBTheme.accent)
                    .help(actionState.allowMenuTooltip ?? "")
                }

                if event.readerUnconfirmed {
                    Button(action: onDismiss) {
                        HStack(spacing: 5) {
                            Image(systemName: "checkmark")
                                .font(.system(size: 10, weight: .bold))
                            Text(L10n.tr("DISMISS", "ZAMKNIJ", lang: lang))
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                        }
                        .foregroundStyle(TBTheme.textPrimary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 9)
                        .background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                } else {
                    Menu {
                        if event.isProcessCurrentlyHeld {
                            Button(L10n.tr("Deny & Kill Process (SIGKILL)", "Odrzuć i zakończ proces (SIGKILL)", lang: lang)) {
                                onDenyKill(false)
                            }
                        }
                        Button(L10n.tr("Permanently Block \(event.actor.processName)", "Trwale zablokuj \(event.actor.processName)", lang: lang)) {
                            onDenyKill(true)
                        }
                        if !event.isProcessCurrentlyHeld {
                            Divider()
                            Button(L10n.tr("Dismiss (Process Already Exited)", "Zamknij alert (proces zakończony)", lang: lang)) {
                                onDismiss()
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "hand.raised.fill")
                                .font(.system(size: 10))
                            Text(L10n.tr("DENY", "ODRZUĆ", lang: lang))
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                    }
                    .menuStyle(.borderedButton)
                    .tint(TBTheme.critical)
                }

                Button(action: onViewDetails) {
                    HStack(spacing: 4) {
                        Image(systemName: "arrow.up.right")
                            .font(.system(size: 10, weight: .bold))
                        Text(L10n.tr("DETAILS", "SZCZEGÓŁY", lang: lang))
                            .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                            .lineLimit(1)
                    }
                    .fixedSize(horizontal: true, vertical: false)
                    .foregroundStyle(TBTheme.textPrimary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 15)
        }
        .frame(width: 440)
        .background(TBTheme.canvas)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(severityColor.opacity(0.45), lineWidth: 1.2)
        )
    }

    private func factRow(label: String, icon: String, value: String) -> some View {
        HStack(spacing: 10) {
            Text(label)
                .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                .tracking(0.8)
                .foregroundStyle(TBTheme.textMuted)
                .lineLimit(1)
                .frame(width: 68, alignment: .leading)

            Image(systemName: icon)
                .font(.system(size: 11))
                .foregroundStyle(TBTheme.accent)
                .frame(width: 14)

            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(TBTheme.textPrimary)
                .lineLimit(1)
                .truncationMode(.tail)

            Spacer(minLength: 0)
        }
        .padding(.vertical, 7)
    }

    private static func timeString(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter.string(from: date)
    }
}

#Preview("Critical Held Alert") {
    CriticalAlertCardView(
        event: AccessEvent(
            actor: ProcessInfoRecord(
                pid: 4821,
                executablePath: "/usr/bin/python3",
                processName: "python3",
                ancestry: [
                    AncestorProcess(pid: 901, name: "Terminal", executablePath: "/System/Applications/Utilities/Terminal.app"),
                    AncestorProcess(pid: 944, name: "zsh", executablePath: "/bin/zsh")
                ]
            ),
            vaultID: "browser.chrome",
            vaultName: "Google Chrome",
            vaultCategory: .browser,
            touchedPath: "~/Library/Application Support/Google/Chrome/Default/Login Data",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Terminal › zsh › python3 is not an authorized owner of Google Chrome.",
            isProcessCurrentlyHeld: true
        ),
        onAllow: { _, _ in },
        onDenyKill: { _ in },
        onViewDetails: {},
        onDismiss: {}
    )
}
