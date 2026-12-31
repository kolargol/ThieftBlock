import SwiftUI

struct AlertActionState: Equatable {
    let canResumeHeldPID: Bool
    let canAllowRepeat: Bool
    let canAllowAlways: Bool
    let canAllowAllVaults: Bool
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

        if event.isSelfGuardNotice || event.readerUnconfirmed {
            self.canResumeHeldPID = false
            self.canAllowRepeat = false
            self.canAllowAlways = false
            self.canAllowAllVaults = false
            self.canAllowKeychainSession = false
            self.inlineNotice = event.isSelfGuardNotice ? nil : L10n.tr(
                "The reader could not be identified.",
                "Nie zidentyfikowano procesu odczytującego.",
                lang: lang
            )
            self.allowMenuTooltip = nil
            return
        }

        let canResume = event.requiresLiveDecision
        let repeatOK = isWorkspace
            ? canTimedWorkspaceGrant
            : (event.hasRepeatApprovalIdentity && (!lookup || event.actor.keychainCaller != nil))

        self.canResumeHeldPID = canResume
        self.canAllowRepeat = repeatOK
        let scriptCanPinPermanent = event.actor.canPinScriptForPermanentApproval
        let allowPermanent = repeatOK
            && !isWorkspace
            && !lookup
            && (!event.actor.isScriptRunner || scriptCanPinPermanent)
            && event.vaultCategory != .canaryTrap
        self.canAllowAlways = allowPermanent
        self.canAllowAllVaults = allowPermanent
            && !event.actor.isScriptRunner
            && event.requiresVaultScopedApproval != true
        self.canAllowKeychainSession = repeatOK && !isWorkspace && event.actor.keychainCaller != nil && event.detectionLayer == "CLI Guard"

        if !repeatOK {
            if !canResume {
                self.inlineNotice = event.reviewMessage(lang)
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
                        "Caller identity unavailable. Only a one-time resume is permitted.",
                        "Brak tożsamości procesu wywołującego. Dostępne tylko jednorazowe wznowienie.",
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
                self.allowMenuTooltip = scriptCanPinPermanent
                    ? L10n.tr(
                        "Permanent trust pins this exact interpreter and script file digest for \(localizedVault).",
                        "Stałe zaufanie przypina ten dokładny interpreter oraz skrót pliku skryptu dla \(localizedVault).",
                        lang: lang
                    )
                    : L10n.tr(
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

// Inspect only a visible lookup, off the UI thread. A preview is never a grant.
struct KeychainSessionPreview {
    let eventID: UUID
    let caller: AncestorProcess

    static func resolve(_ event: AccessEvent) async -> Self? {
        guard event.detectionLayer == "CLI Guard", event.actor.keychainCaller != nil,
              event.hasRepeatApprovalIdentity else { return nil }
        return await Task.detached(priority: .userInitiated) {
            guard let scope = KeychainLookupScope(event.actor, isSessionBound: true) else { return nil }
            let anchor = scope.watchedSessionCaller
            guard let start = anchor.startTimeMicroseconds,
                  ProcessInspector.birthTimestampMicroseconds(for: anchor.pid) == start else { return nil }
            return Self(eventID: event.id, caller: anchor)
        }.value
    }
}

struct ApprovalMenuItems: View {
    let event: AccessEvent
    let lang: ResolvedLanguage
    let actionState: AlertActionState
    let session: AncestorProcess?
    let onSession: (AncestorProcess) -> Void
    let onAllow: (RuleDuration, Bool) -> Void

    var body: some View {
        let localizedVault = event.localizedVaultDisplayName(lang: lang)
        let isWorkspace = event.vaultCategory == .agentWorkspace
        let scope = event.actor.isKeychainPasswordLookup
            ? L10n.tr("same caller & lookup", "ten sam proces i zapytanie", lang: lang) : localizedVault
        if actionState.canResumeHeldPID {
            Button(L10n.tr("Allow Once (Resume PID \(event.actor.pid))", "Zezwól raz (wznów PID \(event.actor.pid))", lang: lang)) {
                onAllow(.once, false)
            }
        } else if actionState.canAllowRepeat {
            Button(L10n.tr("Allow Next Run Once (30s)", "Zezwól na kolejne uruchomienie (30 s)", lang: lang)) {
                onAllow(.once, false)
            }
        }

        if actionState.canAllowRepeat {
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
                if actionState.canAllowKeychainSession, let session {
                    Button(L10n.tr("Allow for This Session (until \(session.name) exits)",
                                   "Zezwól na tę sesję (do zakończenia procesu \(session.name))", lang: lang)) {
                        onSession(session)
                    }
                }
                Button(L10n.tr("Allow for 5 Minutes (\(scope))", "Zezwól na 5 minut (\(scope))", lang: lang)) {
                    onAllow(.fiveMinutes, false)
                }
                Button(L10n.tr("Allow for 1 Hour (\(scope))", "Zezwól na 1 godzinę (\(scope))", lang: lang)) {
                    onAllow(.oneHour, false)
                }
                if actionState.canAllowAlways {
                    let permanentSubject = event.actor.isScriptRunner
                        ? event.actor.effectiveDisplayName
                        : event.actor.processName
                    Divider()
                    Button(L10n.tr("Always Trust \(permanentSubject) for \(localizedVault)", "Zawsze ufaj \(permanentSubject) dla \(localizedVault)", lang: lang)) {
                        onAllow(.forever, false)
                    }
                    if actionState.canAllowAllVaults {
                        Button(L10n.tr("Always Trust \(event.actor.processName) for All Vaults", "Zawsze ufaj \(event.actor.processName) dla wszystkich sejfów", lang: lang)) {
                            onAllow(.forever, true)
                        }
                    }
                }
            }
        }
    }
}

public struct CriticalAlertCardView: View {
    public let event: AccessEvent
    private let recentLookupCount: Int
    private let approvalNotice: String?
    private let onNextLookup: (() -> Void)?
    @State private var sessionPreview: KeychainSessionPreview?
    private let onKeychainSession: ((AncestorProcess) -> Void)?
    public let onAllow: (RuleDuration, Bool) -> Void
    public let onDenyKill: () -> Void
    public let onMute: (MutedAlertScope) -> Void
    public let onViewDetails: () -> Void
    public let onDismiss: () -> Void
    @ObservedObject private var l10n = LocalizationManager.shared

    public init(
        event: AccessEvent,
        recentLookupCount: Int = 0,
        approvalNotice: String? = nil,
        onNextLookup: (() -> Void)? = nil,
        onKeychainSession: ((AncestorProcess) -> Void)? = nil,
        onAllow: @escaping (RuleDuration, Bool) -> Void,
        onDenyKill: @escaping () -> Void,
        onMute: @escaping (MutedAlertScope) -> Void = { _ in },
        onViewDetails: @escaping () -> Void,
        onDismiss: @escaping () -> Void
    ) {
        self.event = event
        self.recentLookupCount = recentLookupCount
        self.approvalNotice = approvalNotice
        self.onNextLookup = onNextLookup
        self.onKeychainSession = onKeychainSession
        self.onAllow = onAllow
        self.onDenyKill = onDenyKill
        self.onMute = onMute
        self.onViewDetails = onViewDetails
        self.onDismiss = onDismiss
    }

    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    public var body: some View {
        Group {
            if event.requiresLiveDecision {
                accessDecision
            } else {
                reviewNotice
            }
        }
        .padding(20)
        .frame(width: 440, alignment: .leading)
        .background { alertSurface }
        .task(id: event.id) {
            let preview = await KeychainSessionPreview.resolve(event)
            if !Task.isCancelled { sessionPreview = preview }
        }
    }

    @ViewBuilder
    private var alertSurface: some View {
        let shape = RoundedRectangle(cornerRadius: 22, style: .continuous)
        if reduceTransparency {
            shape.fill(Color(nsColor: .windowBackgroundColor))
        } else {
            #if compiler(>=6.2)
            if #available(macOS 26.0, *) {
                Color.clear.glassEffect(.regular, in: shape)
            } else {
                shape.fill(.regularMaterial)
            }
            #else
            shape.fill(.regularMaterial)
            #endif
        }
    }

    private var reviewNotice: some View {
        let lang = l10n.activeLanguage
        let vault = event.localizedVaultDisplayName(lang: lang)
        let target = AccessEvent.shortTargetLabel(for: event.touchedPath)
        return VStack(alignment: .leading, spacing: 14) {
            HStack {
                if event.isSelfGuardNotice {
                    Label("Self-Guard", systemImage: "shield.lefthalf.filled").font(.headline)
                } else {
                    Label(event.statusLabel(lang), systemImage: event.intervention == .failed ? "exclamationmark.triangle.fill" : "info.circle")
                        .font(.headline)
                        .foregroundStyle(event.intervention == .failed ? Color.red : Color.orange)
                }
                Spacer()
                Text(Self.timeString(event.timestamp)).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
            }
            if event.isSelfGuardRecovery {
                Text(event.localizedAlertHeadline(lang: lang)).font(.title3.bold())
            } else if !event.isSelfGuardNotice {
                Text(event.localizedAlertHeadline(lang: lang, includeStatus: false))
                    .font(.title3.bold()).lineLimit(3).truncationMode(.middle)
                if !event.readerUnconfirmed {
                    Text(event.evidenceLabel(lang)).font(.callout).foregroundStyle(.secondary)
                }
            }
            Text(event.isSelfGuardNotice ? event.selfGuardMessage(lang) : event.reviewMessage(lang))
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                if event.canMuteAlert {
                    Menu(L10n.tr("Mute", "Wycisz", lang: lang)) {
                        if !target.isEmpty && target != event.vaultName && target != vault {
                            Button(L10n.tr("Mute alert for \(target)", "Wycisz alert dla \(target)", lang: lang)) {
                                onMute(.targetPath)
                            }
                        }
                        Button(L10n.tr("Mute alert-only events for \(vault)", "Wycisz same powiadomienia dla \(vault)", lang: lang)) {
                            onMute(.vault)
                        }
                    }
                    .fixedSize()
                }
                Spacer()
                Button(L10n.tr("Dismiss", "Zamknij", lang: lang), action: onDismiss)
                    .buttonStyle(.bordered)
                Button(L10n.tr("Review Activity", "Przejrzyj aktywność", lang: lang), action: onViewDetails)
                    .buttonStyle(.borderedProminent)
            }
        }
    }

    private var accessDecision: some View {
        let lang = l10n.activeLanguage
        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Image(systemName: "shield.lefthalf.filled")
                    .foregroundStyle(.orange)
                    .accessibilityHidden(true)
                Text("ThieftBlock").font(.headline)
                Text(event.statusLabel(lang)).foregroundStyle(.secondary)
                Spacer()
                Text(Self.timeString(event.timestamp))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Button(action: onDismiss) {
                    Image(systemName: "xmark.circle.fill")
                        .font(.title3)
                        .symbolRenderingMode(.hierarchical)
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(L10n.tr("Keep on hold", "Pozostaw wstrzymany", lang: lang))
                .help(event.isProcessCurrentlyHeld
                      ? L10n.tr("Keep on hold and decide later in the menu bar or Activity",
                                "Pozostaw wstrzymany i zdecyduj później na pasku menu lub w Aktywności", lang: lang)
                      : L10n.tr("Dismiss", "Zamknij", lang: lang))
            }

            VStack(alignment: .leading, spacing: 12) {
                Text(event.resolutionNote.map { L10n.localizedResolutionNote($0, lang: lang) } ?? event.localizedAlertHeadline(lang: lang, includeStatus: false))
                    .font(.title3.bold())
                    .lineLimit(3)
                    .truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)

                if let approvalNotice {
                    Label(approvalNotice, systemImage: "lock.fill")
                        .font(.callout.weight(.medium))
                        .fixedSize(horizontal: false, vertical: true)
                }

                if let query = KeychainLookupScope.gitHubQuery(event.actor) {
                    let account = query.named
                        ? L10n.tr("Named account", "Wskazane konto", lang: lang)
                        : L10n.tr("No account specified", "Nie wskazano konta", lang: lang)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(account).font(.callout.weight(.medium))
                        if let onNextLookup {
                            Button(L10n.tr("Review next related hold", "Pokaż kolejne powiązane wstrzymanie", lang: lang),
                                   action: onNextLookup)
                                .buttonStyle(.link)
                        }
                        if recentLookupCount > 1, KeychainLookupScope.gitHubSessionCandidate(event.actor) != nil {
                            Text(L10n.tr("\(recentLookupCount) related GitHub lookups in 2 minutes. Approvals stay separate by account.",
                                         "Powiązane zapytania GitHub w ciągu 2 minut: \(recentLookupCount). Każde konto wymaga osobnej zgody.", lang: lang))
                                .font(.callout)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                } else if recentLookupCount > 1 {
                    Text(L10n.tr("Same lookup from this caller in the last minute: \(recentLookupCount)",
                                 "Identyczne zapytania tego procesu w ostatniej minucie: \(recentLookupCount)", lang: lang))
                        .font(.callout.weight(.medium))
                        .fixedSize(horizontal: false, vertical: true)
                }

                HStack(spacing: 10) {
                    Image(systemName: event.actor.supplyChainManager != nil ? "shippingbox.fill" : "terminal.fill")
                        .font(.title2)
                        .foregroundStyle(.secondary)

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(event.actor.displayChain)
                                .font(.headline)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Text("PID \(event.actor.pid)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .fixedSize()
                        }
                        Text(event.actor.executablePath)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                let localizedVault = event.localizedVaultDisplayName(lang: lang)
                let attribution = event.agentAttribution
                VStack(spacing: 0) {
                    Divider()
                    factRow(
                        label: L10n.tr("Target", "Zasób", lang: lang),
                        icon: event.vaultCategory.symbolName,
                        value: "\(localizedVault) · \(AccessEvent.shortTargetLabel(for: event.touchedPath))"
                    )
                    if let transfer = event.transferObservation {
                        Divider()
                        factRow(
                            label: L10n.tr("Destination", "Cel", lang: lang),
                            icon: transfer.destinationKind.symbolName,
                            value: "\(transfer.destinationLabel) · \(transfer.confidence.localizedBadge(lang: lang))"
                        )
                    }
                    if event.vaultCategory == .agentWorkspace || attribution.hasRoleSeparationContext {
                        Divider()
                        factRow(
                            label: L10n.tr("Agent", "Agent", lang: lang),
                            icon: "sparkles.rectangle.stack",
                            value: attribution.agentState.displaySummary(lang: lang)
                        )
                        if let host = attribution.pluginHost {
                            Divider()
                            factRow(
                                label: L10n.tr("Host", "Host", lang: lang),
                                icon: "puzzlepiece.extension",
                                value: host.summaryLabel(lang: lang)
                            )
                        }
                    }
                    Divider()
                    factRow(
                        label: L10n.tr("Evidence", "Obserwacja", lang: lang),
                        icon: event.threatKind.symbolName,
                        value: event.evidenceLabel(lang)
                    )
                    Divider()
                    factRow(
                        label: L10n.tr("Signing", "Podpis", lang: lang),
                        icon: "checkmark.seal",
                        value: event.actor.codeSignature.localizedStatusBadge(lang: lang)
                    )
                    Divider()
                }
            }

            let actionState = AlertActionState(event: event, lang: lang)
            HStack(spacing: 8) {
                Menu {
                    ApprovalMenuItems(event: event, lang: lang, actionState: actionState,
                                      session: sessionPreview?.eventID == event.id ? sessionPreview?.caller : nil,
                                      onSession: onKeychainSession ?? { _ in onAllow(.session, false) }, onAllow: onAllow)
                } label: {
                    Text(L10n.tr("Allow", "Zezwól", lang: lang))
                        .frame(maxWidth: .infinity)
                }
                .menuStyle(.borderedButton)
                .disabled(!actionState.hasAnyAllowAction)
                .help(actionState.inlineNotice ?? actionState.allowMenuTooltip ?? "")

                Menu {
                    Button(L10n.tr("Deny & Kill Process (SIGKILL)", "Odrzuć i zakończ proces (SIGKILL)", lang: lang)) {
                        onDenyKill()
                    }
                } label: {
                    Text(L10n.tr("Deny", "Odrzuć", lang: lang))
                        .frame(maxWidth: .infinity)
                }
                .menuStyle(.borderedButton)
                .tint(.red)

                Button(L10n.tr("Details", "Szczegóły", lang: lang), action: onViewDetails)
                    .buttonStyle(.bordered)
            }
            .controlSize(.regular)
        }
    }

    private func factRow(label: String, icon: String, value: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: icon)
                .foregroundStyle(.secondary)
                .frame(width: 16)
                .accessibilityHidden(true)
            Text(label)
                .foregroundStyle(.secondary)
                .fixedSize()
            Spacer(minLength: 4)
            Text(value)
                .lineLimit(1)
                .truncationMode(.middle)
                .help(value)
        }
        .font(.callout)
        .padding(.vertical, 7)
        .accessibilityElement(children: .combine)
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
        onDenyKill: {},
        onViewDetails: {},
        onDismiss: {}
    )
}
