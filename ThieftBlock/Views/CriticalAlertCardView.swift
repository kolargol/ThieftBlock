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
        let isGenericUtility = event.actor.isGenericReaderOrExfiltrationLOLBin
        let allowPermanent = repeatOK
            && !isWorkspace
            && !lookup
            && !isGenericUtility
            && (!event.actor.isScriptRunner || scriptCanPinPermanent)
            && event.vaultCategory != .canaryTrap
        self.canAllowAlways = allowPermanent
        self.canAllowAllVaults = allowPermanent
            && !event.actor.isScriptRunner
            && !isGenericUtility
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
                    "Scoped to this caller binary, active parent session, and exact lookup.",
                    "Zgoda obejmuje ten program wywołujący, aktywną sesję nadrzędną i dokładne zapytanie.",
                    lang: lang
                )
            } else if isGenericUtility {
                self.allowMenuTooltip = L10n.tr(
                    "Timed rules for \(localizedVault) only — generic system file/network utilities cannot be trusted permanently.",
                    "Tylko zgody czasowe dla \(localizedVault) — ogólne narzędzia systemowe/sieciowe nie mogą otrzymać stałego zaufania.",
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
                    let cleanSessionName = L10n.sanitizeDisplayText(session.name)
                    Button(L10n.tr("Allow for This Session (until \(cleanSessionName) exits)",
                                   "Zezwól na tę sesję (do zakończenia procesu \(cleanSessionName))", lang: lang)) {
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
                    let cleanProcessName = L10n.sanitizeDisplayText(event.actor.processName)
                    let permanentSubject = event.actor.isScriptRunner
                        ? L10n.sanitizeDisplayText(event.actor.effectiveDisplayName)
                        : cleanProcessName
                    Divider()
                    Button(L10n.tr("Always Trust \(permanentSubject) for \(localizedVault)", "Zawsze ufaj \(permanentSubject) dla \(localizedVault)", lang: lang)) {
                        onAllow(.forever, false)
                    }
                    if actionState.canAllowAllVaults {
                        Button(L10n.tr("Always Trust \(cleanProcessName) for All Vaults", "Zawsze ufaj \(cleanProcessName) dla wszystkich sejfów", lang: lang)) {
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
    private let pendingQueuePosition: (index: Int, total: Int)?
    private let siblingBatch: ProtectionCoordinator.PendingSiblingBatch?
    private let onNavigateQueue: ((Int) -> Void)?
    private let onNextLookup: (() -> Void)?
    @State private var sessionPreview: KeychainSessionPreview?
    @ObservedObject private var presentationState: FloatingAlertPresentationState
    private let onKeychainSession: ((AncestorProcess) -> Void)?
    public let onAllow: (RuleDuration, Bool) -> Void
    private let onAllowSiblingBatchOnce: (() -> Void)?
    public let onDenyKill: () -> Void
    private let onDenyBlockPermanently: (() -> Void)?
    private let onDenySiblingBatch: (() -> Void)?
    public let onMute: (MutedAlertScope) -> Void
    public let onViewDetails: () -> Void
    public let onDismiss: () -> Void
    private let onDismissReviewNotice: (() -> Void)?
    @ObservedObject private var l10n = LocalizationManager.shared

    @MainActor
    public init(
        event: AccessEvent,
        recentLookupCount: Int = 0,
        approvalNotice: String? = nil,
        pendingQueuePosition: (index: Int, total: Int)? = nil,
        siblingBatch: ProtectionCoordinator.PendingSiblingBatch? = nil,
        presentationState: FloatingAlertPresentationState? = nil,
        onNavigateQueue: ((Int) -> Void)? = nil,
        onNextLookup: (() -> Void)? = nil,
        onKeychainSession: ((AncestorProcess) -> Void)? = nil,
        onAllow: @escaping (RuleDuration, Bool) -> Void,
        onAllowSiblingBatchOnce: (() -> Void)? = nil,
        onDenyKill: @escaping () -> Void,
        onDenyBlockPermanently: (() -> Void)? = nil,
        onDenySiblingBatch: (() -> Void)? = nil,
        onMute: @escaping (MutedAlertScope) -> Void = { _ in },
        onViewDetails: @escaping () -> Void,
        onDismiss: @escaping () -> Void,
        onDismissReviewNotice: (() -> Void)? = nil
    ) {
        self.event = event
        self.recentLookupCount = recentLookupCount
        self.approvalNotice = approvalNotice
        self.pendingQueuePosition = pendingQueuePosition
        self.siblingBatch = siblingBatch
        self._presentationState = ObservedObject(wrappedValue: presentationState ?? FloatingAlertPresentationState())
        self.onNavigateQueue = onNavigateQueue
        self.onNextLookup = onNextLookup
        self.onKeychainSession = onKeychainSession
        self.onAllow = onAllow
        self.onAllowSiblingBatchOnce = onAllowSiblingBatchOnce
        self.onDenyKill = onDenyKill
        self.onDenyBlockPermanently = onDenyBlockPermanently
        self.onDenySiblingBatch = onDenySiblingBatch
        self.onMute = onMute
        self.onViewDetails = onViewDetails
        self.onDismiss = onDismiss
        self.onDismissReviewNotice = onDismissReviewNotice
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
                Button(L10n.tr("Dismiss", "Zamknij", lang: lang), action: onDismissReviewNotice ?? onDismiss)
                    .buttonStyle(.bordered)
                Button(L10n.tr("Review Activity", "Przejrzyj aktywność", lang: lang), action: onViewDetails)
                    .buttonStyle(.borderedProminent)
            }
        }
    }

    private var accessDecision: some View {
        let lang = l10n.activeLanguage
        let localizedVault = event.localizedVaultDisplayName(lang: lang)
        let actionState = AlertActionState(event: event, lang: lang)
        let dwellLocked = presentationState.isActionDwellActive

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Image(systemName: "shield.lefthalf.filled")
                    .foregroundStyle(.orange)
                    .accessibilityHidden(true)
                Text("ThieftBlock").font(.headline)
                Text(event.statusLabel(lang)).foregroundStyle(.secondary)
                Spacer()
                if let queue = pendingQueuePosition, queue.total > 1 {
                    HStack(spacing: 4) {
                        if let onNavigateQueue {
                            Button {
                                onNavigateQueue(-1)
                            } label: {
                                Image(systemName: "chevron.left")
                                    .font(.caption.weight(.semibold))
                                    .frame(width: 18, height: 18)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(L10n.tr("Previous pending hold", "Poprzednie wstrzymanie", lang: lang))
                        }
                        Text(L10n.tr("\(queue.index) of \(queue.total) pending",
                                     "\(queue.index) z \(queue.total) oczekujących", lang: lang))
                            .font(.caption.monospacedDigit().weight(.medium))
                            .foregroundStyle(.secondary)
                        if let onNavigateQueue {
                            Button {
                                onNavigateQueue(1)
                            } label: {
                                Image(systemName: "chevron.right")
                                    .font(.caption.weight(.semibold))
                                    .frame(width: 18, height: 18)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(L10n.tr("Next pending hold", "Kolejne wstrzymanie", lang: lang))
                        }
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(.quaternary.opacity(0.6), in: Capsule())
                }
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
                        Text(L10n.sanitizeDisplayText(event.actor.executablePath))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                let attribution = event.agentAttribution
                VStack(spacing: 0) {
                    Divider()
                    factRow(
                        label: L10n.tr("Target", "Zasób", lang: lang),
                        icon: event.vaultCategory.symbolName,
                        value: "\(localizedVault) · \(AccessEvent.shortTargetLabel(for: event.touchedPath))"
                    )
                    if let commandPreview = event.compactCommandPreview {
                        Divider()
                        commandPreviewRow(
                            label: L10n.tr("Command", "Polecenie", lang: lang),
                            value: commandPreview
                        )
                    }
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

                if let inlineNotice = actionState.inlineNotice {
                    Label(inlineNotice, systemImage: "info.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            let hasBatchAllow = (siblingBatch?.allowOnceCount ?? 0) > 1 && onAllowSiblingBatchOnce != nil
            let hasSecondaryDenyItems = (event.canManageFutureAccess && onDenyBlockPermanently != nil)
                || ((siblingBatch?.denyCount ?? 0) > 1 && onDenySiblingBatch != nil)

            HStack(spacing: 8) {
                if actionState.isAllowOnceOnly && !hasBatchAllow {
                    Button {
                        onAllow(.once, false)
                    } label: {
                        Text(L10n.tr("Allow Once", "Zezwól raz", lang: lang))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(!actionState.hasAnyAllowAction || dwellLocked)
                    .help(actionState.inlineNotice ?? "")
                } else {
                    Menu {
                        ApprovalMenuItems(event: event, lang: lang, actionState: actionState,
                                          session: sessionPreview?.eventID == event.id ? sessionPreview?.caller : nil,
                                          onSession: onKeychainSession ?? { _ in onAllow(.session, false) }, onAllow: onAllow)
                        if let batch = siblingBatch, batch.allowOnceCount > 1, let onAllowSiblingBatchOnce {
                            let cleanCoord = L10n.sanitizeDisplayText(batch.coordinatorName)
                            Divider()
                            Button(L10n.tr("Allow All \(batch.allowOnceCount) Held Once (from \(cleanCoord))",
                                           "Zezwól wszystkim \(batch.allowOnceCount) raz (z \(cleanCoord))", lang: lang)) {
                                onAllowSiblingBatchOnce()
                            }
                        }
                    } label: {
                        Text(L10n.tr("Allow", "Zezwól", lang: lang))
                            .frame(maxWidth: .infinity)
                    }
                    .menuStyle(.borderedButton)
                    .disabled(!actionState.hasAnyAllowAction || dwellLocked)
                    .help(actionState.inlineNotice ?? actionState.allowMenuTooltip ?? "")
                }

                if hasSecondaryDenyItems {
                    Menu {
                        Button(L10n.tr("Deny & Kill Process (SIGKILL)", "Odrzuć i zakończ proces (SIGKILL)", lang: lang)) {
                            onDenyKill()
                        }
                        if event.canManageFutureAccess, let onDenyBlockPermanently {
                            let cleanProcessName = L10n.sanitizeDisplayText(event.actor.processName)
                            Button(L10n.tr("Deny & Always Block \(cleanProcessName) (\(localizedVault))",
                                           "Odrzuć i zawsze blokuj \(cleanProcessName) (\(localizedVault))", lang: lang)) {
                                onDenyBlockPermanently()
                            }
                        }
                        if let batch = siblingBatch, batch.denyCount > 1, let onDenySiblingBatch {
                            let cleanCoord = L10n.sanitizeDisplayText(batch.coordinatorName)
                            Divider()
                            Button(L10n.tr("Deny & Kill All \(batch.denyCount) Held (from \(cleanCoord))",
                                           "Odrzuć i zakończ wszystkie \(batch.denyCount) (z \(cleanCoord))", lang: lang)) {
                                onDenySiblingBatch()
                            }
                        }
                    } label: {
                        Text(L10n.tr("Deny & Kill", "Zablokuj", lang: lang))
                            .frame(maxWidth: .infinity)
                    } primaryAction: {
                        onDenyKill()
                    }
                    .menuStyle(.borderedButton)
                    .tint(.red)
                    .disabled(dwellLocked)
                } else {
                    Button(role: .destructive, action: onDenyKill) {
                        Text(L10n.tr("Deny & Kill", "Zablokuj", lang: lang))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .tint(.red)
                    .disabled(dwellLocked)
                }

                Button(L10n.tr("Details", "Szczegóły", lang: lang), action: onViewDetails)
                    .buttonStyle(.bordered)
            }
            .controlSize(.regular)
        }
    }

    private func factRow(label: String, icon: String, value: String) -> some View {
        let safeValue = L10n.sanitizeDisplayText(value)
        return HStack(spacing: 8) {
            Image(systemName: icon)
                .foregroundStyle(.secondary)
                .frame(width: 16)
                .accessibilityHidden(true)
            Text(label)
                .foregroundStyle(.secondary)
                .fixedSize()
            Spacer(minLength: 4)
            Text(safeValue)
                .lineLimit(1)
                .truncationMode(.middle)
                .help(safeValue)
        }
        .font(.callout)
        .padding(.vertical, 7)
        .accessibilityElement(children: .combine)
    }

    private func commandPreviewRow(label: String, value: String) -> some View {
        let safeValue = L10n.sanitizeDisplayText(value)
        return HStack(alignment: .top, spacing: 8) {
            Image(systemName: "apple.terminal")
                .foregroundStyle(.secondary)
                .frame(width: 16)
                .padding(.top, 1)
                .accessibilityHidden(true)
            Text(label)
                .foregroundStyle(.secondary)
                .fixedSize()
            Spacer(minLength: 4)
            Text(safeValue)
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundStyle(.primary)
                .lineLimit(2)
                .truncationMode(.tail)
                .multilineTextAlignment(.trailing)
                .help(safeValue)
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
