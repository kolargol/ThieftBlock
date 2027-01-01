import Foundation

public enum AccessVerdict: String, Codable, CaseIterable, Identifiable, Sendable {
    case allowed = "allowed"
    case held = "held"
    case stopped = "stopped"
    case watched = "watched"
    case alertOnly = "alertOnly"

    public var id: String { rawValue }

    public var isThreat: Bool {
        switch self {
        case .held, .stopped, .alertOnly: return true
        case .allowed, .watched: return false
        }
    }

    public var badgeText: String {
        self == .alertOnly ? "alert only" : rawValue
    }

    public func localizedBadgeText(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return badgeText }
        switch self {
        case .allowed: return "dozwolono"
        case .held: return "wstrzymano"
        case .stopped: return "zablokowano"
        case .watched: return "nadzór"
        case .alertOnly: return "tylko alert"
        }
    }
}

public enum ThreatKind: String, Codable, CaseIterable, Sendable {
    case ownerAccess = "Authorized owner"
    case trustedRule = "Allowed by user rule"
    case unauthorizedVaultAccess = "Storage access"
    case shellOrScriptSecretAccess = "Shell / script secret access"
    case symlinkOrAliasBypass = "Symlink / link bypass attempt"
    case hijackedOrTamperedApp = "Hijacked app"
    case codeInjectionOrFlagAbuse = "Injection / debug flag abuse"
    case keychainCLIDump = "Keychain CLI extraction"
    case sshAgentAbuse = "SSH agent socket query"
    case clipboardOrHistoryScraping = "Clipboard / history scrape"
    case fakePasswordPrompt = "Fake password prompt"
    case supplyChainScript = "Supply-chain package script"
    case canaryTripwire = "Canary tripwire triggered"
    case persistenceModification = "Autostart persistence change"
    case heuristicDataLeak = "Heuristic exfiltration / evasion"
    case removableOrCloudTransfer = "Removable / cloud sync transfer"

    public var symbolName: String {
        switch self {
        case .ownerAccess, .trustedRule: return "checkmark.shield.fill"
        case .unauthorizedVaultAccess: return "key.fill"
        case .shellOrScriptSecretAccess: return "terminal.fill"
        case .symlinkOrAliasBypass: return "link.badge.plus"
        case .hijackedOrTamperedApp: return "exclamationmark.triangle.fill"
        case .codeInjectionOrFlagAbuse: return "ladybug.fill"
        case .keychainCLIDump: return "lock.open.trianglebadge.exclamationmark.fill"
        case .sshAgentAbuse: return "key.radiowaves.forward.fill"
        case .clipboardOrHistoryScraping: return "doc.on.clipboard.fill"
        case .fakePasswordPrompt: return "rectangle.and.hand.point.up.left.filled"
        case .supplyChainScript: return "shippingbox.and.arrow.backward.fill"
        case .canaryTripwire: return "sensor.tag.radiowaves.forward.fill"
        case .persistenceModification: return "clock.badge.exclamationmark.fill"
        case .heuristicDataLeak: return "antenna.radiowaves.left.and.right.slash"
        case .removableOrCloudTransfer: return "externaldrive.fill.badge.arrow.right"
        }
    }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .ownerAccess: return "Autoryzowany właściciel"
        case .trustedRule: return "Dozwolono regułą użytkownika"
        case .unauthorizedVaultAccess: return "Dostęp do magazynu sekretów"
        case .shellOrScriptSecretAccess: return "Dostęp z powłoki / skryptu"
        case .symlinkOrAliasBypass: return "Próba obejścia dowiązaniem"
        case .hijackedOrTamperedApp: return "Podmieniona aplikacja"
        case .codeInjectionOrFlagAbuse: return "Wstrzyknięcie kodu / flagi debug"
        case .keychainCLIDump: return "Odczyt Pęku kluczy przez CLI"
        case .sshAgentAbuse: return "Odpytanie gniazda agenta SSH"
        case .clipboardOrHistoryScraping: return "Odczyt schowka / historii"
        case .fakePasswordPrompt: return "Fałszywe okno hasła"
        case .supplyChainScript: return "Skrypt pakietu (supply-chain)"
        case .canaryTripwire: return "Uruchomiono pułapkę Canary"
        case .persistenceModification: return "Zmiana autostartu / trwałości"
        case .heuristicDataLeak: return "Heurystyczny wyciek / obejście"
        case .removableOrCloudTransfer: return "Transfer na nośnik / do katalogu chmury"
        }
    }
}

public enum InterventionOutcome: String, Codable, Sendable {
    case protectedSystemProcess, activeInputEventTap
    case alertOnly, stopSent, suspended, killSent, exited, recycled, failed, resumeSent, openDenied, terminationBlocked, previousSession

    init(_ outcome: InterceptOutcome) {
        switch outcome {
        case .held: self = .stopSent
        case .stopped: self = .killSent
        case .resumed: self = .resumeSent
        case .processAlreadyExited: self = .exited
        case .targetProcessRecycled: self = .recycled
        case .protectedSystemProcess: self = .protectedSystemProcess
        case .activeInputEventTap: self = .activeInputEventTap
        case .permissionDenied: self = .failed
        }
    }

    func label(_ lang: ResolvedLanguage) -> String {
        switch self {
        case .alertOnly: return L10n.tr("Alert only", "Tylko alert", lang: lang)
        case .stopSent: return L10n.tr("SIGSTOP sent", "Wysłano SIGSTOP", lang: lang)
        case .suspended: return L10n.tr("Held", "Wstrzymano", lang: lang)
        case .killSent: return L10n.tr("SIGKILL sent", "Wysłano SIGKILL", lang: lang)
        case .resumeSent: return L10n.tr("SIGCONT sent", "Wysłano SIGCONT", lang: lang)
        case .exited: return L10n.tr("Process gone", "Brak procesu", lang: lang)
        case .recycled: return L10n.tr("PID reused", "PID zmieniony", lang: lang)
        case .protectedSystemProcess:
            return L10n.tr("Skipped — protected system process", "Pominięto — chroniony proces systemowy", lang: lang)
        case .activeInputEventTap:
            return L10n.tr("Skipped — active macOS input tap", "Pominięto — aktywny filtr wejścia macOS", lang: lang)
        case .failed: return L10n.tr("Action failed", "Błąd działania", lang: lang)
        case .openDenied: return L10n.tr("Open denied", "Odmowa otwarcia", lang: lang)
        case .terminationBlocked: return L10n.tr("Termination blocked", "Zablokowano zamknięcie", lang: lang)
        case .previousSession: return L10n.tr("Hold from a previous session", "Wstrzymanie z poprzedniej sesji", lang: lang)
        }
    }
}

struct HoldEvidence: Codable, Equatable, Sendable {
    let stopSentAtMs: Int64
    var suspensionConfirmedAtMs: Int64?
    private(set) var observedState: String
    private(set) var observedAtMs: Int64
    var killSentAtMs: Int64?
    var resumeSentAtMs: Int64?

    // ISO 8601 exports otherwise drop subsecond timing between watchdog checks.
    static var nowMs: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    init(stopSentAtMs: Int64, status: UInt32) {
        self.stopSentAtMs = stopSentAtMs
        observedAtMs = Self.nowMs
        observedState = Self.stateName(status)
        if status == 4 { suspensionConfirmedAtMs = observedAtMs }
    }

    mutating func observe(status: UInt32) {
        observedAtMs = Self.nowMs
        observedState = Self.stateName(status)
        if status == 4 && suspensionConfirmedAtMs == nil { suspensionConfirmedAtMs = observedAtMs }
    }

    private static func stateName(_ status: UInt32) -> String {
        switch status {
        case 2: return "SRUN"
        case 3: return "SSLEEP"
        case 4: return "SSTOP"
        case 5: return "SZOMB"
        default: return "BSD(\(status))"
        }
    }

    var watchdogKillNote: String {
        if suspensionConfirmedAtMs != nil {
            return L10n.tr("Process resumed without approval after confirmed suspension; watchdog sent SIGKILL.",
                           "Proces wznowiono bez zgody po potwierdzonym wstrzymaniu; strażnik wysłał SIGKILL.")
        }
        return L10n.tr("Suspension could not be confirmed; watchdog sent SIGKILL.",
                       "Nie potwierdzono wstrzymania procesu; strażnik wysłał SIGKILL.")
    }
}

struct SelfGuardRecovery: Codable, Equatable, Sendable {
    let previousPID: Int32
    let restoredFromBackup: Bool
    var exitObservedAt: Date?
    var checkedAt: Date?
    var monitoring: Monitoring?

    enum Monitoring: String, Codable, Sendable {
        case running, watchOnly, disabled, degraded, unconfirmed

        init(_ snapshot: MonitorSnapshot, mode: VaultProtectionMode) {
            let scanner = snapshot.scannerHealth()
            if mode == .disabled {
                self = .disabled
            } else if scanner == .degraded || snapshot.processes == .degraded {
                self = .degraded
            } else if scanner == .running && snapshot.processes == .running {
                self = mode == .watchOnly ? .watchOnly : .running
            } else {
                self = .unconfirmed
            }
        }
    }

    var secondsToConfirmation: TimeInterval? {
        guard monitoring == .running || monitoring == .watchOnly,
              let exitObservedAt, let checkedAt, checkedAt >= exitObservedAt else { return nil }
        return checkedAt.timeIntervalSince(exitObservedAt)
    }

    private func status(_ lang: ResolvedLanguage) -> String {
        switch monitoring {
        case .disabled:
            return L10n.tr("Monitoring was disabled.", "Monitorowanie było wyłączone.", lang: lang)
        case .degraded:
            return L10n.tr("Monitoring was degraded.", "Monitorowanie działało częściowo.", lang: lang)
        case .unconfirmed, nil:
            return L10n.tr("Monitoring could not be confirmed.", "Nie potwierdzono monitorowania.", lang: lang)
        case .running, .watchOnly:
            let mode = monitoring == .watchOnly
                ? L10n.tr("Watch Only", "Tylko obserwacja", lang: lang)
                : L10n.tr("Monitoring", "Monitorowanie", lang: lang)
            guard let secondsToConfirmation else {
                return L10n.tr("\(mode) confirmed. Recovery time unknown.",
                               "\(mode) — potwierdzono. Czas przywracania nieznany.", lang: lang)
            }
            let seconds = secondsToConfirmation.formatted(.number.precision(.fractionLength(1)))
            return L10n.tr("\(mode) confirmed about \(seconds) s after the observed exit.",
                           "\(mode) — potwierdzono ok. \(seconds) s po wykryciu zakończenia procesu.", lang: lang)
        }
    }

    func description(_ lang: ResolvedLanguage) -> String {
        let restart = restoredFromBackup
            ? L10n.tr("Self-Guard used a verified backup to restart ThieftBlock.",
                      "Self-Guard użył zweryfikowanej kopii zapasowej, aby ponownie uruchomić ThieftBlock.", lang: lang)
            : L10n.tr("ThieftBlock restarted after an unexpected exit.",
                      "ThieftBlock uruchomił się ponownie po nieoczekiwanym zakończeniu.", lang: lang)
        return restart + " " + L10n.tr(
            "The cause is unknown. File access while the app was down may have gone undetected.",
            "Przyczyna jest nieznana. Dostęp do plików podczas przerwy mógł pozostać niewykryty.", lang: lang)
            + "\n\n" + status(lang)
    }
}

public struct AccessEvent: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var timestamp: Date
    public var actor: ProcessInfoRecord
    public var vaultID: String
    public var vaultName: String
    public var vaultCategory: VaultCategory
    public var touchedPath: String
    public var targetSummary: String
    public var operation: String
    public var verdict: AccessVerdict
    public let initialVerdict: AccessVerdict?
    public var threatKind: ThreatKind
    public var reason: String
    public var detectionLayer: String
    public var isProcessCurrentlyHeld: Bool
    public var resolutionNote: String?
    public var intervention: InterventionOutcome?
    var holdEvidence: HoldEvidence?
    public var observedOnInitialScan: Bool?
    public var isFirstWorkspaceAccess: Bool?
    public var transferObservation: TransferObservation?
    public var isMuted: Bool?
    /// `true` when this event targets an ownerless hold-all Custom Vault or Canary Trap where unscoped `"All Vaults"`
    /// (`vaultID == nil`) grants must never be offered or created (`CWE-863`).
    public var requiresVaultScopedApproval: Bool?
    public var matchedRuleID: UUID?
    var selfGuardRecovery: SelfGuardRecovery?

    mutating func recordHoldObservation(_ evidence: HoldEvidence, outcome: InterceptOutcome) {
        holdEvidence = evidence
        if outcome == .held && evidence.observedState == "SSTOP" { intervention = .suspended }
    }

    mutating func recordIntervention(_ outcome: InterceptOutcome) {
        intervention = InterventionOutcome(outcome)
        if outcome == .resumed { holdEvidence?.resumeSentAtMs = HoldEvidence.nowMs }
        if outcome == .stopped, holdEvidence?.killSentAtMs == nil { holdEvidence?.killSentAtMs = HoldEvidence.nowMs }
    }

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        actor: ProcessInfoRecord,
        vaultID: String,
        vaultName: String,
        vaultCategory: VaultCategory,
        touchedPath: String,
        targetSummary: String? = nil,
        operation: String = "reads",
        verdict: AccessVerdict,
        threatKind: ThreatKind,
        reason: String,
        detectionLayer: String = "macOS Guard",
        isProcessCurrentlyHeld: Bool = false,
        resolutionNote: String? = nil,
        intervention: InterventionOutcome? = nil,
        observedOnInitialScan: Bool? = nil,
        isFirstWorkspaceAccess: Bool? = nil,
        transferObservation: TransferObservation? = nil,
        isMuted: Bool? = nil,
        requiresVaultScopedApproval: Bool? = nil,
        matchedRuleID: UUID? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.actor = actor
        self.vaultID = vaultID
        self.vaultName = vaultName
        self.vaultCategory = vaultCategory
        self.touchedPath = touchedPath
        self.targetSummary = targetSummary ?? Self.summarizeTarget(vaultName: vaultName, path: touchedPath)
        self.operation = detectionLayer == "VNode/libproc" && operation == "reads" ? "open file observed" : operation
        self.observedOnInitialScan = observedOnInitialScan
        self.isFirstWorkspaceAccess = isFirstWorkspaceAccess
        self.transferObservation = transferObservation
        self.isMuted = isMuted
        self.requiresVaultScopedApproval = requiresVaultScopedApproval
        self.matchedRuleID = matchedRuleID
        let recordedVerdict: AccessVerdict = (intervention == .alertOnly || intervention == .activeInputEventTap) ? .alertOnly : verdict
        self.verdict = recordedVerdict
        self.initialVerdict = recordedVerdict
        self.threatKind = threatKind
        self.reason = reason
        self.detectionLayer = detectionLayer
        self.isProcessCurrentlyHeld = isProcessCurrentlyHeld
        self.resolutionNote = resolutionNote
        self.intervention = intervention
    }

    var wasAlerted: Bool { isMuted != true && (initialVerdict ?? verdict).isThreat }
    // A Self-Guard notification describes the app's state, never a pending file access decision.
    var isSelfGuardNotice: Bool { detectionLayer == "Self-Guard" }
    var isSelfGuardRecovery: Bool { isSelfGuardNotice && verdict == .alertOnly }
    func selfGuardMessage(_ lang: ResolvedLanguage) -> String {
        if let selfGuardRecovery { return selfGuardRecovery.description(lang) }
        if isSelfGuardRecovery {
            return L10n.tr("ThieftBlock restarted. The cause and duration of the interruption are unknown.",
                           "ThieftBlock uruchomił się ponownie. Przyczyna i czas trwania przerwy są nieznane.", lang: lang)
        }
        return reason
    }
    var canManageFutureAccess: Bool {
        let isActionableVerdict = verdict.isThreat
            || (verdict == .watched && threatKind != .ownerAccess && threatKind != .trustedRule)
        return isActionableVerdict
            && !isSelfGuardNotice
            && !readerUnconfirmed
            && detectionLayer != FileAccessMonitor.transferOnlyLayer
            && actor.executablePath.hasPrefix("/")
            && !vaultID.isEmpty
    }

    func permanentBlockWarning(_ lang: ResolvedLanguage) -> String {
        let vault = localizedVaultDisplayName(lang: lang)
        var lines = [actor.executablePath, vault,
                     L10n.tr("This rule applies to future matching processes across this vault, including other files and commands.",
                             "Reguła obejmie przyszłe pasujące procesy w całym sejfie, także inne pliki i polecenia.", lang: lang)]
        if actor.codeSignature.bundleID?.isEmpty == false && actor.codeSignature.teamID?.isEmpty == false {
            lines.append(L10n.tr("The same signed app can also match at other locations.",
                                 "Ta sama podpisana aplikacja może pasować również w innych lokalizacjach.", lang: lang))
        }
        if vaultID == "shell.ssh" || ProcessInspector.fastLastPathComponent(actor.executablePath) == "ssh" {
            lines.append(L10n.tr("SSH connections, Git operations and automation may be interrupted.",
                                 "Połączenia SSH, operacje Git i automatyzacja mogą przestać działać.", lang: lang))
        }
        if requiresLiveDecision {
            lines.append(L10n.tr("ThieftBlock will also try to terminate this process and other matching holds.",
                                 "ThieftBlock spróbuje też zakończyć ten proces i inne pasujące wstrzymane procesy.", lang: lang))
        }
        return lines.joined(separator: "\n\n")
    }

    var requiresLiveDecision: Bool {
        isProcessCurrentlyHeld && !isSelfGuardNotice && !readerUnconfirmed
    }

    func reviewMessage(_ lang: ResolvedLanguage) -> String {
        if readerUnconfirmed {
            return L10n.tr("Only the access timestamp changed. The reader is unknown.",
                           "Zmienił się tylko czas dostępu. Nie ustalono, który proces odczytał plik.", lang: lang)
        }
        switch intervention {
        case .exited:
            return L10n.tr("The process has exited. It may have accessed protected data.",
                           "Proces zakończył się. Mógł uzyskać dostęp do chronionych danych.", lang: lang)
        case .recycled:
            return L10n.tr("The process ID was reused. The original process may have accessed protected data.",
                           "Identyfikator procesu został użyty ponownie. Poprzedni proces mógł uzyskać dostęp do chronionych danych.", lang: lang)
        case .failed:
            return L10n.tr("Intervention failed. The process may still be running and may have accessed protected data.",
                           "Interwencja nie powiodła się. Proces może nadal działać i mógł uzyskać dostęp do chronionych danych.", lang: lang)
        case .killSent:
            return L10n.tr("ThieftBlock sent SIGKILL. The process may already have accessed protected data.",
                           "ThieftBlock wysłał SIGKILL. Proces mógł wcześniej uzyskać dostęp do chronionych danych.", lang: lang)
        case .protectedSystemProcess, .activeInputEventTap, .openDenied, .terminationBlocked:
            return interventionExplanation(lang)
        default:
            return L10n.tr("Review the recorded evidence in Activity. No decision is pending for this event.",
                           "Sprawdź szczegóły w Aktywności. To zdarzenie nie wymaga decyzji.", lang: lang)
        }
    }

    var canMuteAlert: Bool { isAlertOnlyEvent && !isSelfGuardNotice && intervention != .activeInputEventTap }
    var readerUnconfirmed: Bool { detectionLayer == "APFS Atime Sentinel" }
    public var isAlertOnlyEvent: Bool {
        !isProcessCurrentlyHeld && (verdict == .alertOnly || intervention == .alertOnly || readerUnconfirmed)
    }

    public var agentAttribution: AgentAttribution {
        AgentAttribution.analyze(actor, readerUnconfirmed: readerUnconfirmed)
    }

    var hasRepeatApprovalIdentity: Bool {
        actor.approvalHash != nil || (vaultCategory != .agentWorkspace && actor.hasBoundApprovalIdentity)
    }

    func supportsWorkspaceTask(_ attribution: AgentAttribution) -> Bool {
        vaultCategory == .agentWorkspace && hasRepeatApprovalIdentity && !readerUnconfirmed && threatKind != .symlinkOrAliasBypass
            && !attribution.hasAmbiguousAncestry
            && (attribution.agentState.isIdentifiedAgent || !actor.isScriptRunner || attribution.child.scriptPath != nil)
    }

    var isRoutineInitialObservation: Bool {
        observedOnInitialScan == true && threatKind == .ownerAccess && !wasAlerted
            && AccessLogGrouping.isGroupableRoutineAllowedEvent(self)
    }

    func backgroundServiceName(_ lang: ResolvedLanguage) -> String? {
        let signature = actor.codeSignature
        guard signature.isSigned, signature.isValid, signature.isApplePlatformBinary, !signature.isAdHoc else { return nil }
        switch signature.bundleID {
        case "com.apple.accountsd": return L10n.tr("Apple Accounts Service", "Usługa kont Apple", lang: lang)
        case "com.apple.Notes.IntentsExtension": return L10n.tr("Notes — Siri & Shortcuts", "Notatki — Siri i Skróty", lang: lang)
        case "com.apple.Notes.WidgetExtension": return L10n.tr("Notes Widget", "Widżet Notatek", lang: lang)
        case "com.apple.cloudd": return L10n.tr("iCloud Service", "Usługa iCloud", lang: lang)
        case "com.apple.bird": return "iCloud Drive"
        case "com.apple.suggestd": return L10n.tr("Siri Suggestions", "Sugestie Siri", lang: lang)
        case "com.apple.securityd": return L10n.tr("Keychain Service", "Usługa pęku kluczy", lang: lang)
        case "com.apple.SafariBookmarksSyncAgent": return L10n.tr("Safari Bookmark Sync", "Synchronizacja zakładek Safari", lang: lang)
        default: return nil
        }
    }

    func evidenceLabel(_ lang: ResolvedLanguage) -> String {
        if isFirstWorkspaceAccess == true {
            return L10n.tr("First workspace access", "Pierwszy dostęp do obszaru", lang: lang)
        }
        if observedOnInitialScan == true {
            return detectionLayer == "UNIX Socket/libproc"
                ? L10n.tr("Socket at first scan", "Gniazdo przy pierwszym skanie", lang: lang)
                : L10n.tr("Open at first scan", "Otwarty przy pierwszym skanie", lang: lang)
        }
        switch detectionLayer {
        case "APFS Atime Sentinel": return L10n.tr("Access time changed; reader unknown", "Zmiana czasu dostępu; czytelnik nieznany", lang: lang)
        case "CLI Guard", "EVFILT_PROC/Exec": return L10n.tr("Command intent", "Zamiar polecenia", lang: lang)
        case "VNode/libproc" where operation == FileAccessMonitor.directoryOperation:
            return L10n.tr("Read-only directory observed", "Katalog otwarty tylko do odczytu", lang: lang)
        case "VNode/libproc": return L10n.tr("Open file observed", "Otwarty plik", lang: lang)
        case FileAccessMonitor.transferOnlyLayer:
            return L10n.tr("Destination open for writing", "Cel otwarty do zapisu", lang: lang)
        case "UNIX Socket/libproc": return L10n.tr("Socket observed", "Wykryto gniazdo", lang: lang)
        default: return detectionLayer
        }
    }

    var isDecoyObservation: Bool {
        threatKind == .canaryTripwire || vaultCategory == .canaryTrap || vaultID == "canary.honeypot"
    }

    var isLiveKeychainLookupObservation: Bool {
        !isSelfGuardNotice
            && !readerUnconfirmed
            && actor.isKeychainPasswordLookup
            && (detectionLayer == "CLI Guard" || detectionLayer == "VNode/libproc")
    }

    var supportsKeychainSessionApproval: Bool {
        isLiveKeychainLookupObservation && actor.keychainCaller != nil
    }

    var hasUnresolvedReadExposure: Bool {
        !isDecoyObservation && intervention != .openDenied && intervention != .terminationBlocked
    }
    var suspensionConfirmed: Bool { intervention == .suspended || holdEvidence?.suspensionConfirmedAtMs != nil }
    var suspensionRequested: Bool { suspensionConfirmed || intervention == .stopSent || holdEvidence != nil }

    func interventionExplanation(_ lang: ResolvedLanguage) -> String {
        switch intervention {
        case .protectedSystemProcess:
            return L10n.tr("ThieftBlock skipped intervention to preserve macOS stability. File access may have occurred.",
                           "ThieftBlock pominął interwencję dla zachowania stabilności macOS. Mogło dojść do odczytu pliku.", lang: lang)
        case .activeInputEventTap:
            return L10n.tr("ThieftBlock skipped SIGSTOP because this process holds an active macOS input tap (freezing it would lock mouse or keyboard input). File access may have occurred.",
                           "ThieftBlock pominął SIGSTOP, ponieważ proces utrzymuje aktywny filtr wejścia macOS (wstrzymanie zablokowałoby mysz lub klawiaturę). Mogło dojść do odczytu pliku.", lang: lang)
        case .openDenied:
            return L10n.tr("Open denied before descriptor return", "Odmowa otwarcia przed zwróceniem deskryptora", lang: lang)
        case .terminationBlocked:
            return L10n.tr("External termination attempt blocked by Self-Guard", "Próba zewnętrznego zamknięcia zablokowana przez Self-Guard", lang: lang)
        case .stopSent, .suspended:
            return suspensionConfirmed
                ? L10n.tr("Suspension confirmed (SSTOP); prior read not ruled out", "Potwierdzono SSTOP; wcześniejszy odczyt niewykluczony", lang: lang)
                : L10n.tr("SIGSTOP sent; suspension unconfirmed", "Wysłano SIGSTOP; brak potwierdzenia wstrzymania", lang: lang)
        case .killSent:
            return suspensionConfirmed
                ? L10n.tr("SIGKILL sent after confirmed suspension", "Wysłano SIGKILL po potwierdzonym wstrzymaniu", lang: lang)
                : L10n.tr("SIGKILL sent; prior read not ruled out", "Wysłano SIGKILL; wcześniejszy odczyt niewykluczony", lang: lang)
        default: return statusLabel(lang)
        }
    }

    func statusLabel(_ lang: ResolvedLanguage) -> String {
        if intervention == .failed && isProcessCurrentlyHeld {
            return L10n.tr("Signal failed; decision still pending", "Błąd sygnału; decyzja nadal oczekuje", lang: lang)
        }
        if intervention == .stopSent && suspensionConfirmed {
            return L10n.tr("Suspension confirmed", "Potwierdzono wstrzymanie", lang: lang)
        }
        if let intervention { return intervention.label(lang) }
        if verdict.isThreat { return L10n.tr("Unverified", "Niepotwierdzone", lang: lang) }
        return verdict.localizedBadgeText(lang: lang)
    }

    public var alertHeadline: String { localizedAlertHeadline(lang: .english) }

    public func localizedVaultDisplayName(lang: ResolvedLanguage = L10n.current) -> String {
        if isSelfGuardNotice {
            return L10n.tr("ThieftBlock Self-Guard", "Ochrona własna ThieftBlock (Self-Guard)", lang: lang)
        }
        return L10n.localizedVaultName(id: vaultID, fallbackName: vaultName, lang: lang)
    }

    public func localizedReason(lang: ResolvedLanguage = L10n.current) -> String {
        if let recovery = selfGuardRecovery {
            return recovery.description(lang)
        }
        if isSelfGuardNotice {
            if operation.hasPrefix("signals (") && operation.hasSuffix(")") {
                let sigName = String(operation.dropFirst("signals (".count).dropLast())
                return L10n.tr(
                    "Self-Guard intercepted and ignored external termination signal \(sigName).",
                    "Self-Guard przechwycił i zignorował zewnętrzny sygnał zakończenia \(sigName).",
                    lang: lang
                )
            }
            if operation == "quit AppleEvent" {
                let caller = actor.pid > 0 ? actor.displayChain : L10n.localizedProcessActorName(actor.processName, lang: lang)
                return L10n.tr(
                    "\(caller) attempted to terminate ThieftBlock via AppleEvent (kAEQuitApplication) — blocked by Self-Guard.",
                    "\(caller) próbował zamknąć ThieftBlock przez AppleEvent (kAEQuitApplication) — zablokowano przez Self-Guard.",
                    lang: lang
                )
            }
            if operation.hasPrefix("synthetic UI (") && operation.hasSuffix(")") {
                let action = String(operation.dropFirst("synthetic UI (".count).dropLast())
                return ProtectionCoordinator.blockedInputMessage(action: action, actor: actor, lang: lang)
            }
            if operation == "unfrozen via SIGCONT" {
                if lang == .polish, reason.hasPrefix("Self-Guard root daemon detected ") {
                    let digits = reason.split(separator: " ").compactMap { Int($0) }.first ?? 1
                    return "Demon root Self-Guard wykrył próbę zamrożenia ThieftBlock sygnałem SIGSTOP (\(digits)×) i natychmiast wznowił ochronę sygnałem SIGCONT."
                }
                if lang == .english, reason.hasPrefix("Demon root Self-Guard") {
                    let digits = reason.components(separatedBy: CharacterSet.decimalDigits.inverted).compactMap { Int($0) }.first ?? 1
                    return "Self-Guard root daemon detected \(digits) external SIGSTOP suspension attempt(s) against ThieftBlock and immediately resumed protection via SIGCONT."
                }
            }
            return reason
        }
        return L10n.localizedEventReason(
            reason,
            vaultName: vaultName,
            localizedVault: localizedVaultDisplayName(lang: lang),
            lang: lang
        )
    }

    public func localizedTargetSummary(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return targetSummary }
        let localizedVault = localizedVaultDisplayName(lang: lang)
        let last = Self.shortTargetLabel(for: touchedPath)
        if last.isEmpty || last == vaultName || last == localizedVault {
            return localizedVault
        }
        if last == "Login Data" {
            return "\(localizedVault) — zapisane hasła"
        }
        if last == "Cookies" || last == "cookies.sqlite" || last == "Cookies.binarycookies" {
            return "\(localizedVault) — ciasteczka"
        }
        if last == "logins.json" || last == "key4.db" {
            return "\(localizedVault) — logowania (\(last))"
        }
        if last.hasSuffix(".keychain-db") || last.hasSuffix(".keychain") {
            return "Pęk kluczy macOS (\(last))"
        }
        return "\(localizedVault) (\(last))"
    }

    public func localizedAlertHeadline(lang: ResolvedLanguage = L10n.current, includeStatus: Bool = true) -> String {
        if isSelfGuardRecovery {
            return L10n.tr("Protection was interrupted", "Przerwa w ochronie", lang: lang)
        }
        let target = L10n.sanitizeDisplayText(localizedTargetSummary(lang: lang))
        if readerUnconfirmed { return "\(evidenceLabel(lang)): \(target)" }
        if actor.isKeychainPasswordLookup {
            let caller = L10n.sanitizeDisplayText(
                actor.keychainCaller?.name ?? L10n.tr("Unknown caller", "Nieznany proces", lang: lang)
            )
            let service = L10n.sanitizeDisplayText(actor.keychainService ?? localizedVaultDisplayName(lang: lang))
            return L10n.tr("\(caller) requested a Keychain lookup via security: \(service)",
                           "\(caller) żąda wyszukania w Pęku kluczy przez security: \(service)", lang: lang)
        }
        let subjectLabel = backgroundServiceName(lang)
            ?? (actor.pid <= 0 ? L10n.localizedProcessActorName(actor.processName, lang: lang) : actor.effectiveDisplayName)
        let subject = "\(subjectLabel) · \(target)"
        return includeStatus ? "\(subject) — \(statusLabel(lang))" : subject
    }

    var redactedCommandLine: String {
        ProtectionCoordinator.redactExportedEventSecrets(self).actor.commandLineDisplay
    }

    /// Compact, secret-redacted, Bidi-sanitized command preview for live alert cards (`nil` when only `argv[0]` is present).
    public var compactCommandPreview: String? {
        guard !readerUnconfirmed, !isSelfGuardNotice, actor.arguments.count >= 2 else {
            return nil
        }
        if actor.arguments.count == 2 && actor.arguments[1].hasPrefix("-psn_") {
            return nil
        }
        var redacted = ProtectionCoordinator.redactExportedEventSecrets(self).actor.arguments
        guard !redacted.isEmpty else { return nil }
        let base = ProcessInspector.fastLastPathComponent(redacted[0])
        if !base.isEmpty {
            redacted[0] = base
        }
        let preview = L10n.sanitizeDisplayText(redacted.joined(separator: " "), allowNewlines: false)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return preview.isEmpty ? nil : preview
    }

    public func formattedForensicReport(lang: ResolvedLanguage = .english) -> String {
        let iso = ISO8601DateFormatter()
        if lang == .polish {
            var lines: [String] = [
                "ThieftBlock — Analiza zdarzenia",
                "────────────────────────────────────────",
                "Czas            : \(iso.string(from: timestamp))",
                "Werdykt reguł   : \((initialVerdict ?? verdict).localizedBadgeText(lang: .polish).uppercased())",
                "Wynik           : \(statusLabel(lang))",
                "Obserwacja      : \(evidenceLabel(lang))",
                "Podsumowanie    : \(localizedAlertHeadline(lang: .polish))",
                "Powód           : \(localizedReason(lang: .polish))"
            ]
            if let note = resolutionNote, !note.isEmpty {
                lines.append("Rozstrzygnięcie : \(L10n.localizedResolutionNote(note, lang: .polish))")
            }
            lines.append(contentsOf: [
                "Sejf            : \(localizedVaultDisplayName(lang: .polish)) [\(vaultID) · \(vaultCategory.localizedTitle(lang: .polish))]",
                "Ścieżka zasobu  : \(touchedPath)",
                "Operacja        : \(L10n.localizedOperationVerb(operation, lang: .polish))",
                "Warstwa detekcji: \(detectionLayer)",
                "Klasa zagrożenia: \(threatKind.localizedTitle(lang: .polish))",
                "Proces          : \(L10n.sanitizeDisplayText(actor.processName)) (PID \(actor.pid), PPID \(actor.ppid), UID \(actor.uid))",
                "Plik wyk.       : \(L10n.sanitizeDisplayText(actor.executablePath))",
                "Drzewo procesów : \(actor.fullDisplayChain)"
            ])
            let attr = agentAttribution
            if vaultCategory == .agentWorkspace || attr.hasRoleSeparationContext {
                lines.append("Przypisanie AI  : \(attr.agentState.displaySummary(lang: .polish))")
                if let app = attr.application {
                    lines.append("Aplikacja       : \(app.summaryLabel(lang: .polish))")
                }
                if let host = attr.pluginHost {
                    lines.append("Host wtyczek    : \(host.summaryLabel(lang: .polish))")
                }
                if let term = attr.terminal {
                    lines.append("Terminal/powłoka: \(term.summaryLabel(lang: .polish))")
                }
                lines.append("Proces potomny  : \(attr.child.summaryLabel(lang: .polish))")
            }
            if let transfer = transferObservation {
                lines.append("Źródło transferu: \(transfer.sourcePath)")
                lines.append("Cel transferu   : \(transfer.destinationDisplayTitle(lang: .polish)) [\(transfer.destinationPath)]")
                lines.append("Stan dostarczen.: \(transfer.deliveryState.localizedExplanation(destinationKind: transfer.destinationKind, lang: .polish))")
                lines.append("Pewność dowodu  : \(transfer.confidence.localizedBadge(lang: .polish)) — \(transfer.evidenceBasis.localizedExplanation(lang: .polish))")
            }
            if !actor.arguments.isEmpty {
                lines.append("Wiersz poleceń  : \(redactedCommandLine)")
            }
            lines.append("Podpis kodu     : \(actor.codeSignature.localizedStatusBadge(lang: .polish))")
            if let authority = actor.codeSignature.signingAuthority {
                lines.append("Wystawca        : \(authority)")
            }
            if let bundle = actor.codeSignature.bundleID {
                lines.append("Bundle ID       : \(bundle)")
            }
            if let team = actor.codeSignature.teamID {
                lines.append("Team ID         : \(team)")
            }
            if !actor.suspiciousFlags.isEmpty {
                lines.append("Flagi wstrzyk.  : \(actor.suspiciousFlags.joined(separator: ", "))")
            }
            return lines.joined(separator: "\n")
        }

        var lines: [String] = [
            "ThieftBlock Event Forensics",
            "────────────────────────────────────────",
            "Timestamp       : \(iso.string(from: timestamp))",
            "Policy verdict  : \((initialVerdict ?? verdict).badgeText.uppercased())",
            "Outcome         : \(statusLabel(lang))",
            "Evidence        : \(evidenceLabel(lang))",
            "Headline        : \(alertHeadline)",
            "Reason          : \(localizedReason(lang: .english))"
        ]
        if let note = resolutionNote, !note.isEmpty {
            lines.append("Resolution      : \(L10n.localizedResolutionNote(note, lang: .english))")
        }
        lines.append(contentsOf: [
            "Vault           : \(L10n.sanitizeDisplayText(vaultName)) [\(vaultID) · \(vaultCategory.rawValue)]",
            "Touched Path    : \(L10n.sanitizeDisplayText(touchedPath))",
            "Operation       : \(operation)",
            "Detection Layer : \(detectionLayer)",
            "Threat Class    : \(threatKind.rawValue)",
            "Process         : \(L10n.sanitizeDisplayText(actor.processName)) (PID \(actor.pid), PPID \(actor.ppid), UID \(actor.uid))",
            "Executable      : \(L10n.sanitizeDisplayText(actor.executablePath))",
            "Process Tree    : \(actor.fullDisplayChain)"
        ])
        let attr = agentAttribution
        if vaultCategory == .agentWorkspace || attr.hasRoleSeparationContext {
            lines.append("Agent Identity  : \(attr.agentState.displaySummary(lang: .english))")
            if let app = attr.application {
                lines.append("Application     : \(app.summaryLabel(lang: .english))")
            }
            if let host = attr.pluginHost {
                lines.append("Plugin Host     : \(host.summaryLabel(lang: .english))")
            }
            if let term = attr.terminal {
                lines.append("Terminal / Shell: \(term.summaryLabel(lang: .english))")
            }
            lines.append("Child Process   : \(attr.child.summaryLabel(lang: .english))")
        }
        if let transfer = transferObservation {
            lines.append("Transfer Source : \(transfer.sourcePath)")
            lines.append("Transfer Dest   : \(transfer.destinationDisplayTitle(lang: .english)) [\(transfer.destinationPath)]")
            lines.append("Delivery State  : \(transfer.deliveryState.localizedExplanation(destinationKind: transfer.destinationKind, lang: .english))")
            lines.append("Confidence      : \(transfer.confidence.localizedBadge(lang: .english)) — \(transfer.evidenceBasis.localizedExplanation(lang: .english))")
        }
        if !actor.arguments.isEmpty {
            lines.append("Command Line    : \(redactedCommandLine)")
        }
        lines.append("Code Signature  : \(actor.codeSignature.statusBadge)")
        if let authority = actor.codeSignature.signingAuthority {
            lines.append("Authority       : \(authority)")
        }
        if let bundle = actor.codeSignature.bundleID {
            lines.append("Bundle ID       : \(bundle)")
        }
        if let team = actor.codeSignature.teamID {
            lines.append("Team ID         : \(team)")
        }
        if !actor.suspiciousFlags.isEmpty {
            lines.append("Injection Flags : \(actor.suspiciousFlags.joined(separator: ", "))")
        }
        return lines.joined(separator: "\n")
    }

    public func singleEventJSONString() -> String? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(ProtectionCoordinator.redactExportedEventSecrets(self)) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public static func shortTargetLabel(for rawPath: String) -> String {
        let trimmed = L10n.sanitizeDisplayText(rawPath).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }

        // Structured SSH agent labels such as `SSH_AUTH_SOCK (/private/tmp/.../Listeners)` or `... [ForwardAgent -A]`
        if trimmed.hasPrefix("SSH_AUTH_SOCK (") {
            let forwarded = trimmed.contains("[ForwardAgent -A]")
            let afterPrefix = trimmed.dropFirst("SSH_AUTH_SOCK (".count)
            if let closeParen = afterPrefix.firstIndex(of: ")") {
                let innerPath = String(afterPrefix[..<closeParen])
                let innerBase = ProcessInspector.fastLastPathComponent(innerPath)
                if !innerBase.isEmpty && innerBase != "Listeners" {
                    return forwarded ? "SSH_AUTH_SOCK · \(innerBase) (-A)" : "SSH_AUTH_SOCK · \(innerBase)"
                }
            }
            return forwarded ? "SSH_AUTH_SOCK (-A)" : "SSH_AUTH_SOCK"
        }

        // Preserve non-path descriptive targets (`Keychain query (...)`, `Git credential helper (https://...)`, `$SSH_AUTH_SOCK (ssh-add)`)
        // without splitting on `/` inside parentheses.
        if !trimmed.hasPrefix("/") && !trimmed.hasPrefix("~") {
            return trimmed
        }

        let canonical = FileAccessMonitor.canonicalizeSQLiteSidecar(trimmed, forDisplay: true)
        return ProcessInspector.fastLastPathComponent(canonical)
    }

    public static func summarizeTarget(vaultName: String, path: String) -> String {
        let last = shortTargetLabel(for: path)
        if last.isEmpty || last == vaultName {
            return vaultName
        }
        if last == "Login Data" {
            return "\(vaultName) saved passwords"
        }
        if last == "Cookies" || last == "cookies.sqlite" || last == "Cookies.binarycookies" {
            return "\(vaultName) cookies"
        }
        if last == "logins.json" || last == "key4.db" {
            return "\(vaultName) logins (\(last))"
        }
        if last.hasSuffix(".keychain-db") || last.hasSuffix(".keychain") {
            return "macOS Keychain (\(last))"
        }
        return "\(vaultName) (\(last))"
    }
}

// MARK: - Collapsible Folder Grouping for Repetitive Allowed Application Accesses

public struct AllowedAccessGroup: Identifiable, Equatable, Sendable {
    public var id: String
    public var primaryProcessName: String
    public var distinctProcessNames: [String]
    public var vaultID: String
    public var vaultName: String
    public var vaultCategory: VaultCategory
    public var latestTimestamp: Date
    public var earliestTimestamp: Date
    public var events: [AccessEvent]

    public var latestEvent: AccessEvent {
        events[0]
    }

    public var isAlertOnlyGroup: Bool {
        latestEvent.isAlertOnlyEvent
    }

    public var isAllMuted: Bool {
        isAlertOnlyGroup && events.allSatisfy { $0.isMuted == true }
    }

    public var actorTitle: String {
        if distinctProcessNames.count <= 1 {
            return primaryProcessName
        }
        let extra = distinctProcessNames.count - 1
        return "\(primaryProcessName) +\(extra) helper\(extra == 1 ? "" : "s")"
    }

    public func localizedActorTitle(lang: ResolvedLanguage = L10n.current) -> String {
        if latestEvent.readerUnconfirmed && primaryProcessName == "Unknown reader" && distinctProcessNames.count <= 1 {
            return L10n.tr("Unknown reader", "Nieznany czytelnik", lang: lang)
        }
        if distinctProcessNames.count == 1, let service = latestEvent.backgroundServiceName(lang) {
            return service
        }
        guard lang == .polish else { return actorTitle }
        if distinctProcessNames.count <= 1 {
            return primaryProcessName
        }
        let extra = distinctProcessNames.count - 1
        return "\(primaryProcessName) +\(extra) \(L10n.polishPlural(extra, one: "pomocniczy", few: "pomocnicze", many: "pomocniczych"))"
    }

    public func localizedActorSubtitle(lang: ResolvedLanguage = L10n.current) -> String {
        if isAlertOnlyGroup {
            if isAllMuted {
                return L10n.tr("Muted by alert rule", "Wyciszono regułą alertów", lang: lang)
            }
            return latestEvent.evidenceLabel(lang)
        }
        if latestEvent.isRoutineInitialObservation { return latestEvent.evidenceLabel(lang) }
        return latestEvent.actor.codeSignature.localizedStatusBadge(lang: lang)
    }

    public var distinctFileNames: [String] {
        var seen = Set<String>()
        var names: [String] = []
        for ev in events {
            let name = AccessEvent.shortTargetLabel(for: ev.touchedPath)
            let label = name.isEmpty ? ev.vaultName : name
            if seen.insert(label).inserted {
                names.append(label)
            }
        }
        return names
    }

    public var filesPreviewText: String {
        let files = distinctFileNames
        let head = files.prefix(3).joined(separator: ", ")
        if files.count > 3 {
            return "\(head) +\(files.count - 3) more"
        }
        return head
    }

    public func localizedFilesPreviewText(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return filesPreviewText }
        let files = distinctFileNames
        let head = files.prefix(3).joined(separator: ", ")
        if files.count > 3 {
            return "\(head) +\(files.count - 3) więcej"
        }
        return head
    }
}

public enum ActivityLogRetention: Int, CaseIterable, Codable, Sendable {
    case oneDay = 1
    case threeDays = 3
    case sevenDays = 7
    case forever = 0

    var maxAge: TimeInterval? {
        self == .forever ? nil : TimeInterval(rawValue * 24 * 60 * 60)
    }

    func title(lang: ResolvedLanguage) -> String {
        if self == .forever { return L10n.tr("Forever", "Bezterminowo", lang: lang) }
        let days = rawValue
        let polish = L10n.polishPlural(days, one: "dzień", few: "dni", many: "dni")
        return L10n.tr(days == 1 ? "1 day" : "\(days) days", "\(days) \(polish)", lang: lang)
    }
}

public struct ActivityMarker: Identifiable, Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case started, restarted, modeChanged
    }

    public let id: UUID
    public let timestamp: Date
    public let kind: Kind
    public let mode: VaultProtectionMode
    public let previousMode: VaultProtectionMode?

    init(_ kind: Kind, mode: VaultProtectionMode, previousMode: VaultProtectionMode? = nil, timestamp: Date = Date()) {
        self.id = UUID()
        self.timestamp = timestamp
        self.kind = kind
        self.mode = mode
        self.previousMode = previousMode
    }

    func title(lang: ResolvedLanguage) -> String {
        switch kind {
        case .started: L10n.tr("App started", "Uruchomiono aplikację", lang: lang)
        case .restarted: L10n.tr("App restarted", "Ponownie uruchomiono aplikację", lang: lang)
        case .modeChanged: L10n.tr("Protection mode changed", "Zmieniono tryb ochrony", lang: lang)
        }
    }

    func modeDescription(lang: ResolvedLanguage) -> String {
        let current = mode.localizedTitle(lang: lang)
        guard let previousMode else { return current }
        return "\(previousMode.localizedTitle(lang: lang)) → \(current)"
    }
}

public enum AccessLogDisplayItem: Identifiable, Equatable, Sendable {
    case single(AccessEvent)
    case allowedFolder(AllowedAccessGroup)
    case incident(BehavioralIncident)
    case marker(ActivityMarker)

    public var id: String {
        switch self {
        case .single(let event):
            return "event-\(event.id.uuidString)"
        case .allowedFolder(let group):
            return "folder-\(group.id)"
        case .incident(let incident):
            return "incident-\(incident.id)"
        case .marker(let marker):
            return "marker-\(marker.id.uuidString)"
        }
    }

    public var representativeEvent: AccessEvent? {
        switch self {
        case .single(let event):
            return event
        case .allowedFolder(let group):
            return group.latestEvent
        case .incident(let incident):
            return incident.primaryEvent
        case .marker:
            return nil
        }
    }
}

public enum AccessLogGrouping {
    static func timeline(
        events: [AccessEvent],
        markers: [ActivityMarker],
        groupByApp: Bool,
        correlateIncidents: Bool = true,
        index: IncidentCorrelator.Index? = nil
    ) -> [AccessLogDisplayItem] {
        let snapshot = correlateIncidents ? (index ?? IncidentCorrelator.index(events: events, markers: markers)) : nil
        func items(in span: ArraySlice<AccessEvent>) -> [AccessLogDisplayItem] {
            groupSpan(events: Array(span), groupByApp: groupByApp, index: snapshot)
        }

        guard !markers.isEmpty else {
            return groupSpan(events: events, groupByApp: groupByApp, index: snapshot)
        }

        var result: [AccessLogDisplayItem] = []
        var start = events.startIndex
        for marker in markers {
            var end = start
            while end < events.endIndex && events[end].timestamp > marker.timestamp {
                end += 1
            }
            if end > start { result.append(contentsOf: items(in: events[start..<end])) }
            result.append(.marker(marker))
            start = end
        }
        if start < events.endIndex { result.append(contentsOf: items(in: events[start...])) }
        return result
    }

    private static func groupSpan(
        events: [AccessEvent],
        groupByApp: Bool,
        index: IncidentCorrelator.Index?
    ) -> [AccessLogDisplayItem] {
        guard !events.isEmpty else { return [] }
        guard let index, !index.incidents.isEmpty else {
            return groupByApp ? group(events: events) : events.map { .single($0) }
        }

        var output: [AccessLogDisplayItem] = []
        var shown = Set<String>()
        var currentAllowedSpan: [AccessEvent] = []

        func flushAllowed() {
            guard !currentAllowedSpan.isEmpty else { return }
            if groupByApp {
                output.append(contentsOf: group(events: currentAllowedSpan))
            } else {
                output.append(contentsOf: currentAllowedSpan.map { .single($0) })
            }
            currentAllowedSpan.removeAll(keepingCapacity: true)
        }

        for event in events {
            if let incident = index.incident(for: event.id) {
                flushAllowed()
                if shown.insert(incident.id).inserted { output.append(.incident(incident)) }
            } else if groupByApp && isGroupableFolderEvent(event) {
                currentAllowedSpan.append(event)
            } else {
                flushAllowed()
                output.append(.single(event))
            }
        }
        flushAllowed()

        return output
    }

    /// The log is newest first. Skip repeats before applying the popover's five-row limit.
    static func recentActivity(events: [AccessEvent]) -> [AccessEvent] {
        struct Key: Hashable {
            let actor: String
            let vault: String
            let operation: String
            let threat: ThreatKind
            let verdict: AccessVerdict
            let intervention: InterventionOutcome?
            let service: String?
            let caller: String?
        }

        var seen = Set<Key>()
        var recent: [AccessEvent] = []
        for event in events where !event.isProcessCurrentlyHeld && !event.isRoutineInitialObservation && event.isMuted != true {
            let actor = isGroupableFolderEvent(event) ? folderKey(for: event) : event.actor.executablePath
            let key = Key(actor: actor, vault: event.vaultID, operation: event.operation,
                          threat: event.threatKind, verdict: event.verdict, intervention: event.intervention,
                          service: event.actor.keychainService, caller: event.actor.keychainCaller?.executablePath)
            guard seen.insert(key).inserted else { continue }
            recent.append(event)
            if recent.count == 5 { break }
        }
        return recent
    }

    /// Groups repetitive routine `allowed` accesses into collapsible folder rows per application/vault
    /// within each non-threat span, while NEVER hiding or reordering `.held`, `.stopped`, `.watched`,
    /// or user-resolved (`resolutionNote != nil`) security events.
    public static func group(events: [AccessEvent]) -> [AccessLogDisplayItem] {
        guard !events.isEmpty else { return [] }

        var output: [AccessLogDisplayItem] = []
        var currentAllowedSpan: [AccessEvent] = []

        func flushAllowedSpan() {
            guard !currentAllowedSpan.isEmpty else { return }

            // Coalesce routine allowed events inside this span by group key (preserving first-seen newest order)
            var orderedKeys: [String] = []
            var buckets: [String: [AccessEvent]] = [:]

            for ev in currentAllowedSpan {
                let key = folderKey(for: ev)
                if buckets[key] == nil {
                    orderedKeys.append(key)
                    buckets[key] = [ev]
                } else {
                    buckets[key]?.append(ev)
                }
            }

            for key in orderedKeys {
                guard let groupEvents = buckets[key], !groupEvents.isEmpty else { continue }
                if groupEvents.count == 1 {
                    output.append(.single(groupEvents[0]))
                } else {
                    let anchorEvent = groupEvents.last ?? groupEvents[0]
                    // Prefer main application name (e.g. "Safari", "Proton Pass") over XPC helper name when present
                    let orderedProcNames = orderedDistinctProcessNames(in: groupEvents, vaultName: groupEvents[0].vaultName)
                    let primaryName = orderedProcNames.first ?? groupEvents[0].actor.processName
                    let group = AllowedAccessGroup(
                        id: "\(key)-\(anchorEvent.id.uuidString)",
                        primaryProcessName: primaryName,
                        distinctProcessNames: orderedProcNames,
                        vaultID: groupEvents[0].vaultID,
                        vaultName: groupEvents[0].vaultName,
                        vaultCategory: groupEvents[0].vaultCategory,
                        latestTimestamp: groupEvents[0].timestamp,
                        earliestTimestamp: anchorEvent.timestamp,
                        events: groupEvents
                    )
                    output.append(.allowedFolder(group))
                }
            }

            currentAllowedSpan.removeAll(keepingCapacity: true)
        }

        for event in events {
            if isGroupableFolderEvent(event) {
                currentAllowedSpan.append(event)
            } else {
                flushAllowedSpan()
                output.append(.single(event))
            }
        }
        flushAllowedSpan()

        return output
    }

    public static func isGroupableFolderEvent(_ event: AccessEvent) -> Bool {
        isGroupableRoutineAllowedEvent(event) || isGroupableAlertOnlyEvent(event)
    }

    public static func isGroupableAlertOnlyEvent(_ event: AccessEvent) -> Bool {
        event.canMuteAlert && !event.isProcessCurrentlyHeld
    }

    public static func isGroupableRoutineAllowedEvent(_ event: AccessEvent) -> Bool {
        guard event.verdict == .allowed,
              !event.isProcessCurrentlyHeld,
              event.isFirstWorkspaceAccess != true,
              event.transferObservation?.isApprovedDestination != false,
              event.resolutionNote == nil else {
            return false
        }
        return true
    }

    private static func folderKey(for event: AccessEvent) -> String {
        if isGroupableAlertOnlyEvent(event) {
            return "alertOnly:\(event.detectionLayer)|\(event.vaultID)|\(event.actor.processName)"
        }
        if event.isRoutineInitialObservation {
            return "initial:\(event.actor.executablePath)|\(event.vaultID)"
        }
        // For verified owner accesses (e.g. Safari + SafariBookmarksSyncAgent, Mail + maild, or Proton Pass + Proton Pass Helper),
        // group under the application vault so an app + its own signed helpers collapse into one clean folder row.
        // For user trust-rule allowed CLI tools, group by (processName + vaultID).
        if event.threatKind == .ownerAccess && (
            event.vaultCategory == .browser
                || event.vaultCategory == .mailClient
                || event.vaultCategory == .passwordManager
        ) {
            return "owner:\(event.vaultID)"
        }
        return "proc:\(event.actor.processName)|\(event.vaultID)"
    }

    private static func orderedDistinctProcessNames(in events: [AccessEvent], vaultName: String) -> [String] {
        var seen = Set<String>()
        var names: [String] = []
        for ev in events {
            let cleanName = L10n.sanitizeDisplayText(ev.actor.processName)
            if seen.insert(cleanName).inserted {
                names.append(cleanName)
            }
        }
        // Put the exact vault main app name first if present (e.g. "Safari" before "com.apple.SafariPlatformSupport.Helper")
        if let mainIdx = names.firstIndex(where: { $0.caseInsensitiveCompare(vaultName) == .orderedSame }), mainIdx > 0 {
            let main = names.remove(at: mainIdx)
            names.insert(main, at: 0)
        }
        return names
    }
}
