import Foundation

public enum IncidentResolutionStatus: Equatable, Sendable {
    case open
    case partiallyReviewed(reviewedCount: Int, totalCount: Int, lastResolvedAt: Date)
    case resolved(at: Date)

    public var isResolved: Bool {
        if case .resolved = self { return true }
        return false
    }

    public var resolvedAt: Date? {
        switch self {
        case .resolved(let date): return date
        case .partiallyReviewed(_, _, let date): return date
        case .open: return nil
        }
    }

    public var rawKind: String {
        switch self {
        case .open: return "open"
        case .partiallyReviewed: return "partially_reviewed"
        case .resolved: return "resolved"
        }
    }

    public func badgeText(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .open:
            return L10n.tr("Unresolved", "Nierozwiązany", lang: lang)
        case .partiallyReviewed(let reviewed, let total, _):
            return L10n.tr("New activity (\(reviewed)/\(total))", "Nowa aktywność (\(reviewed)/\(total))", lang: lang)
        case .resolved:
            return L10n.tr("Resolved", "Rozwiązany", lang: lang)
        }
    }
}

public extension BehavioralIncident {
    func resolutionStatus(in resolvedEvents: [UUID: Date]) -> IncidentResolutionStatus {
        guard !events.isEmpty, !resolvedEvents.isEmpty else { return .open }
        var reviewedCount = 0
        var latestDate: Date?
        for event in events {
            if let date = resolvedEvents[event.id] {
                reviewedCount += 1
                if latestDate == nil || date > latestDate! {
                    latestDate = date
                }
            }
        }
        guard reviewedCount > 0, let resolvedDate = latestDate else {
            return .open
        }
        if reviewedCount == events.count {
            return .resolved(at: resolvedDate)
        }
        return .partiallyReviewed(reviewedCount: reviewedCount, totalCount: events.count, lastResolvedAt: resolvedDate)
    }

    func isResolved(in resolvedEvents: [UUID: Date]) -> Bool {
        resolutionStatus(in: resolvedEvents).isResolved
    }
}

enum IncidentExposureAssessment: Int, Sendable {
    // Prefer the strongest unresolved observation when several events refer to one path.
    case decoy, denied, unknown, intent, socket, open

    init(_ event: AccessEvent, category: IncidentInvestigation.TimelineStep.EvidenceCategory) {
        if event.isDecoyObservation { self = .decoy; return }
        if event.intervention == .openDenied { self = .denied; return }
        switch category {
        case .openObserved: self = .open
        case .socketObserved: self = .socket
        case .commandIntent: self = .intent
        case .otherObservation: self = .unknown
        }
    }

    var unresolved: Bool { self != .decoy && self != .denied }

    func label(_ lang: ResolvedLanguage) -> String {
        switch self {
        case .decoy: return L10n.tr("Decoy", "Przynęta", lang: lang)
        case .denied: return InterventionOutcome.openDenied.label(lang)
        case .unknown: return L10n.tr("Unresolved", "Nierozstrzygnięte", lang: lang)
        case .intent: return L10n.tr("Command intent", "Zamiar polecenia", lang: lang)
        case .socket: return L10n.tr("Socket observed", "Wykryto gniazdo", lang: lang)
        case .open: return L10n.tr("Open observed", "Wykryto otwarcie", lang: lang)
        }
    }
}

public struct IncidentInvestigation: Equatable, Sendable {
    public struct TimelineStep: Identifiable, Equatable, Sendable {
        public enum EvidenceCategory: String, Codable, Equatable, Sendable {
            case commandIntent = "command_intent"
            case openObserved = "open_observed"
            case socketObserved = "socket_observed"
            case otherObservation = "other_observation"
        }

        public var id: UUID { event.id }
        public let stepNumber: Int
        /// Local evidence only. Reports must use the separate allowlisted projection.
        public let event: AccessEvent
        public let offsetSeconds: TimeInterval
        public let evidenceCategory: EvidenceCategory
        public let isConfirmedSuspension: Bool
        public let hasUnresolvedReadExposure: Bool

        public func offsetLabel() -> String {
            String(format: "+%.2fs", max(0, offsetSeconds))
        }

        public func outcomeExplanation(lang: ResolvedLanguage = L10n.current) -> String {
            event.interventionExplanation(lang)
        }
    }

    public struct AncestryChainSummary: Identifiable, Equatable, Sendable {
        public struct Node: Equatable, Codable, Sendable {
            public let pid: Int32
            public let name: String
            public let executablePath: String
            public let scriptPath: String?
            public let hasVerifiedBirthTime: Bool
        }

        public let id: String
        public let displayChain: String
        public let nodes: [Node]
    }

    public struct SignatureSummaryRecord: Identifiable, Equatable, Sendable {
        public let id: String
        public let processName: String
        public let executablePath: String
        public let pids: [Int32]
        public let codeSignature: CodeSignatureSummary
        public let suspiciousFlags: [String]
        public let supplyChainManager: String?
    }

    public struct AffectedVaultRecord: Identifiable, Equatable, Sendable {
        public var id: String { vaultID }
        public let vaultID: String
        public let vaultName: String
        public let vaultCategory: VaultCategory
        public let isDecoy: Bool
        public let touchedPaths: [String]
        let pathAssessments: [String: IncidentExposureAssessment]
        public let eventCount: Int
        public let preventedPreOpenCount: Int
        public let unresolvedExposureCount: Int
        public let activeHoldCount: Int

        public func localizedName(lang: ResolvedLanguage = L10n.current) -> String {
            L10n.localizedVaultName(id: vaultID, fallbackName: vaultName, lang: lang)
        }

        public func exposureStatusText(lang: ResolvedLanguage = L10n.current) -> String {
            if isDecoy {
                return L10n.tr(
                    "Synthetic decoy touched (no real secrets stored)",
                    "Dotknięto syntetycznej przynęty (brak prawdziwych sekretów)",
                    lang: lang
                )
            }
            if unresolvedExposureCount == 0 && preventedPreOpenCount > 0 {
                return L10n.tr(
                    "Open denied before descriptor return (\(preventedPreOpenCount))",
                    "Odmowa otwarcia przed deskryptorem (\(preventedPreOpenCount))",
                    lang: lang
                )
            }
            return L10n.tr(
                "Unresolved read exposure (\(unresolvedExposureCount) observation\(unresolvedExposureCount == 1 ? "" : "s"))",
                "Nierozstrzygnięta ekspozycja odczytu (obserwacje: \(unresolvedExposureCount))",
                lang: lang
            )
        }
    }

    public struct InterventionBreakdown: Codable, Equatable, Sendable {
        public let totalEvents: Int
        public let openDeniedCount: Int
        public let confirmedSuspensionCount: Int
        public let unconfirmedStopSentCount: Int
        public let killSentCount: Int
        public let resumeSentCount: Int
        public let exitedOrRecycledCount: Int
        public let failedCount: Int
        public let previousSessionHoldCount: Int
        public let observedWithoutSignalCount: Int
        public let activePendingHoldCount: Int
    }

    public struct UnresolvedExposure: Equatable, Sendable {
        public let exposedVaultIDs: [String]
        public let exposedPaths: [String]
        public let hasDecoyTouch: Bool
        public let hasArchiveCreationIntent: Bool
        public let hasOutboundNetworkSignal: Bool
        public let hasObservedNetworkSocket: Bool
        public let activePendingHoldCount: Int

        public var hasRealVaultExposure: Bool {
            !exposedVaultIDs.isEmpty
        }

        public func headline(lang: ResolvedLanguage = L10n.current) -> String {
            Self.headline(count: exposedVaultIDs.count, hasDecoyTouch: hasDecoyTouch, lang: lang)
        }

        static func headline(count: Int, hasDecoyTouch: Bool, lang: ResolvedLanguage) -> String {
            if count > 0 {
                if lang == .polish {
                    let noun = L10n.polishPlural(count, one: "sejf wymaga", few: "sejfy wymagają", many: "sejfów wymaga")
                    return "Możliwy odczyt: \(count) \(noun) sprawdzenia"
                }
                return "Unresolved exposure: \(count) vault\(count == 1 ? " requires" : "s require") review"
            }
            if hasDecoyTouch {
                return L10n.tr(
                    "Decoy tripwire touched — no real vault exposure in this group",
                    "Uruchomiono przynętę Canary — brak ekspozycji prawdziwych sejfów w tej grupie",
                    lang: lang
                )
            }
            return L10n.tr(
                "All recorded opens in this group were denied pre-open",
                "Wszystkie zarejestrowane otwarcia w tej grupie odrzucono przed otwarciem",
                lang: lang
            )
        }

        public func explanation(lang: ResolvedLanguage = L10n.current) -> String {
            var sentences: [String] = []
            if hasRealVaultExposure {
                sentences.append(L10n.tr(
                    "User-space signals (SIGSTOP/SIGKILL), command-line detections, and post-open descriptor scans occur after execution begins and cannot prove that file contents were not read.",
                    "Sygnały w przestrzeni użytkownika (SIGSTOP/SIGKILL), detekcje wiersza poleceń i skany otwartych plików następują po starcie procesu i nie dowodzą, że treść nie została odczytana.",
                    lang: lang
                ))
            }
            if hasArchiveCreationIntent {
                sentences.append(L10n.tr(
                    "An archive creation command was observed in the same burst; inspect temporary or staging archives before deleting evidence.",
                    "W tej samej serii wykryto zamiar utworzenia archiwum; sprawdź pliki tymczasowe przed usunięciem śladów.",
                    lang: lang
                ))
            }
            if hasOutboundNetworkSignal {
                if hasObservedNetworkSocket {
                    sentences.append(L10n.tr(
                        "Socket/network activity was observed during the burst (transferred payload content is unknown).",
                        "W trakcie serii zaobserwowano aktywność gniazda sieciowego (przesłana treść nie jest znana).",
                        lang: lang
                    ))
                } else {
                    sentences.append(L10n.tr(
                        "Outbound transfer command arguments were observed in the burst; timing and arguments alone do not confirm data left the Mac.",
                        "W serii zaobserwowano argumenty polecenia transferu sieciowego; sam czas i argumenty nie potwierdzają wysłania danych poza Maca.",
                        lang: lang
                    ))
                }
            }
            if activePendingHoldCount > 0 {
                sentences.append(L10n.tr(
                    "Events awaiting an Allow or Deny decision: \(activePendingHoldCount).",
                    "Zdarzenia oczekujące na decyzję Zezwól lub Odrzuć: \(activePendingHoldCount).",
                    lang: lang
                ))
            }
            if sentences.isEmpty {
                sentences.append(L10n.tr(
                    "Review process ancestry and persistence items to verify what triggered this activity.",
                    "Sprawdź drzewo procesów oraz elementy autostartu, aby ustalić źródło tej aktywności.",
                    lang: lang
                ))
            }
            return sentences.joined(separator: " ")
        }
    }

    public struct RecoveryStep: Identifiable, Equatable, Sendable {
        public enum Kind: String, Codable, Equatable, Sendable {
            case decidePendingHolds = "decide_pending_holds"
            case verifyActivity = "verify_activity"
            case rotateSSHAndAgent = "rotate_ssh_and_agent"
            case rotateCloudAndTokens = "rotate_cloud_and_tokens"
            case revokeBrowserSessions = "revoke_browser_sessions"
            case reviewMessagingSessions = "review_messaging_sessions"
            case rotateVaultOrWalletSecrets = "rotate_vault_or_wallet_secrets"
            case verifySignaturesAndPackages = "verify_signatures_and_packages"
            case checkPersistenceAndStartup = "check_persistence_and_startup"
            case reviewTrustRules = "review_trust_rules"
        }

        public var id: String { kind.rawValue }
        public let kind: Kind
        public let symbolName: String
        let englishTitle: String
        let polishTitle: String
        let englishDetail: String
        let polishDetail: String
        public let destinationTab: ControlCenterTab?

        public func title(lang: ResolvedLanguage = L10n.current) -> String {
            lang == .polish ? polishTitle : englishTitle
        }

        public func detail(lang: ResolvedLanguage = L10n.current) -> String {
            lang == .polish ? polishDetail : englishDetail
        }

        public func actionButtonLabel(lang: ResolvedLanguage = L10n.current) -> String? {
            guard let destinationTab else { return nil }
            switch destinationTab {
            case .hardening:
                return L10n.tr("Open Protection", "Otwórz Ochronę", lang: lang)
            case .rules:
                return L10n.tr("Open Rules", "Otwórz Reguły", lang: lang)
            case .vaults:
                return L10n.tr("Open Vaults", "Otwórz Sejfy", lang: lang)
            case .accessLog, .settings:
                return destinationTab.localizedTitle(lang: lang)
            }
        }
    }

    public let incident: BehavioralIncident
    public private(set) var resolutionStatus: IncidentResolutionStatus

    func withStatus(_ status: IncidentResolutionStatus) -> Self {
        var copy = self
        copy.resolutionStatus = status
        return copy
    }
    /// Chronological supporting events (oldest first).
    public let timelineSteps: [TimelineStep]
    public let ancestryChains: [AncestryChainSummary]
    public let signatures: [SignatureSummaryRecord]
    public let affectedVaults: [AffectedVaultRecord]
    public let interventionBreakdown: InterventionBreakdown
    public let exposure: UnresolvedExposure
    public let recoverySteps: [RecoveryStep]

    public init(incident: BehavioralIncident, resolvedEvents: [UUID: Date] = [:]) {
        self.incident = incident
        self.resolutionStatus = incident.resolutionStatus(in: resolvedEvents)

        let chronologicalEvents = incident.events.reversed()
        let startTimestamp = chronologicalEvents.first?.timestamp ?? incident.earliestTimestamp

        var steps: [TimelineStep] = []
        steps.reserveCapacity(chronologicalEvents.count)

        var openDeniedCount = 0
        var confirmedSuspensionCount = 0
        var unconfirmedStopSentCount = 0
        var killSentCount = 0
        var resumeSentCount = 0
        var exitedOrRecycledCount = 0
        var failedCount = 0
        var previousSessionHoldCount = 0
        var observedWithoutSignalCount = 0
        var activePendingHoldCount = 0

        var vaultOrder: [String] = []
        final class MutableVaultStats {
            let name: String
            let category: VaultCategory
            var isDecoy: Bool
            var assessments: [String: IncidentExposureAssessment] = [:]
            init(name: String, category: VaultCategory, isDecoy: Bool) {
                self.name = name
                self.category = category
                self.isDecoy = isDecoy
            }
            var paths: [String] = []
            var eventCount = 0
            var preventedCount = 0
            var unresolvedCount = 0
            var activeHolds = 0
        }
        var vaultStats: [String: MutableVaultStats] = [:]

        var seenAncestryKeys = Set<String>()
        var builtAncestry: [AncestryChainSummary] = []

        var sigOrder: [String] = []
        final class MutableSigRecord {
            var processName: String
            var executablePath: String
            var pids: [Int32] = []
            var seenPIDs: Set<Int32> = []
            var codeSignature: CodeSignatureSummary
            var flags: Set<String> = []
            var supplyChain: String?
            init(actor: ProcessInfoRecord) {
                processName = actor.processName
                executablePath = actor.executablePath
                codeSignature = actor.codeSignature
                supplyChain = actor.supplyChainManager
            }
        }
        var sigMap: [String: MutableSigRecord] = [:]
        var hasObservedNetworkSocket = false

        for (idx, event) in chronologicalEvents.enumerated() {
            let category: TimelineStep.EvidenceCategory = {
                switch event.detectionLayer {
                case "CLI Guard", "EVFILT_PROC/Exec":
                    return .commandIntent
                case "VNode/libproc":
                    return .openObserved
                case "UNIX Socket/libproc", "NetworkExtension":
                    return .socketObserved
                default:
                    return .otherObservation
                }
            }()
            if event.detectionLayer == "NetworkExtension" {
                hasObservedNetworkSocket = true
            }

            let isDecoy = event.isDecoyObservation
            let confirmedSusp = event.suspensionConfirmed
            let preventedPreOpen = event.intervention == .openDenied
            let unresolvedRead = event.hasUnresolvedReadExposure

            if event.isProcessCurrentlyHeld {
                activePendingHoldCount += 1
            }
            if confirmedSusp {
                confirmedSuspensionCount += 1
            } else if event.suspensionRequested {
                unconfirmedStopSentCount += 1
            }

            switch event.intervention {
            case .openDenied:
                openDeniedCount += 1
            case .killSent:
                killSentCount += 1
            case .resumeSent:
                resumeSentCount += 1
            case .exited, .recycled:
                exitedOrRecycledCount += 1
            case .failed:
                failedCount += 1
            case .previousSession:
                previousSessionHoldCount += 1
            case .alertOnly, nil:
                observedWithoutSignalCount += 1
            case .suspended, .stopSent:
                break
            }

            steps.append(
                TimelineStep(
                    stepNumber: idx + 1,
                    event: event,
                    offsetSeconds: event.timestamp.timeIntervalSince(startTimestamp),
                    evidenceCategory: category,
                    isConfirmedSuspension: confirmedSusp,
                    hasUnresolvedReadExposure: unresolvedRead
                )
            )

            // Vault aggregation
            if vaultStats[event.vaultID] == nil {
                vaultOrder.append(event.vaultID)
                vaultStats[event.vaultID] = MutableVaultStats(
                    name: event.vaultName,
                    category: event.vaultCategory,
                    isDecoy: isDecoy
                )
            }
            if let vStat = vaultStats[event.vaultID] {
                vStat.isDecoy = vStat.isDecoy && isDecoy
                vStat.eventCount += 1
                let assessment = IncidentExposureAssessment(event, category: category)
                if let prior = vStat.assessments[event.touchedPath] {
                    if assessment.rawValue > prior.rawValue { vStat.assessments[event.touchedPath] = assessment }
                } else {
                    vStat.paths.append(event.touchedPath)
                    vStat.assessments[event.touchedPath] = assessment
                }
                if preventedPreOpen { vStat.preventedCount += 1 }
                if unresolvedRead { vStat.unresolvedCount += 1 }
                if event.isProcessCurrentlyHeld { vStat.activeHolds += 1 }
            }

            // Ancestry chain deduplication
            var nodes: [AncestryChainSummary.Node] = event.actor.ancestry.map { anc in
                AncestryChainSummary.Node(
                    pid: anc.pid,
                    name: anc.name,
                    executablePath: anc.executablePath,
                    scriptPath: anc.scriptPath,
                    hasVerifiedBirthTime: (anc.startTimeMicroseconds ?? 0) > 0
                )
            }
            nodes.append(
                AncestryChainSummary.Node(
                    pid: event.actor.pid,
                    name: event.actor.effectiveDisplayName,
                    executablePath: event.actor.executablePath,
                    scriptPath: nil,
                    hasVerifiedBirthTime: (event.actor.startTimeMicroseconds ?? 0) > 0
                )
            )
            let ancestryKey = nodes.map { "\($0.pid):\($0.executablePath):\($0.scriptPath ?? "")" }.joined(separator: "->")
            if seenAncestryKeys.insert(ancestryKey).inserted {
                let fullDisplay = nodes
                    .filter { !$0.name.isEmpty && $0.name != "launchd" }
                    .map { node -> String in
                        if let script = node.scriptPath, !script.isEmpty {
                            let base = ProcessInspector.fastLastPathComponent(script)
                            return "\(node.name) (\(base)) [PID \(node.pid)]"
                        }
                        return "\(node.name) [PID \(node.pid)]"
                    }
                    .joined(separator: " › ")
                builtAncestry.append(
                    AncestryChainSummary(
                        id: ancestryKey,
                        displayChain: fullDisplay.isEmpty ? event.actor.displayChain : fullDisplay,
                        nodes: nodes
                    )
                )
            }

            // Signature deduplication
            let sigKey = "\(event.actor.executablePath)|\(event.actor.codeSignature.cdHash ?? "")|\(event.actor.codeSignature.teamID ?? "")|\(event.actor.codeSignature.isValid)"
            if sigMap[sigKey] == nil {
                sigOrder.append(sigKey)
                sigMap[sigKey] = MutableSigRecord(actor: event.actor)
            }
            if let sRec = sigMap[sigKey] {
                if sRec.seenPIDs.insert(event.actor.pid).inserted {
                    sRec.pids.append(event.actor.pid)
                }
                sRec.flags.formUnion(event.actor.suspiciousFlags)
                if sRec.supplyChain == nil, let mgr = event.actor.supplyChainManager {
                    sRec.supplyChain = mgr
                }
            }
        }

        let affected: [AffectedVaultRecord] = vaultOrder.compactMap { vid in
            guard let st = vaultStats[vid] else { return nil }
            return AffectedVaultRecord(
                vaultID: vid,
                vaultName: st.name,
                vaultCategory: st.category,
                isDecoy: st.isDecoy,
                touchedPaths: st.paths,
                pathAssessments: st.assessments,
                eventCount: st.eventCount,
                preventedPreOpenCount: st.preventedCount,
                unresolvedExposureCount: st.unresolvedCount,
                activeHoldCount: st.activeHolds
            )
        }

        let builtSignatures: [SignatureSummaryRecord] = sigOrder.compactMap { key in
            guard let rec = sigMap[key] else { return nil }
            return SignatureSummaryRecord(
                id: key,
                processName: rec.processName,
                executablePath: rec.executablePath,
                pids: rec.pids,
                codeSignature: rec.codeSignature,
                suspiciousFlags: rec.flags.sorted(),
                supplyChainManager: rec.supplyChain
            )
        }

        let exposedVaults = affected.filter { !$0.isDecoy && $0.unresolvedExposureCount > 0 }
        let exposedPaths = exposedVaults.flatMap { vault in
            vault.touchedPaths.filter { vault.pathAssessments[$0]?.unresolved == true }
        }

        let breakdown = InterventionBreakdown(
            totalEvents: chronologicalEvents.count,
            openDeniedCount: openDeniedCount,
            confirmedSuspensionCount: confirmedSuspensionCount,
            unconfirmedStopSentCount: unconfirmedStopSentCount,
            killSentCount: killSentCount,
            resumeSentCount: resumeSentCount,
            exitedOrRecycledCount: exitedOrRecycledCount,
            failedCount: failedCount,
            previousSessionHoldCount: previousSessionHoldCount,
            observedWithoutSignalCount: observedWithoutSignalCount,
            activePendingHoldCount: activePendingHoldCount
        )

        let exposureModel = UnresolvedExposure(
            exposedVaultIDs: exposedVaults.map(\.vaultID),
            exposedPaths: exposedPaths,
            hasDecoyTouch: incident.hasDecoyHit,
            hasArchiveCreationIntent: incident.hasArchiveActivity,
            hasOutboundNetworkSignal: incident.hasNetworkObservation,
            hasObservedNetworkSocket: hasObservedNetworkSocket,
            activePendingHoldCount: activePendingHoldCount
        )

        self.timelineSteps = steps
        self.ancestryChains = builtAncestry
        self.signatures = builtSignatures
        self.affectedVaults = affected
        self.interventionBreakdown = breakdown
        self.exposure = exposureModel
        self.recoverySteps = IncidentRecoveryAdvisor.steps(
            incident: incident,
            exposedVaults: exposedVaults,
            signatures: builtSignatures,
            exposure: exposureModel
        )
    }

}
