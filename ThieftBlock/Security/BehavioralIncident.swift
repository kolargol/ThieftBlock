import Foundation

public enum IncidentSeverity: Int, Codable, Comparable, Equatable, Sendable {
    case low = 0
    case elevated = 1
    case high = 2

    public static func < (lhs: IncidentSeverity, rhs: IncidentSeverity) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public func badgeText(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .low:
            return L10n.tr("Related", "Powiązane", lang: lang)
        case .elevated:
            return L10n.tr("Elevated", "Podwyższony", lang: lang)
        case .high:
            return L10n.tr("High attention", "Wysoka uwaga", lang: lang)
        }
    }

    public func detailTitle(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .low:
            return L10n.tr("Related activity", "Powiązana aktywność", lang: lang)
        case .elevated:
            return L10n.tr("Elevated attention", "Podwyższony poziom uwagi", lang: lang)
        case .high:
            return L10n.tr("High-attention burst", "Seria wysokiej uwagi", lang: lang)
        }
    }
}

public enum IncidentAnchor: Equatable, Sendable {
    case sameProcessInstance(pid: Int32, processName: String, executablePath: String, startTimeMicroseconds: UInt64)
    case sharedCoordinatorAncestor(pid: Int32, name: String, executablePath: String, scriptPath: String?, startTimeMicroseconds: UInt64)
    case sharedHostHelper(parentPID: Int32, parentName: String, helperName: String, parentStartTimeMicroseconds: UInt64)

    public var coordinatorTitle: String {
        switch self {
        case .sameProcessInstance(_, let processName, _, _):
            return L10n.sanitizeDisplayText(processName)
        case .sharedCoordinatorAncestor(_, let name, _, let scriptPath, _):
            let cleanName = L10n.sanitizeDisplayText(name)
            if let script = scriptPath, !script.isEmpty {
                let base = L10n.sanitizeDisplayText(ProcessInspector.fastLastPathComponent(script))
                if !base.isEmpty && base.lowercased() != cleanName.lowercased() {
                    return "\(cleanName) (\(base))"
                }
            }
            return cleanName
        case .sharedHostHelper(_, let parentName, let helperName, _):
            return "\(L10n.sanitizeDisplayText(parentName)) › \(L10n.sanitizeDisplayText(helperName))"
        }
    }

    public var anchorPID: Int32 {
        switch self {
        case .sameProcessInstance(let pid, _, _, _):
            return pid
        case .sharedCoordinatorAncestor(let pid, _, _, _, _):
            return pid
        case .sharedHostHelper(let parentPID, _, _, _):
            return parentPID
        }
    }

    public func explanation(distinctPIDCount: Int, lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .sameProcessInstance(let pid, let processName, _, _):
            return L10n.tr(
                "Same verified process instance: \(processName) (PID \(pid), matching birth time and code identity).",
                "Ta sama zweryfikowana instancja procesu: \(processName) (PID \(pid), zgodny czas startu i tożsamość kodu).",
                lang: lang
            )
        case .sharedCoordinatorAncestor(let pid, let name, _, let scriptPath, _):
            if let script = scriptPath, !script.isEmpty {
                let base = ProcessInspector.fastLastPathComponent(script)
                return L10n.tr(
                    "Shared script coordinator: \(name) (\(base), PID \(pid)) across \(distinctPIDCount) process\(distinctPIDCount == 1 ? "" : "es").",
                    "Wspólny proces skryptu: \(name) (\(base), PID \(pid)), procesy w serii: \(distinctPIDCount).",
                    lang: lang
                )
            }
            return L10n.tr(
                "Shared coordinating process: \(name) (PID \(pid), verified birth time) across \(distinctPIDCount) process\(distinctPIDCount == 1 ? "" : "es").",
                "Wspólny proces nadrzędny: \(name) (PID \(pid), zweryfikowany czas startu), procesy w serii: \(distinctPIDCount).",
                lang: lang
            )
        case .sharedHostHelper(let parentPID, let parentName, let helperName, _):
            return L10n.tr(
                "Repeated \(helperName) helper invocations from \(parentName) (PID \(parentPID), verified birth time).",
                "Powtarzające się wywołania pomocnika \(helperName) z \(parentName) (PID \(parentPID), zweryfikowany czas startu).",
                lang: lang
            )
        }
    }
}

public struct IncidentSignal: Identifiable, Equatable, Sendable {
    public enum Kind: String, Codable, Equatable, Sendable {
        case correlationBasis
        case distinctVaults
        case singleVaultRepeat
        case decoyHit
        case archiveActivity
        case archiveTool
        case networkObservation
        case destinationTransfer
        case injectionOrTampering
        case supplyChainContext
        case systemServiceContext
        case evidenceBreakdown
    }

    public var id: String { kind.rawValue }
    public let kind: Kind
    public let symbolName: String
    fileprivate let englishTitle: String
    fileprivate let polishTitle: String
    fileprivate let englishDetail: String
    fileprivate let polishDetail: String

    public func title(lang: ResolvedLanguage = L10n.current) -> String {
        lang == .polish ? polishTitle : englishTitle
    }

    public func detail(lang: ResolvedLanguage = L10n.current) -> String {
        lang == .polish ? polishDetail : englishDetail
    }
}

public struct BehavioralIncident: Identifiable, Equatable, Sendable {
    public let id: String
    public let anchor: IncidentAnchor
    public let severity: IncidentSeverity
    public let signals: [IncidentSignal]
    /// Original correlated events in newest-first order (never mutated or dropped).
    public var events: [AccessEvent] { evidence.events }
    // The index reuses this immutable snapshot until membership or intervention evidence changes.
    final class Evidence: Equatable, Sendable {
        let events: [AccessEvent]
        init(_ events: [AccessEvent]) { self.events = events }
        static func == (lhs: Evidence, rhs: Evidence) -> Bool { lhs === rhs || lhs.events == rhs.events }
    }
    let evidence: Evidence
    let hasPossibleRead: Bool
    let commandIntentOnly: Bool

    func evidenceNote(lang: ResolvedLanguage) -> String {
        if !hasPossibleRead {
            return hasDecoyHit
                ? L10n.tr("Decoy activity. No other possible reads were recorded.", "Aktywność przy przynęcie. Nie odnotowano innych możliwych odczytów.", lang: lang)
                : L10n.tr("All recorded open attempts were denied.", "Odmówiono wszystkich zarejestrowanych prób otwarcia.", lang: lang)
        }
        if commandIntentOnly {
            if distinctVaultIDs == ["pm.keychain"] {
                return L10n.tr("Keychain commands were observed. Whether they returned a password is unknown.",
                               "Wykryto polecenia dotyczące Pęku kluczy. Nie wiadomo, czy zwróciły hasło.", lang: lang)
            }
            return L10n.tr("Only commands were observed. They do not confirm a read.",
                           "Wykryto tylko polecenia. Nie potwierdzają one odczytu danych.", lang: lang)
        }
        return L10n.tr("The recorded activity cannot establish whether data was read.",
                       "Na podstawie tych zdarzeń nie można ustalić, czy odczytano dane.", lang: lang)
    }
    public let distinctVaultIDs: [String]
    public let distinctPIDs: [Int32]
    public let hasDecoyHit: Bool
    public let hasArchiveActivity: Bool
    public let hasNetworkObservation: Bool
    public let isVerifiedSystemService: Bool

    public var latestEvent: AccessEvent { events[0] }
    public var earliestEvent: AccessEvent { events[events.count - 1] }
    public var latestTimestamp: Date { latestEvent.timestamp }
    public var earliestTimestamp: Date { earliestEvent.timestamp }

    /// Stable UUID key for persisted recovery checklist items derived from `incident.id` (falling back to `earliestEvent.id`),
    /// so new events joining an active incident never wipe out checked recovery steps.
    public var stableChecklistKey: UUID {
        UUID(uuidString: id) ?? earliestEvent.id
    }

    public func checkedRecoverySteps(in recoveryChecks: [UUID: Set<String>]) -> Set<String> {
        if let direct = recoveryChecks[stableChecklistKey] {
            return direct
        }
        if let earliest = recoveryChecks[earliestEvent.id] {
            return earliest
        }
        if let legacyLatest = recoveryChecks[latestEvent.id] {
            return legacyLatest
        }
        for ev in events {
            if let existing = recoveryChecks[ev.id] {
                return existing
            }
        }
        return []
    }

    public var durationSeconds: TimeInterval {
        max(0, latestTimestamp.timeIntervalSince(earliestTimestamp))
    }

    public let pendingHeldCount: Int

    /// Selects the newest currently held event first so pending decisions remain immediately actionable,
    /// falling back to the newest event in the burst.
    public var primaryEvent: AccessEvent {
        events.first(where: \.isProcessCurrentlyHeld) ?? latestEvent
    }

    public func actorTitle(lang: ResolvedLanguage = L10n.current) -> String {
        if distinctPIDs.count == 1, let service = latestEvent.backgroundServiceName(lang) {
            return service
        }
        if case .sameProcessInstance = anchor {
            return latestEvent.actor.effectiveDisplayName
        }
        return anchor.coordinatorTitle
    }

    public func actorSubtitle(lang: ResolvedLanguage = L10n.current) -> String {
        if let rootEvent = events.first(where: { $0.actor.pid == anchor.anchorPID }) {
            let sig = rootEvent.actor.codeSignature.localizedStatusBadge(lang: lang)
            if distinctPIDs.count <= 1 {
                return "pid \(anchor.anchorPID) · \(sig)"
            }
            let procLabel = L10n.tr("\(distinctPIDs.count) PIDs", "\(distinctPIDs.count) PID", lang: lang)
            return "pid \(anchor.anchorPID) · \(procLabel) · \(sig)"
        }
        let childCount = distinctPIDs.count
        return L10n.tr(
            "parent pid \(anchor.anchorPID) · \(childCount) child PID\(childCount == 1 ? "" : "s")",
            "nadrzędny pid \(anchor.anchorPID) · potomne PID: \(childCount)",
            lang: lang
        )
    }

    public func targetHeadline(lang: ResolvedLanguage = L10n.current) -> String {
        var seen = Set<String>()
        var vaultNames: [String] = []
        for ev in events where seen.insert(ev.vaultID).inserted {
            vaultNames.append(ev.localizedVaultDisplayName(lang: lang))
        }
        if vaultNames.count <= 1 {
            return vaultNames.first ?? latestEvent.localizedVaultDisplayName(lang: lang)
        }
        let preview = vaultNames.prefix(2).joined(separator: ", ")
        if vaultNames.count > 2 {
            return L10n.tr(
                "\(vaultNames.count) vaults: \(preview) +\(vaultNames.count - 2) more",
                "\(vaultNames.count) sejfy: \(preview) +\(vaultNames.count - 2) więcej",
                lang: lang
            )
        }
        return L10n.tr(
            "\(vaultNames.count) vaults: \(preview)",
            "\(vaultNames.count) sejfy: \(preview)",
            lang: lang
        )
    }

    public func signalSummaryLine(lang: ResolvedLanguage = L10n.current) -> String {
        var tags: [String] = []
        if isVerifiedSystemService {
            tags.append(L10n.tr("macOS system service", "Usługa systemowa macOS", lang: lang))
        }
        if hasDecoyHit {
            tags.append(L10n.tr("Decoy touched", "Pułapka Canary", lang: lang))
        }
        if distinctVaultIDs.count >= 2 {
            let count = distinctVaultIDs.count
            if lang == .polish {
                let word = L10n.polishPlural(count, one: "sejf", few: "sejfy", many: "sejfów")
                tags.append("\(count) \(word)")
            } else {
                tags.append("\(count) distinct vaults")
            }
        }
        if hasArchiveActivity {
            tags.append(L10n.tr("Archive command", "Archiwizacja", lang: lang))
        }
        if hasNetworkObservation {
            tags.append(L10n.tr("Network signal", "Sygnał sieciowy", lang: lang))
        }
        if signals.contains(where: { $0.kind == .destinationTransfer }) {
            tags.append(L10n.tr("External / sync transfer", "Transfer na nośnik / sync", lang: lang))
        }
        if signals.contains(where: { $0.kind == .injectionOrTampering }) {
            tags.append(L10n.tr("Code integrity or injection flag", "Integralność kodu lub wstrzyknięcie", lang: lang))
        }
        if signals.contains(where: { $0.kind == .supplyChainContext }) {
            tags.append(L10n.tr("Package manager context", "Kontekst menedżera pakietów", lang: lang))
        }
        if tags.isEmpty {
            return L10n.tr(
                "Repeated observations in 1 vault",
                "Powtarzające się obserwacje w 1 sejfie",
                lang: lang
            )
        }
        return tags.joined(separator: " · ")
    }

    public func formattedIncidentReport(lang: ResolvedLanguage = .english) -> String {
        let iso = ISO8601DateFormatter()
        let spanText = String(format: "%.1fs", durationSeconds)
        var lines: [String] = []
        if lang == .polish {
            lines.append("ThieftBlock — Powiązany incydent behawioralny")
            lines.append("────────────────────────────────────────")
            lines.append("Zakres czasu    : \(iso.string(from: earliestTimestamp)) → \(iso.string(from: latestTimestamp)) (\(spanText))")
            lines.append("Poziom uwagi    : \(severity.detailTitle(lang: .polish))")
            lines.append("Koordynator     : PID \(anchor.anchorPID)")
            lines.append("Liczba zdarzeń  : \(events.count) (unikalne PID: \(distinctPIDs.count), sejfy: \(distinctVaultIDs.count))")
            lines.append("")
            lines.append("Sygnały składowe:")
            for sig in signals {
                lines.append("  • \(sig.title(lang: .polish))")
            }
            lines.append("")
        } else {
            lines.append("ThieftBlock Correlated Behavioral Incident")
            lines.append("────────────────────────────────────────")
            lines.append("Time Window     : \(iso.string(from: earliestTimestamp)) → \(iso.string(from: latestTimestamp)) (\(spanText))")
            lines.append("Attention Level : \(severity.detailTitle(lang: .english))")
            lines.append("Coordinator     : PID \(anchor.anchorPID)")
            lines.append("Event Count     : \(events.count) (distinct PIDs: \(distinctPIDs.count), distinct vaults: \(distinctVaultIDs.count))")
            lines.append("")
            lines.append("Contributing Signals:")
            for sig in signals {
                lines.append("  • \(sig.title(lang: .english))")
            }
            lines.append("")
        }
        lines.append(evidenceNote(lang: lang))
        return lines.joined(separator: "\n")
    }
}

/// Pure, observation-only behavioral incident correlator.
/// Groups related non-routine security observations using verified process identity, birth time, and ancestry
/// within a bounded time window without issuing process signals or mutating underlying `AccessEvent` records.
public enum IncidentCorrelator {
    /// Maximum time gap allowed between adjacent correlated observations in the same burst.
    public static let defaultMaxEventGapSeconds: TimeInterval = 45.0
    /// Maximum total duration of a single correlated incident burst.
    public static let defaultMaxTotalSpanSeconds: TimeInterval = 180.0

    fileprivate enum CorrelationKey: Hashable, Sendable {
        case executionRoot(pid: Int32, startTimeMicroseconds: UInt64, executablePath: String, scriptPath: String?)
        case hostHelper(parentPID: Int32, parentStartMicroseconds: UInt64, parentExecutablePath: String, helperCodeIdentity: String)
    }

    fileprivate struct ResolvedKey: Sendable {
        let key: CorrelationKey
        let anchor: IncidentAnchor
        let code: String
    }

    private static let sessionBoundaryNames: Set<String> = [
        "launchd", "loginwindow", "xpcproxy", "runningboardd",
        "finder", "dock", "spotlight", "systemuiserver", "coreservicesuiagent",
        "terminal", "iterm2", "itermserver", "tmux", "screen",
        "ghostty", "warp", "alacritty", "kitty", "wezterm", "hyper", "tabby",
        "sshd"
    ]

    private static let multiTenantIDEHostNames: Set<String> = [
        "xcode", "code", "code helper", "code helper (plugin)", "code helper (renderer)",
        "code - insiders", "code - insiders helper", "code - insiders helper (plugin)",
        "cursor", "cursor helper", "cursor helper (plugin)", "cursor helper (renderer)",
        "antigravity", "antigravity ide", "antigravity helper", "antigravity helper (plugin)",
        "antigravity ide helper", "antigravity ide helper (plugin)", "antigravity ide helper (renderer)",
        "windsurf", "windsurf helper", "windsurf helper (plugin)", "windsurf helper (renderer)",
        "zed", "idea", "pycharm", "webstorm", "goland", "clion", "rubymine",
        "phpstorm", "rider", "datagrip", "rustrover", "studio", "fleet",
        "sublime text", "textmate", "bbedit", "nova"
    ]

    private static let shellNames: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "pwsh"
    ]

    private static let archiveBinaries: Set<String> = [
        "tar", "bsdtar", "gnutar", "zip", "ditto", "7z", "7za", "7zr", "rar",
        "pax", "cpio", "hdiutil", "gzip", "bzip2", "xz", "zstd"
    ]

    /// Returns `true` when `event` is an attributed non-routine observation eligible for incident correlation.
    public static func isEligibleForCorrelation(_ event: AccessEvent) -> Bool {
        // Unconfirmed APFS access-time changes have no verified reader identity and must not merge by timing alone.
        guard !event.readerUnconfirmed,
              event.actor.pid > 0,
              !event.actor.executablePath.isEmpty else {
            return false
        }
        // Preserve Watch Only (`.watched`) and alerted/intervened threats; exclude routine authorized `.allowed` activity.
        // A notification mute must not remove evidence from an existing or future incident.
        return (event.initialVerdict ?? event.verdict).isThreat || event.verdict == .watched
    }

    struct Index: Sendable {
        fileprivate var identities: [UUID: ResolvedKey] = [:]
        private var membership: [UUID: String] = [:]
        private(set) var incidents: [String: BehavioralIncident] = [:]
        private(set) var rebuiltCount = 0

        func incident(for id: UUID) -> BehavioralIncident? {
            membership[id].flatMap { incidents[$0] }
        }

        fileprivate mutating func insert(_ incident: BehavioralIncident, rebuilt: Bool) {
            if rebuilt { rebuiltCount += 1 }
            incidents[incident.id] = incident
            for event in incident.events { membership[event.id] = incident.id }
        }

        // A chronological append can extend only the most recent burst for each incoming
        // identity. Replay those complete bursts, not the whole retained history.
        func prepending(_ count: Int, in events: [AccessEvent], after marker: Date?) -> Index {
            var next = self
            next.rebuiltCount = 0
            var affected: [AccessEvent] = []
            var keys = Set<CorrelationKey>()
            for event in events.prefix(count) where isEligibleForCorrelation(event) {
                guard let identity = resolveCorrelationKey(for: event.actor) else { continue }
                next.identities[event.id] = identity
                keys.insert(identity.key)
                affected.append(event)
            }
            guard let oldestNew = affected.last else { return next }
            for event in events.dropFirst(count) {
                guard !keys.isEmpty,
                      event.timestamp > (marker ?? .distantPast),
                      oldestNew.timestamp.timeIntervalSince(event.timestamp) <= defaultMaxEventGapSeconds else { break }
                guard let identity = identities[event.id], keys.remove(identity.key) != nil else { continue }
                if let prior = incident(for: event.id) {
                    affected.append(contentsOf: prior.events)
                } else {
                    affected.append(event)
                }
            }
            // Preserve ordering for equal timestamps when merging interleaved helpers.
            if affected.count > 1 { affected.sort { $0.timestamp > $1.timestamp } }
            let delta = IncidentCorrelator.index(events: affected, previous: next)
            for group in delta.incidents.values { next.insert(group, rebuilt: false) }
            next.rebuiltCount = delta.rebuiltCount
            return next
        }
    }

    private final class Bucket {
        var anchor: IncidentAnchor
        var instances: [Int32: (birth: UInt64, code: String)] = [:]
        var codeByPath: [String: String] = [:]
        var indices: [Int] = []

        init(anchor: IncidentAnchor) { self.anchor = anchor }
    }

    // Event IDs identify immutable observations. Only dispositions and hold evidence change in place.
    static func index(
        events: [AccessEvent],
        markers: [ActivityMarker] = [],
        previous: Index = Index(),
        maxEventGapSeconds: TimeInterval = defaultMaxEventGapSeconds,
        maxTotalSpanSeconds: TimeInterval = defaultMaxTotalSpanSeconds
    ) -> Index {
        var result = Index()
        var active: [CorrelationKey: Bucket] = [:]
        var marker = markers.count
        var lastSweep: Date?

        func finish(_ bucket: Bucket) {
            guard let first = bucket.indices.first else { return }
            if bucket.indices.count == 1 {
                guard let transfer = events[first].transferObservation,
                      !transfer.isApprovedDestination, transfer.confidence >= .medium else { return }
            }
            // Keep the previous ID across late delivery and retention. After a split only one
            // surviving group may inherit it. Do not expose paths in SwiftUI row identifiers.
            let old = bucket.indices.lazy.compactMap { previous.incident(for: events[$0].id) }
                .first { result.incidents[$0.id] == nil }
            if let old, old.events.count == bucket.indices.count,
               zip(old.events, bucket.indices.reversed()).allSatisfy({ pair in
                   let (prior, position) = pair
                   let current = events[position]
                   return prior.id == current.id && prior.verdict == current.verdict
                       && prior.intervention == current.intervention && prior.holdEvidence == current.holdEvidence
                       && prior.isProcessCurrentlyHeld == current.isProcessCurrentlyHeld
                       && prior.resolutionNote == current.resolutionNote
               }) {
                result.insert(old, rebuilt: false)
                return
            }
            let grouped = bucket.indices.reversed().map { events[$0] }
            var id = old?.id ?? grouped[grouped.count - 1].id.uuidString
            if result.incidents[id] != nil || (old == nil && previous.incidents[id] != nil) {
                id = UUID().uuidString
            }
            var anchor = bucket.anchor
            if grouped.count == 1, let birth = events[first].actor.startTimeMicroseconds {
                let actor = events[first].actor
                anchor = .sameProcessInstance(pid: actor.pid, processName: actor.effectiveDisplayName,
                                              executablePath: actor.executablePath, startTimeMicroseconds: birth)
            }
            result.insert(buildIncident(id: id, anchor: anchor, events: grouped), rebuilt: true)
        }

        // Build oldest first so appending a new event never shifts an earlier 180s window.
        for i in events.indices.reversed() {
            let event = events[i]
            while marker > 0 && event.timestamp > markers[marker - 1].timestamp {
                for bucket in active.values { finish(bucket) }
                active.removeAll(keepingCapacity: true)
                marker -= 1
            }
            guard isEligibleForCorrelation(event), let birth = event.actor.startTimeMicroseconds,
                  let resolved = previous.identities[event.id] ?? resolveCorrelationKey(for: event.actor) else { continue }
            if let sweep = lastSweep, event.timestamp.timeIntervalSince(sweep) > maxEventGapSeconds {
                let expired = active.compactMap { key, bucket -> CorrelationKey? in
                    guard let last = bucket.indices.last,
                          event.timestamp.timeIntervalSince(events[last].timestamp) > maxEventGapSeconds else { return nil }
                    return key
                }
                for key in expired {
                    if let bucket = active.removeValue(forKey: key) { finish(bucket) }
                }
                lastSweep = event.timestamp
            } else if lastSweep == nil {
                lastSweep = event.timestamp
            }
            result.identities[event.id] = resolved
            let pid = event.actor.pid
            let path = event.actor.executablePath
            var bucket = active[resolved.key] ?? Bucket(anchor: resolved.anchor)
            if let first = bucket.indices.first, let last = bucket.indices.last {
                let changedIdentity = bucket.instances[pid].map { $0.birth != birth || $0.code != resolved.code } ?? false
                let replacedHelper = bucket.codeByPath[path].map { $0 != resolved.code } ?? false
                if event.timestamp.timeIntervalSince(events[last].timestamp) > maxEventGapSeconds
                    || event.timestamp.timeIntervalSince(events[first].timestamp) > maxTotalSpanSeconds
                    || changedIdentity || replacedHelper {
                    finish(bucket)
                    bucket = Bucket(anchor: resolved.anchor)
                }
            }
            if bucket.indices.isEmpty { active[resolved.key] = bucket }
            if case .sharedCoordinatorAncestor = resolved.anchor { bucket.anchor = resolved.anchor }
            bucket.indices.append(i)
            bucket.instances[pid] = (birth, resolved.code)
            bucket.codeByPath[path] = resolved.code
        }
        for bucket in active.values { finish(bucket) }
        return result
    }

    public static func correlate(
        events: [AccessEvent],
        maxEventGapSeconds: TimeInterval = defaultMaxEventGapSeconds,
        maxTotalSpanSeconds: TimeInterval = defaultMaxTotalSpanSeconds
    ) -> [BehavioralIncident] {
        let snapshot = index(
            events: events,
            maxEventGapSeconds: maxEventGapSeconds,
            maxTotalSpanSeconds: maxTotalSpanSeconds
        )
        return events.compactMap { event in
            guard let incident = snapshot.incident(for: event.id), incident.latestEvent.id == event.id else { return nil }
            return incident
        }
    }

    // MARK: - Verified Identity & Ancestry Resolution

    static func verifiedCodeIdentity(for actor: ProcessInfoRecord) -> String? {
        guard actor.pid > 0, !actor.executablePath.isEmpty else { return nil }
        let sig = actor.codeSignature
        if sig.isSigned && sig.isValid {
            let digest = sig.cdHash ?? sig.sha256 ?? ""
            if sig.isApplePlatformBinary && !sig.isAdHoc {
                return "apple:\(sig.bundleID ?? ""):\(actor.executablePath):\(digest)"
            }
            if sig.hasVerifiedDeveloperTeam {
                return "team:\(sig.teamID ?? ""):\(sig.bundleID ?? ""):\(actor.executablePath):\(digest)"
            }
            guard !digest.isEmpty else { return nil }
            return "cdhash:\(digest):\(actor.executablePath)"
        }
        if let digest = sig.cdHash ?? sig.sha256, !digest.isEmpty {
            return "digest:\(digest):\(actor.executablePath)"
        }
        return nil
    }

    private static func isInteractiveShellAncestor(_ ancestor: AncestorProcess) -> Bool {
        if let explicit = ancestor.isInteractiveShell {
            return explicit
        }
        let lower = ancestor.name.lowercased()
        let baseLower = ProcessInspector.fastLastPathComponent(ancestor.executablePath).lowercased()
        let isShell = shellNames.contains(lower) || shellNames.contains(baseLower)
        guard isShell else { return false }
        return (ancestor.scriptPath ?? "").isEmpty
    }

    private static func isSessionBoundary(_ ancestor: AncestorProcess) -> Bool {
        if ancestor.pid <= 1 || ancestor.executablePath.isEmpty {
            return true
        }
        let lowerName = ancestor.name.lowercased()
        let baseLower = ProcessInspector.fastLastPathComponent(ancestor.executablePath).lowercased()
        if sessionBoundaryNames.contains(lowerName) || sessionBoundaryNames.contains(baseLower) {
            return true
        }
        if multiTenantIDEHostNames.contains(lowerName) || multiTenantIDEHostNames.contains(baseLower) {
            return true
        }
        return isInteractiveShellAncestor(ancestor)
    }

    private static func isMultiTenantIDEHost(_ ancestor: AncestorProcess) -> Bool {
        let lowerName = ancestor.name.lowercased()
        let baseLower = ProcessInspector.fastLastPathComponent(ancestor.executablePath).lowercased()
        return multiTenantIDEHostNames.contains(lowerName) || multiTenantIDEHostNames.contains(baseLower)
    }

    private static func resolveCorrelationKey(for actor: ProcessInfoRecord) -> ResolvedKey? {
        guard let actorStart = actor.startTimeMicroseconds, actorStart > 0,
              let actorCodeID = verifiedCodeIdentity(for: actor) else { return nil }
        // Ancestry is root-first. An unknown generation is as much a boundary as a login shell.
        var root: AncestorProcess?
        for ancestor in actor.ancestry.reversed() {
            guard !isSessionBoundary(ancestor), (ancestor.startTimeMicroseconds ?? 0) > 0 else { break }
            root = ancestor
        }
        if let anc = root, let ancStart = anc.startTimeMicroseconds {
            let key = CorrelationKey.executionRoot(
                pid: anc.pid,
                startTimeMicroseconds: ancStart,
                executablePath: anc.executablePath,
                scriptPath: anc.scriptPath
            )
            let anchor = IncidentAnchor.sharedCoordinatorAncestor(
                pid: anc.pid,
                name: anc.name,
                executablePath: anc.executablePath,
                scriptPath: anc.scriptPath,
                startTimeMicroseconds: ancStart
            )
            return ResolvedKey(key: key, anchor: anchor, code: actorCodeID)
        }

        // If the immediate parent is a multi-tenant IDE host with verified birth time, only group bursts of the
        // exact same helper executable identity (e.g. repeated `/usr/bin/security` lookups), never unrelated tools.
        if let immediateParent = actor.ancestry.last,
           !actor.isScriptRunner,
           immediateParent.pid > 1,
           !immediateParent.executablePath.isEmpty,
           let parentStart = immediateParent.startTimeMicroseconds,
           parentStart > 0,
           isMultiTenantIDEHost(immediateParent) {
            let key = CorrelationKey.hostHelper(
                parentPID: immediateParent.pid,
                parentStartMicroseconds: parentStart,
                parentExecutablePath: immediateParent.executablePath,
                helperCodeIdentity: actorCodeID
            )
            let anchor = IncidentAnchor.sharedHostHelper(
                parentPID: immediateParent.pid,
                parentName: immediateParent.name,
                helperName: actor.processName,
                parentStartTimeMicroseconds: parentStart
            )
            return ResolvedKey(key: key, anchor: anchor, code: actorCodeID)
        }

        // Direct process correlation requires a verified birth timestamp (`startTimeMicroseconds > 0`)
        // so kernel PID reuse can never merge two distinct process lifetimes.
        let scriptPath = actorScriptOperandIfPresent(actor)
        let key = CorrelationKey.executionRoot(
            pid: actor.pid,
            startTimeMicroseconds: actorStart,
            executablePath: actor.executablePath,
            scriptPath: scriptPath
        )
        let anchor = IncidentAnchor.sameProcessInstance(
            pid: actor.pid,
            processName: actor.effectiveDisplayName,
            executablePath: actor.executablePath,
            startTimeMicroseconds: actorStart
        )
        return ResolvedKey(key: key, anchor: anchor, code: actorCodeID)
    }

    private static func actorScriptOperandIfPresent(_ actor: ProcessInfoRecord) -> String? {
        let lower = actor.processName.lowercased()
        guard shellNames.contains(lower), !actor.arguments.contains("-c") else { return nil }
        return actor.arguments.dropFirst().first { !$0.hasPrefix("-") && $0.hasPrefix("/") }
    }

    // MARK: - Signal Extraction & Severity Classification

    private static func buildIncident(
        id: String,
        anchor: IncidentAnchor,
        events: [AccessEvent]
    ) -> BehavioralIncident {
        var distinctVaultIDs: [String] = []
        var seenVaults = Set<String>()
        var nonCanaryVaultIDs: [String] = []
        var seenNonCanaryVaults = Set<String>()
        var hasPossibleRead = false
        var commandIntentOnly = true
        var distinctPIDs: [Int32] = []
        var seenPIDs = Set<Int32>()

        var decoyEvents: [AccessEvent] = []
        var archiveCommands: [String] = []
        var seenArchiveTools = Set<String>()
        var otherArchiveTools = Set<String>()
        var networkDescriptions: [(tool: String, isObservedSocket: Bool)] = []
        var seenNetworkTools = Set<String>()
        var lastCommand: AccessEvent?
        var injectionFlags = Set<String>()
        var hasTamperedApp = false
        var supplyChainManagers: [String] = []

        for ev in events {
            if seenVaults.insert(ev.vaultID).inserted {
                distinctVaultIDs.append(ev.vaultID)
            }
            if ev.hasUnresolvedReadExposure { hasPossibleRead = true }
            if commandIntentOnly && IncidentInvestigation.TimelineStep.EvidenceCategory(ev) != .commandIntent {
                commandIntentOnly = false
            }
            if ev.isDecoyObservation {
                decoyEvents.append(ev)
            } else if seenNonCanaryVaults.insert(ev.vaultID).inserted {
                nonCanaryVaultIDs.append(ev.vaultID)
            }

            if seenPIDs.insert(ev.actor.pid).inserted {
                distinctPIDs.append(ev.actor.pid)
            }

            // Repeated opens and sibling helpers commonly carry the exact same command.
            if lastCommand?.actor.arguments != ev.actor.arguments || lastCommand?.actor.processName != ev.actor.processName
                || lastCommand?.operation != ev.operation || lastCommand?.detectionLayer != ev.detectionLayer
                || lastCommand?.threatKind != ev.threatKind {
                lastCommand = ev
                if let archiveTool = detectArchiveCommandTool(for: ev),
                   seenArchiveTools.insert(archiveTool).inserted {
                    archiveCommands.append(archiveTool)
                } else if archiveBinaries.contains(ev.actor.processName.lowercased()) {
                    otherArchiveTools.insert(ev.actor.processName.lowercased())
                }
                if let netHit = detectNetworkObservation(for: ev),
                   seenNetworkTools.insert("\(netHit.isObservedSocket):\(netHit.tool)").inserted {
                    networkDescriptions.append(netHit)
                }
            }

            if ev.threatKind == .hijackedOrTamperedApp {
                hasTamperedApp = true
            }
            for flag in ev.actor.suspiciousFlags {
                injectionFlags.insert(flag)
            }
            if let mgr = ev.actor.supplyChainManager, !mgr.isEmpty, !supplyChainManagers.contains(mgr) {
                supplyChainManagers.append(mgr)
            }
        }

        let isSystemBackupOrIndexer = events.allSatisfy { isVerifiedAppleBackupOrIndexingService($0.actor) && $0.threatKind != .heuristicDataLeak }
        let hasDecoy = !decoyEvents.isEmpty
        let hasArchive = !archiveCommands.isEmpty
        let hasNetwork = !networkDescriptions.isEmpty
        let unapprovedTransfers = events.compactMap { ev -> TransferObservation? in
            guard let t = ev.transferObservation, !t.isApprovedDestination else { return nil }
            return t
        }
        let hasUnapprovedTransfer = !unapprovedTransfers.isEmpty
        let hasInjectionOrTamper = hasTamperedApp || !injectionFlags.isEmpty
        let hasMultiVault = nonCanaryVaultIDs.count >= 2 || (distinctVaultIDs.count >= 2 && !hasDecoy)

        // Compute discrete qualitative severity without inflating on repeated opens or sibling helper count.
        let severity: IncidentSeverity
        if isSystemBackupOrIndexer {
            severity = .low
        } else {
            var qualitativeCategories = 0
            if hasMultiVault { qualitativeCategories += 1 }
            if hasArchive { qualitativeCategories += 1 }
            if hasNetwork { qualitativeCategories += 1 }
            if hasUnapprovedTransfer { qualitativeCategories += 1 }
            if !supplyChainManagers.isEmpty { qualitativeCategories += 1 }

            if hasDecoy || hasInjectionOrTamper || nonCanaryVaultIDs.count >= 3 || qualitativeCategories >= 2 {
                severity = .high
            } else if qualitativeCategories == 1 {
                severity = .elevated
            } else {
                severity = .low
            }
        }

        // Build ordered, human-readable explanations for every contributing signal.
        var signals: [IncidentSignal] = []

        signals.append(
            IncidentSignal(
                kind: .correlationBasis,
                symbolName: "point.3.connected.trianglepath.dotted",
                englishTitle: "Correlation basis",
                polishTitle: "Podstawa powiązania",
                englishDetail: events.count == 1 ? "Single transfer observation targeting an unapproved destination."
                    : anchor.explanation(distinctPIDCount: distinctPIDs.count, lang: .english),
                polishDetail: events.count == 1 ? "Pojedyncza obserwacja transferu do niezatwierdzonego celu."
                    : anchor.explanation(distinctPIDCount: distinctPIDs.count, lang: .polish)
            )
        )

        if isSystemBackupOrIndexer {
            signals.append(
                IncidentSignal(
                    kind: .systemServiceContext,
                    symbolName: "externaldrive.badge.timemachine",
                    englishTitle: "macOS backup or indexing service",
                    polishTitle: "Usługa kopii zapasowej lub indeksowania macOS",
                    englishDetail: "All observations come from a verified Apple platform backup, sync, or Spotlight indexing process; multi-vault coverage does not elevate severity.",
                    polishDetail: "Wszystkie obserwacje pochodzą ze zweryfikowanej usługi systemowej Apple (kopia zapasowa, synchronizacja lub Spotlight); liczba sejfów nie podnosi wagi."
                )
            )
        }

        if distinctVaultIDs.count >= 2 {
            let enNames = uniqueVaultNames(in: events, lang: .english).joined(separator: ", ")
            let plNames = uniqueVaultNames(in: events, lang: .polish).joined(separator: ", ")
            let count = distinctVaultIDs.count
            signals.append(
                IncidentSignal(
                    kind: .distinctVaults,
                    symbolName: "lock.square.stack",
                    englishTitle: "Distinct vaults (\(count))",
                    polishTitle: "Różne sejfy (\(count))",
                    englishDetail: "Burst spanned \(count) distinct protected vaults: \(enNames).",
                    polishDetail: "Seria objęła \(count) różne chronione sejfy: \(plNames)."
                )
            )
        } else if events.count > 1, let onlyEvent = events.first {
            let enVault = onlyEvent.localizedVaultDisplayName(lang: .english)
            let plVault = onlyEvent.localizedVaultDisplayName(lang: .polish)
            signals.append(
                IncidentSignal(
                    kind: .singleVaultRepeat,
                    symbolName: "repeat",
                    englishTitle: "Single-vault burst",
                    polishTitle: "Seria w jednym sejfie",
                    englishDetail: "\(events.count) related observations targeted \(enVault); repeated opens or helper retries do not elevate severity.",
                    polishDetail: "\(events.count) powiązane obserwacje dotyczyły sejfu \(plVault); powtarzane otwarcia lub wywołania pomocników nie podnoszą wagi."
                )
            )
        }

        if hasDecoy {
            let paths = Array(Set(decoyEvents.map { ProcessInspector.fastLastPathComponent($0.touchedPath) })).sorted().joined(separator: ", ")
            signals.append(
                IncidentSignal(
                    kind: .decoyHit,
                    symbolName: "sensor.tag.radiowaves.forward.fill",
                    englishTitle: "Decoy credential touched",
                    polishTitle: "Dotknięto pliku-pułapki Canary",
                    englishDetail: "Touched synthetic decoy file (\(paths)), which has no legitimate application owner.",
                    polishDetail: "Dotknięto syntetycznego pliku przynęty (\(paths)), do którego żadna aplikacja nie ma uprawnień właściciela."
                )
            )
        }

        if hasArchive {
            let tools = archiveCommands.joined(separator: ", ")
            signals.append(
                IncidentSignal(
                    kind: .archiveActivity,
                    symbolName: "archivebox.fill",
                    englishTitle: "Archive packaging command",
                    polishTitle: "Polecenie archiwizacji",
                    englishDetail: "Archive creation command observed (\(tools)) within the correlated burst (command intent).",
                    polishDetail: "W powiązanej serii zaobserwowano polecenie tworzenia archiwum (\(tools) — zamiar polecenia)."
                )
            )
        }

        let unclassified = otherArchiveTools.subtracting(seenArchiveTools)
        if !unclassified.isEmpty {
            let tools = unclassified.sorted().joined(separator: ", ")
            signals.append(IncidentSignal(
                kind: .archiveTool, symbolName: "archivebox",
                englishTitle: "Archive tool observed", polishTitle: "Wykryto narzędzie archiwizacji",
                englishDetail: "\(tools): no clear creation command. This does not increase severity.",
                polishDetail: "\(tools): brak jednoznacznego polecenia utworzenia archiwum. Nie podnosi poziomu zagrożenia."
            ))
        }

        if hasNetwork {
            let sockets = networkDescriptions.filter(\.isObservedSocket).map(\.tool).joined(separator: ", ")
            let commands = networkDescriptions.filter { !$0.isObservedSocket }.map(\.tool).joined(separator: ", ")
            let enDetail = [
                sockets.isEmpty ? nil : "Network activity observed (\(sockets)); transferred content unknown.",
                commands.isEmpty ? nil : "Outbound command intent (\(commands)); arguments do not confirm data left the Mac."
            ].compactMap { $0 }.joined(separator: " ")
            let plDetail = [
                sockets.isEmpty ? nil : "Aktywność sieciowa (\(sockets)); przesyłana treść nieznana.",
                commands.isEmpty ? nil : "Polecenie transferu (\(commands)); argumenty nie potwierdzają wysłania danych poza Maca."
            ].compactMap { $0 }.joined(separator: " ")
            signals.append(
                IncidentSignal(
                    kind: .networkObservation,
                    symbolName: "network",
                    englishTitle: "Outbound network signal",
                    polishTitle: "Sygnał aktywności sieciowej",
                    englishDetail: enDetail,
                    polishDetail: plDetail
                )
            )
        }

        if hasUnapprovedTransfer {
            var kindsSeen = Set<TransferDestinationKind>()
            var kindOrder: [TransferDestinationKind] = []
            var includesSyncFolder = false
            for t in unapprovedTransfers {
                if t.destinationKind == .cloudSyncFolder {
                    includesSyncFolder = true
                }
                if kindsSeen.insert(t.destinationKind).inserted {
                    kindOrder.append(t.destinationKind)
                }
            }
            let enKinds = kindOrder.map { $0.localizedTitle(lang: .english).lowercased() }.joined(separator: ", ")
            let plKinds = kindOrder.map { $0.localizedTitle(lang: .polish).lowercased() }.joined(separator: ", ")
            let enSyncCaveat = includesSyncFolder ? " Local sync-folder writes do not confirm remote cloud upload." : ""
            let plSyncCaveat = includesSyncFolder ? " Zapis w lokalnym katalogu synchronizacji nie potwierdza wysłania do chmury." : ""
            signals.append(
                IncidentSignal(
                    kind: .destinationTransfer,
                    symbolName: "externaldrive.fill.badge.arrow.right",
                    englishTitle: "External drive, share, or sync-folder transfer",
                    polishTitle: "Transfer na nośnik, udział lub do katalogu synchronizacji",
                    englishDetail: "Observed transfer activity targeting unapproved \(enKinds).\(enSyncCaveat)",
                    polishDetail: "Zaobserwowano aktywność transferu do niezatwierdzonego celu (\(plKinds)).\(plSyncCaveat)"
                )
            )
        }

        if hasInjectionOrTamper {
            let flagsList = injectionFlags.sorted().joined(separator: ", ")
            let enDetail = flagsList.isEmpty
                ? "Process failed application bundle or code-signature integrity verification."
                : "Process carried runtime injection or debug flags (\(flagsList))."
            let plDetail = flagsList.isEmpty
                ? "Proces nie przeszedł weryfikacji integralności pakietu lub podpisu kodu."
                : "Proces posiadał flagi wstrzykiwania kodu lub debugowania (\(flagsList))."
            signals.append(
                IncidentSignal(
                    kind: .injectionOrTampering,
                    symbolName: "ladybug.fill",
                    englishTitle: "Code integrity or injection flag",
                    polishTitle: "Integralność kodu lub flagi wstrzyknięcia",
                    englishDetail: enDetail,
                    polishDetail: plDetail
                )
            )
        }

        if !supplyChainManagers.isEmpty {
            let mgrs = supplyChainManagers.joined(separator: ", ")
            signals.append(
                IncidentSignal(
                    kind: .supplyChainContext,
                    symbolName: "shippingbox.and.arrow.backward.fill",
                    englishTitle: "Package manager context",
                    polishTitle: "Kontekst menedżera pakietów",
                    englishDetail: "Executed under package-manager ancestry (\(mgrs)).",
                    polishDetail: "Wykonano w drzewie procesu menedżera pakietów (\(mgrs))."
                )
            )
        }

        signals.append(buildEvidenceBreakdownSignal(for: events))

        return BehavioralIncident(
            id: id,
            anchor: anchor,
            severity: severity,
            signals: signals,
            evidence: .init(events),
            hasPossibleRead: hasPossibleRead,
            commandIntentOnly: commandIntentOnly,
            distinctVaultIDs: distinctVaultIDs,
            distinctPIDs: distinctPIDs,
            hasDecoyHit: hasDecoy,
            hasArchiveActivity: hasArchive,
            hasNetworkObservation: hasNetwork,
            isVerifiedSystemService: isSystemBackupOrIndexer,
            pendingHeldCount: events.reduce(0) { $0 + ($1.isProcessCurrentlyHeld ? 1 : 0) }
        )
    }

    private static func uniqueVaultNames(in events: [AccessEvent], lang: ResolvedLanguage) -> [String] {
        var seen = Set<String>()
        var names: [String] = []
        for ev in events where seen.insert(ev.vaultID).inserted {
            names.append(ev.localizedVaultDisplayName(lang: lang))
        }
        return names
    }

    private static func isVerifiedAppleBackupOrIndexingService(_ actor: ProcessInfoRecord) -> Bool {
        guard actor.codeSignature.isSigned,
              actor.codeSignature.isValid,
              actor.codeSignature.isApplePlatformBinary,
              !actor.codeSignature.isAdHoc,
              !actor.hasInjectionOrDebugAbuse,
              actor.supplyChainManager == nil else {
            return false
        }
        let bundleID = actor.codeSignature.bundleID ?? ""
        let exec = actor.executablePath
        let backupOrIndexPrefixes = [
            "com.apple.backupd",
            "com.apple.TimeMachine",
            "com.apple.mdworker",
            "com.apple.mds",
            "com.apple.corespotlightd",
            "com.apple.cloudd",
            "com.apple.bird"
        ]
        if backupOrIndexPrefixes.contains(where: { bundleID.hasPrefix($0) }) {
            return true
        }
        return exec.hasPrefix("/System/Library/CoreServices/backupd.bundle/")
            || exec.hasPrefix("/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/")
            || exec == "/usr/bin/tmutil"
    }

    private static func detectArchiveCommandTool(for event: AccessEvent) -> String? {
        let lowerName = event.actor.processName.lowercased()
        guard archiveBinaries.contains(lowerName) else { return nil }
        let args = event.actor.arguments.dropFirst().prefix { $0 != "--" }
        guard let first = args.first else { return nil }
        let options = args.filter { $0.hasPrefix("-") }
        let short = options.filter { !$0.hasPrefix("--") }.flatMap { $0.dropFirst() }
        let creates: Bool
        switch lowerName {
        case "tar", "bsdtar", "gnutar":
            // Only parse the mode, never filenames, option arguments or script text.
            for arg in args {
                if ["--create", "--append", "--update"].contains(arg) { return lowerName }
                if arg.hasPrefix("--") { return nil }
                guard arg.hasPrefix("-") || arg == first else { return nil }
                for flag in arg.drop(while: { $0 == "-" }) {
                    if "cru".contains(flag) { return lowerName }
                    if !"vzjJp".contains(flag) { return nil }
                }
            }
            return nil
        case "ditto": creates = options.contains("-c") && !options.contains("-x")
        case "zip":
            creates = !short.contains(where: { "Tdhv".contains($0) }) && !options.contains("--test")
                && args.filter { !$0.hasPrefix("-") }.count >= 2
        case "7z", "7za", "7zr", "rar": creates = ["a", "u"].contains(first)
        case "pax": creates = short.contains("w") && !short.contains("r")
        case "cpio": creates = options.contains("--create") || short.contains("o")
        case "hdiutil": creates = ["create", "makehybrid"].contains(first)
        case "gzip", "bzip2", "xz", "zstd":
            creates = !short.contains(where: { "dltVh".contains($0) })
                && !options.contains(where: { $0.hasPrefix("--") && $0 != "--compress" })
                && args.contains { !$0.hasPrefix("-") }
        default: return nil
        }
        return creates ? lowerName : nil
    }

    private static func detectNetworkObservation(for event: AccessEvent) -> (tool: String, isObservedSocket: Bool)? {
        if event.detectionLayer == "NetworkExtension" {
            return (event.actor.processName, true)
        }

        let lowerName = event.actor.processName.lowercased()
        let args = event.actor.arguments
        let joinedLower = args.joined(separator: " ").lowercased()

        // Exclude local AF_UNIX SSH agent socket probes (`nc -U`, `--unix-socket`, `UNIX-CONNECT:`), which are local IPC, not remote network transfers.
        if event.threatKind == .sshAgentAbuse
            || args.contains("-U")
            || joinedLower.contains("--unix-socket")
            || joinedLower.contains("unix-connect:") {
            return nil
        }

        // Exclude local `rsync` / `scp` copies that have no remote host specification (e.g. local backup `rsync -a ~/ /Volumes/Backup/`).
        if lowerName == "rsync" || lowerName == "scp" {
            let hasRemoteEndpoint = joinedLower.contains("rsync://")
                || joinedLower.contains("scp://")
                || joinedLower.contains("ssh://")
                || args.dropFirst().contains { arg in
                    guard !arg.hasPrefix("-"), !arg.hasPrefix("/"), !arg.hasPrefix("~"), !arg.hasPrefix(".") else {
                        return false
                    }
                    guard let colon = arg.firstIndex(of: ":") else { return false }
                    return colon > arg.startIndex
                }
            return hasRemoteEndpoint ? (event.actor.processName, false) : nil
        }

        if event.transferObservation == nil && event.operation == "transfers" {
            return (event.actor.processName, false)
        }

        if ExfiltrationHeuristicEngine.detectActiveNetworkExfiltrationSink(
            processName: event.actor.processName,
            arguments: args
        ) != nil {
            return (event.actor.processName, false)
        }

        return nil
    }

    private static func buildEvidenceBreakdownSignal(for events: [AccessEvent]) -> IncidentSignal {
        var commandIntentCount = 0
        var openObservedCount = 0
        var socketObservedCount = 0
        var otherCount = 0
        var outcomes: [InterventionOutcome: Int] = [:]
        var confirmed = 0
        var requested = 0
        var observedOnly = 0

        for ev in events {
            switch IncidentInvestigation.TimelineStep.EvidenceCategory(ev) {
            case .commandIntent:
                commandIntentCount += 1
            case .socketObserved:
                socketObservedCount += 1
            case .openObserved:
                openObservedCount += 1
            case .otherObservation:
                otherCount += 1
            }

            if ev.suspensionConfirmed {
                confirmed += 1
                requested += 1
            } else if ev.suspensionRequested {
                requested += 1
            }
            if let outcome = ev.intervention { outcomes[outcome, default: 0] += 1 }
            else { observedOnly += 1 }
        }

        var enParts: [String] = []
        var plParts: [String] = []
        if commandIntentCount > 0 {
            enParts.append("\(commandIntentCount) command intent")
            plParts.append("zamiar polecenia: \(commandIntentCount)")
        }
        if openObservedCount > 0 {
            enParts.append("\(openObservedCount) open file observed")
            plParts.append("otwarty plik: \(openObservedCount)")
        }
        if socketObservedCount > 0 {
            enParts.append("\(socketObservedCount) socket observed")
            plParts.append("wykryte gniazdo: \(socketObservedCount)")
        }

        if otherCount > 0 {
            enParts.append("\(otherCount) other observations")
            plParts.append("inne obserwacje: \(otherCount)")
        }
        var enOutcomes: [String] = []
        var plOutcomes: [String] = []
        if requested > 0 {
            enOutcomes.append("\(requested) events with SIGSTOP: \(confirmed) suspension confirmed, \(requested - confirmed) unconfirmed")
            plOutcomes.append("zdarzenia z SIGSTOP: \(requested), potwierdzone wstrzymanie: \(confirmed), niepotwierdzone: \(requested - confirmed)")
        }
        let actions: [InterventionOutcome] = [.killSent, .resumeSent, .openDenied, .failed, .exited, .recycled, .previousSession, .alertOnly]
        for action in actions {
            guard let count = outcomes[action] else { continue }
            enOutcomes.append("\(count) \(action.label(.english))")
            plOutcomes.append("\(action.label(.polish)): \(count)")
        }
        if observedOnly > 0 {
            enOutcomes.append("\(observedOnly) no recorded intervention")
            plOutcomes.append("bez zarejestrowanej interwencji: \(observedOnly)")
        }

        let hasSignals = requested > 0 || outcomes[.killSent] != nil || outcomes[.resumeSent] != nil
        let enCaveat = hasSignals
            ? " Signals occur after execution starts and do not prove a read was prevented."
            : ""
        let plCaveat = hasSignals
            ? " Sygnały działają po starcie procesu i nie dowodzą zablokowania odczytu."
            : ""

        return IncidentSignal(
            kind: .evidenceBreakdown,
            symbolName: "waveform.path.ecg",
            englishTitle: "Evidence & outcomes",
            polishTitle: "Obserwacje i wyniki",
            englishDetail: "\(enParts.joined(separator: ", ")) · \(enOutcomes.joined(separator: ", ")).\(enCaveat)",
            polishDetail: "\(plParts.joined(separator: ", ")) · \(plOutcomes.joined(separator: ", ")).\(plCaveat)"
        )
    }
}
