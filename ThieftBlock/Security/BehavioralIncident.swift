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
            return L10n.tr("Correlated", "Powiązane", lang: lang)
        case .elevated:
            return L10n.tr("Multi-signal", "Wiele sygnałów", lang: lang)
        case .high:
            return L10n.tr("High attention", "Wysoka uwaga", lang: lang)
        }
    }

    public func detailTitle(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .low:
            return L10n.tr("Single-scope burst", "Seria w jednym zakresie", lang: lang)
        case .elevated:
            return L10n.tr("Multi-signal burst", "Seria wielosygnałowa", lang: lang)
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
            return processName
        case .sharedCoordinatorAncestor(_, let name, _, let scriptPath, _):
            if let script = scriptPath, !script.isEmpty {
                let base = ProcessInspector.fastLastPathComponent(script)
                if !base.isEmpty && base.lowercased() != name.lowercased() {
                    return "\(name) (\(base))"
                }
            }
            return name
        case .sharedHostHelper(_, let parentName, let helperName, _):
            return "\(parentName) › \(helperName)"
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
        case networkObservation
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
    public let events: [AccessEvent]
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

    public var durationSeconds: TimeInterval {
        max(0, latestTimestamp.timeIntervalSince(earliestTimestamp))
    }

    public var pendingHeldCount: Int {
        events.reduce(into: 0) { count, ev in
            if ev.isProcessCurrentlyHeld { count += 1 }
        }
    }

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
            tags.append(L10n.tr("Network command", "Polecenie sieciowe", lang: lang))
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
            lines.append("Koordynator     : \(actorTitle(lang: .polish)) (PID \(anchor.anchorPID))")
            lines.append("Liczba zdarzeń  : \(events.count) (unikalne PID: \(distinctPIDs.count), sejfy: \(distinctVaultIDs.count))")
            lines.append("Cel             : \(targetHeadline(lang: .polish))")
            lines.append("")
            lines.append("Sygnały składowe:")
            for sig in signals {
                lines.append("  • \(sig.title(lang: .polish)): \(sig.detail(lang: .polish))")
            }
            lines.append("")
            lines.append("Zdarzenia źródłowe (od najnowszego):")
            for (idx, ev) in events.enumerated() {
                lines.append("  [\(idx + 1)] \(iso.string(from: ev.timestamp)) · PID \(ev.actor.pid) · \(ev.localizedAlertHeadline(lang: .polish))")
                lines.append("      Ścieżka: \(ev.touchedPath) | Obserwacja: \(ev.evidenceLabel(.polish))")
                if !ev.actor.arguments.isEmpty {
                    lines.append("      Polecenie: \(ev.redactedCommandLine)")
                }
            }
        } else {
            lines.append("ThieftBlock Correlated Behavioral Incident")
            lines.append("────────────────────────────────────────")
            lines.append("Time Window     : \(iso.string(from: earliestTimestamp)) → \(iso.string(from: latestTimestamp)) (\(spanText))")
            lines.append("Attention Level : \(severity.detailTitle(lang: .english))")
            lines.append("Coordinator     : \(actorTitle(lang: .english)) (PID \(anchor.anchorPID))")
            lines.append("Event Count     : \(events.count) (distinct PIDs: \(distinctPIDs.count), distinct vaults: \(distinctVaultIDs.count))")
            lines.append("Targets         : \(targetHeadline(lang: .english))")
            lines.append("")
            lines.append("Contributing Signals:")
            for sig in signals {
                lines.append("  • \(sig.title(lang: .english)): \(sig.detail(lang: .english))")
            }
            lines.append("")
            lines.append("Original Events (newest first):")
            for (idx, ev) in events.enumerated() {
                lines.append("  [\(idx + 1)] \(iso.string(from: ev.timestamp)) · PID \(ev.actor.pid) · \(ev.alertHeadline)")
                lines.append("      Path: \(ev.touchedPath) | Evidence: \(ev.evidenceLabel(.english))")
                if !ev.actor.arguments.isEmpty {
                    lines.append("      Command: \(ev.redactedCommandLine)")
                }
            }
        }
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

    fileprivate enum CorrelationKey: Hashable {
        case executionRoot(pid: Int32, startTimeMicroseconds: UInt64, executablePath: String, scriptPath: String?)
        case hostHelper(parentPID: Int32, parentStartMicroseconds: UInt64, parentExecutablePath: String, helperCodeIdentity: String)

        var stableKeyString: String {
            switch self {
            case .executionRoot(let pid, let start, let exec, let script):
                return "root:\(pid):\(start):\(exec):\(script ?? "")"
            case .hostHelper(let ppid, let pstart, let pexec, let helper):
                return "helper:\(ppid):\(pstart):\(pexec):\(helper)"
            }
        }
    }

    private struct ResolvedKey {
        let key: CorrelationKey
        let anchor: IncidentAnchor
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
        "cursor", "cursor helper", "cursor helper (plugin)", "cursor helper (renderer)",
        "zed", "idea", "pycharm", "webstorm", "goland", "clion", "rubymine",
        "phpstorm", "rider", "fleet", "sublime text", "textmate", "bbedit", "nova"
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
        return event.wasAlerted || event.verdict == .watched
    }

    /// Groups newest-first `events` into a map of anchor index -> `BehavioralIncident` and a set of consumed child indices.
    static func correlateIndexed(
        events: [AccessEvent],
        maxEventGapSeconds: TimeInterval = defaultMaxEventGapSeconds,
        maxTotalSpanSeconds: TimeInterval = defaultMaxTotalSpanSeconds
    ) -> (incidentsByLeadIndex: [Int: BehavioralIncident], consumedIndices: Set<Int>) {
        guard events.count >= 2 else { return ([:], []) }

        struct ActiveBucket {
            let leadIndex: Int
            var anchor: IncidentAnchor
            let key: CorrelationKey
            var rootDirectCodeIdentity: String?
            var indices: [Int]
            var latestTimestamp: Date
            var earliestTimestamp: Date
        }

        var activeByKey: [CorrelationKey: ActiveBucket] = [:]
        var finalizedBuckets: [ActiveBucket] = []

        for (index, event) in events.enumerated() {
            guard isEligibleForCorrelation(event),
                  let actorCodeID = verifiedCodeIdentity(for: event.actor),
                  let resolved = resolveCorrelationKey(for: event.actor, actorCodeID: actorCodeID) else {
                continue
            }

            let isRootActor = (event.actor.pid == resolved.anchor.anchorPID)

            if var existing = activeByKey[resolved.key] {
                let gap = existing.earliestTimestamp.timeIntervalSince(event.timestamp)
                let totalSpan = existing.latestTimestamp.timeIntervalSince(event.timestamp)
                let codeConsistent: Bool = {
                    guard isRootActor, let prevRootCode = existing.rootDirectCodeIdentity else { return true }
                    return prevRootCode == actorCodeID
                }()
                if codeConsistent && gap >= -1.0 && gap <= maxEventGapSeconds && abs(totalSpan) <= maxTotalSpanSeconds {
                    existing.indices.append(index)
                    if isRootActor && existing.rootDirectCodeIdentity == nil {
                        existing.rootDirectCodeIdentity = actorCodeID
                    }
                    if event.timestamp > existing.latestTimestamp {
                        existing.latestTimestamp = event.timestamp
                    }
                    if event.timestamp < existing.earliestTimestamp {
                        existing.earliestTimestamp = event.timestamp
                    }
                    // Prefer coordinator ancestor label when parent and children share the same execution root
                    if case .sameProcessInstance = existing.anchor,
                       case .sharedCoordinatorAncestor = resolved.anchor {
                        existing.anchor = resolved.anchor
                    }
                    activeByKey[resolved.key] = existing
                    continue
                } else {
                    if existing.indices.count >= 2 {
                        finalizedBuckets.append(existing)
                    }
                }
            }

            activeByKey[resolved.key] = ActiveBucket(
                leadIndex: index,
                anchor: resolved.anchor,
                key: resolved.key,
                rootDirectCodeIdentity: isRootActor ? actorCodeID : nil,
                indices: [index],
                latestTimestamp: event.timestamp,
                earliestTimestamp: event.timestamp
            )
        }

        for bucket in activeByKey.values where bucket.indices.count >= 2 {
            finalizedBuckets.append(bucket)
        }

        guard !finalizedBuckets.isEmpty else { return ([:], []) }

        var byLead: [Int: BehavioralIncident] = [:]
        var consumed = Set<Int>()

        for bucket in finalizedBuckets {
            let groupedEvents = bucket.indices.map { events[$0] }
            let incident = buildIncident(
                key: bucket.key,
                anchor: bucket.anchor,
                events: groupedEvents
            )
            byLead[bucket.leadIndex] = incident
            for idx in bucket.indices.dropFirst() {
                consumed.insert(idx)
            }
        }

        return (byLead, consumed)
    }

    public static func correlate(
        events: [AccessEvent],
        maxEventGapSeconds: TimeInterval = defaultMaxEventGapSeconds,
        maxTotalSpanSeconds: TimeInterval = defaultMaxTotalSpanSeconds
    ) -> [BehavioralIncident] {
        let (byLead, _) = correlateIndexed(
            events: events,
            maxEventGapSeconds: maxEventGapSeconds,
            maxTotalSpanSeconds: maxTotalSpanSeconds
        )
        return byLead.keys.sorted().compactMap { byLead[$0] }
    }

    // MARK: - Verified Identity & Ancestry Resolution

    static func verifiedCodeIdentity(for actor: ProcessInfoRecord) -> String? {
        guard actor.pid > 0, !actor.executablePath.isEmpty else { return nil }
        let sig = actor.codeSignature
        if sig.isSigned && sig.isValid {
            if sig.isApplePlatformBinary && !sig.isAdHoc {
                return "apple:\(sig.bundleID ?? ""):\(actor.executablePath)"
            }
            if sig.hasVerifiedDeveloperTeam {
                return "team:\(sig.teamID ?? ""):\(sig.bundleID ?? ""):\(sig.cdHash ?? actor.executablePath)"
            }
            if let cdHash = sig.cdHash, !cdHash.isEmpty {
                return "cdhash:\(cdHash):\(actor.executablePath)"
            }
            return "signed:\(sig.bundleID ?? ""):\(actor.executablePath)"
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

    private static func resolveCorrelationKey(for actor: ProcessInfoRecord, actorCodeID: String) -> ResolvedKey? {

        // Walk ancestry top-down: skip terminal/launcher/IDE/interactive-shell boundaries and find the highest
        // verified non-boundary execution root (e.g. a script with `scriptPath`, `sh -c` subshell, package manager,
        // Python/Node orchestrator, or app daemon such as `com.docker.backend` spawning helper bursts).
        for anc in actor.ancestry {
            if isSessionBoundary(anc) {
                continue
            }
            guard let ancStart = anc.startTimeMicroseconds, ancStart > 0 else {
                continue
            }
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
            return ResolvedKey(key: key, anchor: anchor)
        }

        // If the immediate parent is a multi-tenant IDE host with verified birth time, only group bursts of the
        // exact same helper executable identity (e.g. repeated `/usr/bin/security` lookups), never unrelated tools.
        if let immediateParent = actor.ancestry.last,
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
            return ResolvedKey(key: key, anchor: anchor)
        }

        // Direct process correlation requires a verified birth timestamp (`startTimeMicroseconds > 0`)
        // so kernel PID reuse can never merge two distinct process lifetimes.
        guard let actorStart = actor.startTimeMicroseconds, actorStart > 0 else {
            return nil
        }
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
        return ResolvedKey(key: key, anchor: anchor)
    }

    private static func actorScriptOperandIfPresent(_ actor: ProcessInfoRecord) -> String? {
        let lower = actor.processName.lowercased()
        guard shellNames.contains(lower), !actor.arguments.contains("-c") else { return nil }
        return actor.arguments.dropFirst().first { !$0.hasPrefix("-") && $0.hasPrefix("/") }
    }

    // MARK: - Signal Extraction & Severity Classification

    private static func buildIncident(
        key: CorrelationKey,
        anchor: IncidentAnchor,
        events: [AccessEvent]
    ) -> BehavioralIncident {
        var distinctVaultIDs: [String] = []
        var seenVaults = Set<String>()
        var nonCanaryVaultIDs: [String] = []
        var seenNonCanaryVaults = Set<String>()
        var distinctPIDs: [Int32] = []
        var seenPIDs = Set<Int32>()

        var decoyEvents: [AccessEvent] = []
        var archiveCommands: [String] = []
        var seenArchiveTools = Set<String>()
        var networkDescriptions: [(tool: String, isObservedSocket: Bool)] = []
        var seenNetworkTools = Set<String>()
        var injectionFlags = Set<String>()
        var hasTamperedApp = false
        var supplyChainManagers: [String] = []

        for ev in events {
            if seenVaults.insert(ev.vaultID).inserted {
                distinctVaultIDs.append(ev.vaultID)
            }
            let isDecoy = ev.threatKind == .canaryTripwire || ev.vaultCategory == .canaryTrap || ev.vaultID == "canary.honeypot"
            if isDecoy {
                decoyEvents.append(ev)
            } else if seenNonCanaryVaults.insert(ev.vaultID).inserted {
                nonCanaryVaultIDs.append(ev.vaultID)
            }

            if seenPIDs.insert(ev.actor.pid).inserted {
                distinctPIDs.append(ev.actor.pid)
            }

            if let archiveTool = detectArchiveCommandTool(for: ev),
               seenArchiveTools.insert(archiveTool).inserted {
                archiveCommands.append(archiveTool)
            }

            if let netHit = detectNetworkObservation(for: ev),
               seenNetworkTools.insert(netHit.tool).inserted {
                networkDescriptions.append(netHit)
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
                englishDetail: anchor.explanation(distinctPIDCount: distinctPIDs.count, lang: .english),
                polishDetail: anchor.explanation(distinctPIDCount: distinctPIDs.count, lang: .polish)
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
        } else if let onlyEvent = events.first {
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

        if hasNetwork {
            let tools = networkDescriptions.map(\.tool).joined(separator: ", ")
            let hasSocket = networkDescriptions.contains(where: \.isObservedSocket)
            let enDetail = hasSocket
                ? "Observed socket/network activity (\(tools)) in the same execution burst."
                : "Outbound network transfer command intent (\(tools)) observed in the same burst; command arguments alone do not confirm data left the Mac."
            let plDetail = hasSocket
                ? "Zaobserwowano aktywność gniazda/sieci (\(tools)) w tej samej serii wykonań."
                : "Zaobserwowano zamiar polecenia transferu sieciowego (\(tools)) w tej samej serii; same argumenty nie potwierdzają wysłania danych poza Maca."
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

        let anchorEvent = events.last ?? events[0]
        let stableID = "\(key.stableKeyString)-\(anchorEvent.id.uuidString)"

        return BehavioralIncident(
            id: stableID,
            anchor: anchor,
            severity: severity,
            signals: signals,
            events: events,
            distinctVaultIDs: distinctVaultIDs,
            distinctPIDs: distinctPIDs,
            hasDecoyHit: hasDecoy,
            hasArchiveActivity: hasArchive,
            hasNetworkObservation: hasNetwork,
            isVerifiedSystemService: isSystemBackupOrIndexer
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
        let args = event.actor.arguments
        let lowerArgs = args.dropFirst().map { $0.lowercased() }

        if archiveBinaries.contains(lowerName) {
            switch lowerName {
            case "tar", "bsdtar", "gnutar":
                let isExtractOrList = lowerArgs.contains {
                    $0 == "-x" || $0 == "--extract" || $0 == "-t" || $0 == "--list"
                        || (!$0.hasPrefix("--") && ($0.hasPrefix("-x") || $0.hasPrefix("x") || $0.hasPrefix("-t") || $0.hasPrefix("t")))
                }
                if isExtractOrList { return nil }
                if lowerArgs.isEmpty { return nil }
                let hasCreate = lowerArgs.enumerated().contains { idx, tok in
                    tok == "-c" || tok == "--create" || tok == "-r" || tok == "--append" || tok == "-u" || tok == "--update"
                        || (!tok.hasPrefix("--") && tok.hasPrefix("-") && tok.contains("c"))
                        || (idx == 0 && !tok.hasPrefix("-") && tok.contains("c") && tok.contains("f"))
                }
                return hasCreate ? event.actor.processName : nil

            case "ditto":
                let createsArchive = lowerArgs.contains { $0 == "-c" || $0 == "--c" || (!$0.hasPrefix("--") && $0.hasPrefix("-c")) }
                return createsArchive ? "ditto" : nil

            case "zip":
                let testOnly = lowerArgs.contains("-t") || lowerArgs.contains("--test")
                return (!lowerArgs.isEmpty && !testOnly) ? "zip" : nil

            case "7z", "7za", "7zr", "rar":
                let creates = lowerArgs.first == "a" || lowerArgs.first == "u"
                return creates ? event.actor.processName : nil

            case "pax":
                return lowerArgs.contains(where: { $0 == "-w" || ($0.hasPrefix("-") && !$0.hasPrefix("--") && $0.contains("w")) }) ? "pax" : nil

            case "cpio":
                return lowerArgs.contains(where: { $0 == "-o" || $0 == "--create" || ($0.hasPrefix("-") && !$0.hasPrefix("--") && $0.contains("o")) }) ? "cpio" : nil

            case "hdiutil":
                return lowerArgs.contains(where: { $0 == "create" || $0 == "makehybrid" }) ? "hdiutil" : nil

            case "gzip", "bzip2", "xz", "zstd":
                let decompressOnly = lowerArgs.contains { $0 == "-d" || $0 == "--decompress" || $0 == "-l" || $0 == "--list" }
                return (!lowerArgs.isEmpty && !decompressOnly) ? event.actor.processName : nil

            default:
                return nil
            }
        }

        if event.actor.isScriptRunner {
            let joined = lowerArgs.joined(separator: " ")
            if joined.contains("tar -c") || joined.contains("tar cz") || joined.contains("tar cf")
                || joined.contains("zip -r") || joined.contains("ditto -c")
                || joined.contains("zipfile.zipfile") || joined.contains("tarfile.open")
                || joined.contains("shutil.make_archive") {
                return event.actor.processName
            }
        }

        return nil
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

        if event.operation == "transfers" {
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
        var heldCount = 0
        var killSentCount = 0
        var openDeniedCount = 0
        var alertOrWatchCount = 0

        for ev in events {
            switch ev.detectionLayer {
            case "CLI Guard", "EVFILT_PROC/Exec":
                commandIntentCount += 1
            case "UNIX Socket/libproc":
                socketObservedCount += 1
            default:
                openObservedCount += 1
            }

            if ev.isProcessCurrentlyHeld || ev.intervention == .suspended || ev.intervention == .stopSent {
                heldCount += 1
            } else if ev.intervention == .killSent {
                killSentCount += 1
            } else if ev.intervention == .openDenied {
                openDeniedCount += 1
            } else {
                alertOrWatchCount += 1
            }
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

        var enOutcomes: [String] = []
        var plOutcomes: [String] = []
        if heldCount > 0 {
            enOutcomes.append("\(heldCount) held")
            plOutcomes.append("wstrzymane: \(heldCount)")
        }
        if killSentCount > 0 {
            enOutcomes.append("\(killSentCount) SIGKILL sent")
            plOutcomes.append("wysłano SIGKILL: \(killSentCount)")
        }
        if openDeniedCount > 0 {
            enOutcomes.append("\(openDeniedCount) open denied")
            plOutcomes.append("odmowa otwarcia: \(openDeniedCount)")
        }
        if alertOrWatchCount > 0 {
            enOutcomes.append("\(alertOrWatchCount) observed/alerted")
            plOutcomes.append("obserwacja/alert: \(alertOrWatchCount)")
        }

        let hasUserSpaceSignalOnly = (heldCount > 0 || killSentCount > 0) && openDeniedCount == 0
        let enCaveat = hasUserSpaceSignalOnly
            ? " Signals occur after execution starts and do not prove a read was prevented."
            : ""
        let plCaveat = hasUserSpaceSignalOnly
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
