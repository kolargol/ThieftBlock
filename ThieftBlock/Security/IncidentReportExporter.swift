import Foundation

// Both formats consume this projection. Never encode an AccessEvent or a local display string.
struct IncidentReportExporter {
    struct Occurrence: Codable {
        let timestamp: Date
        let pid: Int32
    }

    struct Context: Codable, Equatable {
        let systemTool: String?
        let ancestorPIDs: [Int32]
        let vault: String
        let evidence: IncidentInvestigation.TimelineStep.EvidenceCategory
        let transfer: IncidentInvestigation.TransferEvidence?
        let outcome: String
        let pending: Bool?
        let suspensionConfirmed: Bool?
        let signatureValid: Bool
        let teamID: String?
        let cdHash: String?
    }

    struct TimelineEntry: Codable {
        let context: Context
        var events: [Occurrence]
    }

    struct Report: Codable {
        let schemaVersion: Int
        let generatedAt: Date
        let severity: String
        let resolutionStatus: String
        let resolvedAt: Date?
        let evidenceNote: String
        let signals: [String]?
        let recommendations: [String]?
        let timeline: [TimelineEntry]
    }

    private static let builtIns = Set(VaultCatalog.defaultVaults().map(\.id))
    private static let systemTools: Set<String> = [
        "/bin/cat", "/bin/sh", "/bin/bash", "/bin/zsh", "/bin/cp", "/usr/bin/security",
        "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/curl", "/usr/bin/rsync", "/usr/bin/tar", "/usr/bin/zip"
    ]
    let report: Report
    let lang: ResolvedLanguage
    private let status: IncidentResolutionStatus

    init(_ investigation: IncidentInvestigation, lang: ResolvedLanguage, generatedAt: Date = Date()) {
        self.lang = lang
        status = investigation.resolutionStatus
        let incident = investigation.incident
        var aliases: [String: String] = [:]
        for (i, vault) in investigation.affectedVaults.enumerated() {
            if vault.isDecoy {
                aliases[vault.id] = "decoy-\(i + 1)"
            } else if vault.vaultCategory == .agentWorkspace {
                aliases[vault.id] = "workspace-\(i + 1)"
            } else {
                aliases[vault.id] = Self.builtIns.contains(vault.id) ? vault.id : "custom-\(i + 1)"
            }
        }
        var timeline: [TimelineEntry] = []
        for step in investigation.timelineSteps {
            let event = step.event
            let signature = event.actor.codeSignature
            let team = signature.teamID.flatMap { value in
                value.utf8.count == 10 && value.utf8.allSatisfy { (65...90).contains($0) || (48...57).contains($0) } ? value : nil
            }
            let hash = signature.cdHash.flatMap { value in
                [40, 64].contains(value.utf8.count) && value.allSatisfy(\.isHexDigit) ? value : nil
            }
            let tool = signature.isValid && signature.isApplePlatformBinary && Self.systemTools.contains(event.actor.executablePath)
                ? ProcessInspector.fastLastPathComponent(event.actor.executablePath) : nil
            let context = Context(
                systemTool: tool, ancestorPIDs: event.actor.ancestry.map(\.pid),
                vault: aliases[event.vaultID] ?? "custom",
                evidence: step.evidenceCategory,
                transfer: event.transferObservation.map(IncidentInvestigation.TransferEvidence.init),
                outcome: event.intervention == .suspended
                    ? InterventionOutcome.stopSent.label(lang) : event.intervention?.label(lang) ?? event.statusLabel(lang),
                pending: event.isProcessCurrentlyHeld ? true : nil,
                suspensionConfirmed: event.suspensionRequested ? event.suspensionConfirmed : nil,
                signatureValid: signature.isValid,
                teamID: signature.hasVerifiedDeveloperTeam ? team : nil, cdHash: hash
            )
            let occurrence = Occurrence(timestamp: event.timestamp, pid: event.actor.pid)
            // Only adjacent events can share context without losing chronological order.
            if let last = timeline.indices.last, timeline[last].context == context {
                timeline[last].events.append(occurrence)
            } else {
                timeline.append(TimelineEntry(context: context, events: [occurrence]))
            }
        }
        let signals = incident.signals.compactMap { signal -> String? in
            switch signal.kind {
            case .correlationBasis, .singleVaultRepeat, .distinctVaults, .evidenceBreakdown: return nil
            default: return signal.kind.rawValue
            }
        }
        let recommendations = investigation.recoverySteps.filter {
            !investigation.resolutionStatus.isResolved || $0.kind == .decidePendingHolds
        }.map { $0.title(lang: lang) }
        let note = [incident.evidenceNote(lang: lang), investigation.exposure.explanation(lang: lang)]
            .filter { !$0.isEmpty }.joined(separator: " ")
        report = Report(
            schemaVersion: 3, generatedAt: generatedAt, severity: incident.severity.detailTitle(lang: lang),
            resolutionStatus: status.rawKind, resolvedAt: status.isResolved ? status.resolvedAt : nil,
            evidenceNote: note, signals: signals.isEmpty ? nil : signals,
            recommendations: recommendations.isEmpty ? nil : recommendations, timeline: timeline
        )
    }

    func json() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(report)
    }

    func text() -> String {
        let iso = ISO8601DateFormatter()
        iso.formatOptions.insert(.withFractionalSeconds)
        var lines = [
            L10n.tr("ThieftBlock — Redacted investigation", "ThieftBlock — Zredagowany raport", lang: lang),
            "\(iso.string(from: report.generatedAt)) · \(report.severity) · \(status.badgeText(lang: lang))",
            report.evidenceNote
        ]
        if let recommendations = report.recommendations {
            lines += ["", L10n.tr("Recommended actions", "Zalecane działania", lang: lang)]
            lines += recommendations.map { "• \($0)" }
        }
        lines += ["", L10n.tr("Timeline", "Oś czasu", lang: lang)]
        for group in report.timeline {
            let entry = group.context
            let tool = entry.systemTool.map { " · \($0)" } ?? ""
            let evidence: String
            switch entry.evidence {
            case .commandIntent: evidence = L10n.tr("Command intent", "Zamiar polecenia", lang: lang)
            case .openObserved: evidence = L10n.tr("Open observed", "Wykryto otwarcie", lang: lang)
            case .socketObserved: evidence = L10n.tr("Socket observed", "Wykryto gniazdo", lang: lang)
            case .otherObservation: evidence = L10n.tr("Observation", "Obserwacja", lang: lang)
            }
            var facts = [entry.vault + tool, evidence]
            if let confirmed = entry.suspensionConfirmed {
                facts.append(confirmed ? L10n.tr("Suspension confirmed", "Potwierdzono wstrzymanie", lang: lang)
                                       : L10n.tr("Suspension unconfirmed", "Nie potwierdzono wstrzymania", lang: lang))
            }
            facts.append(entry.outcome)
            if entry.pending == true { facts.append(L10n.tr("Pending", "Oczekuje", lang: lang)) }
            lines.append(facts.joined(separator: " · "))
            if let transfer = entry.transfer {
                lines.append("  Transfer: \(transfer.summary(lang: lang))")
            }
            if !entry.ancestorPIDs.isEmpty {
                lines.append("  \(L10n.tr("Ancestors", "Przodkowie", lang: lang)): \(entry.ancestorPIDs.map(String.init).joined(separator: " → "))")
            }
            if let team = entry.teamID { lines.append("  Team ID: \(team)") }
            if let hash = entry.cdHash { lines.append("  CDHash: \(hash)") }
            for event in group.events {
                lines.append("  \(iso.string(from: event.timestamp)) · PID \(event.pid)")
            }
        }
        return lines.joined(separator: "\n")
    }
}

actor IncidentInvestigationStore {
    private var cached: IncidentInvestigation?

    func prepare(_ incident: BehavioralIncident) -> IncidentInvestigation {
        if let cached, cached.incident.evidence === incident.evidence { return cached }
        let result = IncidentInvestigation(incident: incident)
        cached = result
        return result
    }

    func export(_ incident: BehavioralIncident, status: IncidentResolutionStatus,
                lang: ResolvedLanguage, json: Bool, destination: URL?) throws -> String? {
        let exporter = IncidentReportExporter(prepare(incident).withStatus(status), lang: lang)
        guard let destination else { return exporter.text() }
        let data = try json ? exporter.json() : Data(exporter.text().utf8)
        try data.write(to: destination, options: .atomic)
        return nil
    }
}
