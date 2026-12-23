import Foundation

// Both formats consume this projection. Never encode an AccessEvent or a local display string.
struct IncidentReportExporter {
    struct TimelineEntry: Codable {
        let timestamp: Date
        let pid: Int32
        let systemTool: String?
        let ancestorPIDs: [Int32]
        let vault: String
        let category: VaultCategory
        let evidence: IncidentInvestigation.TimelineStep.EvidenceCategory
        let outcome: String
        let pending: Bool
        let suspensionConfirmed: Bool
        let unresolved: Bool
        let signatureValid: Bool
        let teamID: String?
        let cdHash: String?
    }

    struct Report: Codable {
        let schemaVersion: Int
        let generatedAt: Date
        let severity: String
        let resolutionStatus: String
        let resolutionLabel: String
        let resolvedAt: Date?
        let exposedVaultIDs: [String]
        let exposure: String
        let explanation: String
        let signals: [String]
        let outcomes: IncidentInvestigation.InterventionBreakdown
        let recommendations: [String]
        let timeline: [TimelineEntry]
    }

    private static let builtIns = Set(VaultCatalog.defaultVaults().map(\.id))
    private static let systemTools: Set<String> = [
        "/bin/cat", "/bin/sh", "/bin/bash", "/bin/zsh", "/bin/cp", "/usr/bin/security",
        "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/curl", "/usr/bin/rsync", "/usr/bin/tar", "/usr/bin/zip"
    ]
    let report: Report
    let lang: ResolvedLanguage

    init(_ investigation: IncidentInvestigation, lang: ResolvedLanguage, generatedAt: Date = Date()) {
        self.lang = lang
        let incident = investigation.incident
        var aliases: [String: String] = [:]
        for (i, vault) in investigation.affectedVaults.enumerated() {
            aliases[vault.id] = Self.builtIns.contains(vault.id) ? vault.id : "custom-\(i + 1)"
        }
        let timeline = investigation.timelineSteps.map { step in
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
            return TimelineEntry(
                timestamp: event.timestamp, pid: event.actor.pid, systemTool: tool, ancestorPIDs: event.actor.ancestry.map(\.pid),
                vault: aliases[event.vaultID] ?? "custom", category: event.vaultCategory,
                evidence: step.evidenceCategory, outcome: step.outcomeExplanation(lang: lang),
                pending: event.isProcessCurrentlyHeld, suspensionConfirmed: event.suspensionConfirmed,
                unresolved: step.hasUnresolvedReadExposure, signatureValid: signature.isValid,
                teamID: signature.hasVerifiedDeveloperTeam ? team : nil, cdHash: hash
            )
        }
        report = Report(
            schemaVersion: 2, generatedAt: generatedAt, severity: incident.severity.detailTitle(lang: lang),
            resolutionStatus: investigation.resolutionStatus.rawKind, resolutionLabel: investigation.resolutionStatus.badgeText(lang: lang),
            resolvedAt: investigation.resolutionStatus.isResolved ? investigation.resolutionStatus.resolvedAt : nil,
            exposedVaultIDs: investigation.exposure.exposedVaultIDs.compactMap { aliases[$0] },
            exposure: investigation.exposure.headline(lang: lang), explanation: investigation.exposure.explanation(lang: lang),
            signals: incident.signals.map { $0.kind.rawValue }, outcomes: investigation.interventionBreakdown,
            recommendations: investigation.recoverySteps.map { $0.title(lang: lang) }, timeline: timeline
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
            "\(iso.string(from: report.generatedAt)) · \(report.severity) · \(report.resolutionLabel)",
            report.exposure, report.explanation, report.exposedVaultIDs.joined(separator: ", "),
            "", L10n.tr("Recommended actions", "Zalecane działania", lang: lang)
        ]
        lines += report.recommendations.map { "• \($0)" }
        lines += ["", L10n.tr("Timeline", "Oś czasu", lang: lang)]
        for entry in report.timeline {
            let chain = (entry.ancestorPIDs + [entry.pid]).map(String.init).joined(separator: " → ")
            let tool = entry.systemTool.map { " (\($0))" } ?? ""
            let evidence: String
            switch entry.evidence {
            case .commandIntent: evidence = L10n.tr("Command intent", "Zamiar polecenia", lang: lang)
            case .openObserved: evidence = L10n.tr("Open observed", "Wykryto otwarcie", lang: lang)
            case .socketObserved: evidence = L10n.tr("Socket observed", "Wykryto gniazdo", lang: lang)
            case .otherObservation: evidence = L10n.tr("Observation", "Obserwacja", lang: lang)
            }
            lines.append("\(iso.string(from: entry.timestamp)) · PID \(chain)\(tool) · \(entry.vault) · \(evidence) · \(entry.outcome)")
            if let team = entry.teamID { lines.append("  Team ID: \(team)") }
            if let hash = entry.cdHash { lines.append("  CDHash: \(hash)") }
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
