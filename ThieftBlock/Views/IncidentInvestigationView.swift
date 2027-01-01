import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct IncidentInvestigationView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    let incident: BehavioralIncident
    let status: IncidentResolutionStatus
    let onSelectEvent: (UUID) -> Void
    let onNavigateTab: (ControlCenterTab) -> Void
    let onClose: () -> Void

    @State private var store = IncidentInvestigationStore()
    @State private var prepared: IncidentInvestigation?
    @State private var timelineLimit = 50

    var body: some View {
        let lang = l10n.activeLanguage
        Group {
            if let prepared, prepared.incident.evidence === incident.evidence {
                content(prepared, lang: lang)
            } else {
                ProgressView(L10n.tr("Preparing investigation…", "Przygotowywanie analizy…", lang: lang))
            }
        }
        .frame(minWidth: 820, idealWidth: 880, minHeight: 600, idealHeight: 680)
        .background(TBTheme.canvas)
        .task(id: ObjectIdentifier(incident.evidence)) {
            let model = await store.prepare(incident)
            guard !Task.isCancelled else { return }
            prepared = model
        }
    }

    private func content(_ investigation: IncidentInvestigation, lang: ResolvedLanguage) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            headerBar(status: status, lang: lang)

            Divider().overlay(TBTheme.hairline)

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 18) {
                    if incident.pendingHeldCount > 0 {
                        Button {
                            onSelectEvent(incident.primaryEvent.id)
                        } label: {
                            Label(L10n.tr("Review pending process", "Sprawdź oczekujący proces", lang: lang), systemImage: "pause.circle")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(TBTheme.warning)
                    }
                    if !status.isResolved {
                        exposureAndOutcomesSection(investigation: investigation, lang: lang)
                    }
                    affectedVaultsSection(investigation: investigation, lang: lang)
                    if status.isResolved {
                        DisclosureGroup(L10n.tr("Recovery checklist", "Lista działań naprawczych", lang: lang)) {
                            recoveryStepsSection(investigation: investigation, lang: lang)
                        }
                    } else {
                        recoveryStepsSection(investigation: investigation, lang: lang)
                    }
                    DisclosureGroup(L10n.tr("Supporting timeline (\(incident.events.count))", "Oś czasu (\(incident.events.count))", lang: lang)) {
                        timelineSection(investigation: investigation, lang: lang)
                    }
                    DisclosureGroup(L10n.tr("Ancestry and signatures", "Drzewo procesów i podpisy", lang: lang)) {
                        ancestryAndSignaturesSection(investigation: investigation, lang: lang)
                    }
                    DisclosureGroup(L10n.tr("Technical evidence", "Dowody techniczne", lang: lang)) {
                        if status.isResolved {
                            exposureAndOutcomesSection(investigation: investigation, lang: lang)
                        }
                        ForEach(incident.signals) { signal in
                            Text(signal.detail(lang: lang)).frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            Text(L10n.tr(
                "Resolving records your review only. It does not approve apps, decide pending holds or establish that data is safe.",
                "Rozwiązanie potwierdza tylko przegląd. Nie zatwierdza aplikacji, nie rozstrzyga wstrzymań ani nie gwarantuje bezpieczeństwa danych.",
                lang: lang
            )).font(.caption).foregroundStyle(TBTheme.textSecondary).padding(12)
        }
    }

    // MARK: - Header & Actions

    private func headerBar(
        status: IncidentResolutionStatus,
        lang: ResolvedLanguage
    ) -> some View {
        let spanText = String(format: "%.1fs", incident.durationSeconds)
        let severityTint: Color = {
            switch incident.severity {
            case .high: return TBTheme.critical
            case .elevated: return TBTheme.warning
            case .low: return TBTheme.textSecondary
            }
        }()
        let statusTint: Color = {
            switch status {
            case .resolved: return TBTheme.good
            case .partiallyReviewed: return TBTheme.warning
            case .open: return TBTheme.textMuted
            }
        }()

        return VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    ProtectionStatusBadge(title: incident.severity.badgeText(lang: lang), tint: severityTint)
                    ProtectionStatusBadge(title: status.badgeText(lang: lang), tint: statusTint)
                    if incident.pendingHeldCount > 0 {
                        ProtectionStatusBadge(
                            title: L10n.tr(
                                "Pending (\(incident.pendingHeldCount))",
                                "Oczekujące (\(incident.pendingHeldCount))",
                                lang: lang
                            ),
                            tint: TBTheme.warning
                        )
                    }
                }

                Text(incident.actorTitle(lang: lang))
                    .font(.title3.bold())
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)

                Text(L10n.tr(
                    "\(incident.earliestTimestamp.formatted(date: .abbreviated, time: .standard)) → \(incident.latestTimestamp.formatted(date: .omitted, time: .standard)) (\(spanText)) · Supporting events: \(incident.events.count)",
                    "\(incident.earliestTimestamp.formatted(date: .abbreviated, time: .standard)) → \(incident.latestTimestamp.formatted(date: .omitted, time: .standard)) (\(spanText)) · zdarzenia źródłowe: \(incident.events.count)",
                    lang: lang
                ))
                .font(.caption.monospacedDigit())
                .foregroundStyle(TBTheme.textSecondary)

                if status.isResolved, incident.pendingHeldCount > 0 {
                    Text(L10n.tr(
                        "Investigation resolved · Pending decisions: \(incident.pendingHeldCount)",
                        "Analiza zakończona · Oczekujące decyzje: \(incident.pendingHeldCount)",
                        lang: lang
                    ))
                    .font(.caption)
                    .foregroundStyle(TBTheme.warning)
                }
            }

            HStack(spacing: 8) {
                if status.isResolved {
                    Button {
                        coordinator.reopenIncident(incident)
                    } label: {
                        Label(
                            L10n.tr("Reopen", "Wznów analizę", lang: lang),
                            systemImage: "arrow.uturn.backward.circle"
                        )
                    }
                    .help(L10n.tr(
                        "Mark this incident as unresolved again without changing rules or holds",
                        "Oznacz ten incydent ponownie jako nierozwiązany bez zmiany reguł i wstrzymań",
                        lang: lang
                    ))
                } else {
                    Button {
                        coordinator.markIncidentResolved(incident)
                    } label: {
                        Label(
                            L10n.tr("Mark Resolved", "Oznacz jako rozwiązany", lang: lang),
                            systemImage: "checkmark.circle"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(TBTheme.good)
                    .help(L10n.tr(
                        "Record that you reviewed this incident without approving any app or resolving active holds",
                        "Zapisz zakończenie analizy bez dodawania reguły zezwalającej ani rozstrzygania wstrzymań",
                        lang: lang
                    ))
                }

                Menu {
                    Button {
                        InvestigationExport.json.run(incident, coordinator: coordinator, lang: lang, store: store)
                    } label: {
                        Label(
                            L10n.tr("Export Redacted JSON…", "Eksportuj zredagowany JSON…", lang: lang),
                            systemImage: "curlybraces"
                        )
                    }

                    Button {
                        InvestigationExport.text.run(incident, coordinator: coordinator, lang: lang, store: store)
                    } label: {
                        Label(
                            L10n.tr("Export Redacted Text…", "Eksportuj zredagowany tekst…", lang: lang),
                            systemImage: "doc.plaintext"
                        )
                    }

                    Divider()

                    Button {
                        InvestigationExport.clipboard.run(incident, coordinator: coordinator, lang: lang, store: store)
                    } label: {
                        Label(
                            L10n.tr("Copy Redacted Report", "Kopiuj zredagowany raport", lang: lang),
                            systemImage: "doc.on.doc"
                        )
                    }
                } label: {
                    Label(
                        L10n.tr("Export Report", "Eksportuj raport", lang: lang),
                        systemImage: "square.and.arrow.up"
                    )
                }
                .fixedSize()

                Spacer()
                Button(L10n.tr("Close", "Zamknij", lang: lang)) {
                    onClose()
                }
                .keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
    }

    // MARK: - Exposure & Intervention Results

    private func exposureAndOutcomesSection(
        investigation: IncidentInvestigation,
        lang: ResolvedLanguage
    ) -> some View {
        let exp = investigation.exposure
        let bd = investigation.interventionBreakdown
        let explanation = exp.explanation(lang: lang)

        return VStack(alignment: .leading, spacing: 12) {
            sectionTitle(
                L10n.tr("What was observed", "Co zaobserwowano", lang: lang),
                symbol: "info.circle"
            )

            VStack(alignment: .leading, spacing: 10) {
                Text(incident.evidenceNote(lang: lang))
                    .font(.system(size: 13.5, weight: .bold))
                    .foregroundStyle(TBTheme.textPrimary)

                if !explanation.isEmpty {
                    Text(explanation)
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }

                let metrics = outcomeMetrics(from: bd, lang: lang)
                if !metrics.isEmpty {
                    Divider().overlay(TBTheme.hairline)
                    LazyVGrid(
                        columns: [GridItem(.adaptive(minimum: 165), spacing: 8)],
                        alignment: .leading,
                        spacing: 8
                    ) {
                        ForEach(metrics, id: \.label) { item in
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(item.tint)
                                    .frame(width: 7, height: 7)
                                Text("\(item.count)")
                                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                                    .foregroundStyle(TBTheme.textPrimary)
                                Text(item.label)
                                    .font(.caption)
                                    .foregroundStyle(TBTheme.textSecondary)
                                    .lineLimit(1)
                            }
                            .padding(.horizontal, 9)
                            .padding(.vertical, 5)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                        }
                    }
                }
            }
            .padding(14)
            .tbGlassCard(cornerRadius: 12)
        }
    }

    private func outcomeMetrics(
        from bd: IncidentInvestigation.InterventionBreakdown,
        lang: ResolvedLanguage
    ) -> [(label: String, count: Int, tint: Color)] {
        var items: [(String, Int, Color)] = []
        if bd.openDeniedCount > 0 {
            items.append((L10n.tr("Open denied", "Odmowa otwarcia", lang: lang), bd.openDeniedCount, TBTheme.good))
        }
        if bd.confirmedSuspensionCount > 0 {
            items.append((L10n.tr("Confirmed hold (SSTOP)", "Potwierdzony SSTOP", lang: lang), bd.confirmedSuspensionCount, TBTheme.warning))
        }
        if bd.unconfirmedStopSentCount > 0 {
            items.append((L10n.tr("SIGSTOP unconfirmed", "SIGSTOP niepotw.", lang: lang), bd.unconfirmedStopSentCount, TBTheme.warning))
        }
        if bd.killSentCount > 0 {
            items.append((L10n.tr("SIGKILL sent", "Wysłano SIGKILL", lang: lang), bd.killSentCount, TBTheme.critical))
        }
        if bd.resumeSentCount > 0 {
            items.append((L10n.tr("SIGCONT sent", "Wysłano SIGCONT", lang: lang), bd.resumeSentCount, TBTheme.accent))
        }
        if bd.exitedOrRecycledCount > 0 {
            items.append((L10n.tr("Process gone / reused", "Brak procesu / PID", lang: lang), bd.exitedOrRecycledCount, TBTheme.textMuted))
        }
        if bd.failedCount > 0 {
            items.append((L10n.tr("Action failed", "Błąd działania", lang: lang), bd.failedCount, TBTheme.critical))
        }
        if bd.previousSessionHoldCount > 0 {
            items.append((L10n.tr("Previous session hold", "Poprzednia sesja", lang: lang), bd.previousSessionHoldCount, TBTheme.textMuted))
        }
        if bd.observedWithoutSignalCount > 0 {
            items.append((L10n.tr("Observed / Alert only", "Obserwacja / Alert", lang: lang), bd.observedWithoutSignalCount, TBTheme.textSecondary))
        }
        return items
    }

    // MARK: - Context-Specific Recovery Steps

    private func recoveryStepsSection(
        investigation: IncidentInvestigation,
        lang: ResolvedLanguage
    ) -> some View {
        let checks = coordinator.checkedRecoverySteps(for: incident)
        let steps = investigation.recoverySteps.filter { $0.kind != .decidePendingHolds }
        let progress = "\(steps.filter { checks.contains($0.id) }.count)/\(steps.count)"
        return VStack(alignment: .leading, spacing: 10) {
            sectionTitle(
                L10n.tr("Recommended Recovery Steps", "Zalecane kroki naprawcze", lang: lang) + " · " + progress,
                symbol: "wrench.and.screwdriver.fill"
            )

            VStack(spacing: 8) {
                ForEach(steps) { step in
                    HStack(alignment: .top, spacing: 12) {
                        Toggle(step.title(lang: lang), isOn: Binding(
                            get: { checks.contains(step.id) },
                            set: { coordinator.setRecoveryCheck(step.id, completed: $0, for: incident) }
                        )).toggleStyle(.checkbox).labelsHidden()

                        VStack(alignment: .leading, spacing: 3) {
                            Text(step.title(lang: lang))
                                .font(.system(size: 12.5, weight: .bold))
                                .foregroundStyle(TBTheme.textPrimary)
                            Text(step.detail(lang: lang))
                                .font(.callout)
                                .foregroundStyle(TBTheme.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)
                                .textSelection(.enabled)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        if let tab = step.destinationTab, let label = step.actionButtonLabel(lang: lang) {
                            Button(label) {
                                onNavigateTab(tab)
                            }
                            .controlSize(.small)
                            .fixedSize()
                        }
                    }
                    .padding(12)
                    .tbGlassCard(cornerRadius: 10)
                }
            }
        }
    }

    // MARK: - Affected Vaults

    private func affectedVaultsSection(
        investigation: IncidentInvestigation,
        lang: ResolvedLanguage
    ) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            sectionTitle(
                L10n.tr(
                    "Affected Vaults (\(investigation.affectedVaults.count))",
                    "Dotknięte sejfy (\(investigation.affectedVaults.count))",
                    lang: lang
                ),
                symbol: "lock.square.stack"
            )

            VStack(spacing: 8) {
                ForEach(investigation.affectedVaults) { vault in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Image(systemName: vault.vaultCategory.symbolName)
                                .foregroundStyle(vault.isDecoy ? TBTheme.critical : TBTheme.textSecondary)
                            Text(vault.localizedName(lang: lang))
                                .font(.system(size: 12.5, weight: .bold))
                                .foregroundStyle(TBTheme.textPrimary)
                            Text(vault.vaultCategory.localizedTitle(lang: lang))
                                .font(.caption)
                                .foregroundStyle(TBTheme.textMuted)
                            Spacer()
                            Text(vault.exposureStatusText(lang: lang))
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(vault.activeHoldCount > 0 ? TBTheme.warning : TBTheme.textSecondary)
                        }

                        DisclosureGroup(L10n.tr("Paths", "Ścieżki", lang: lang) + " (\(vault.touchedPaths.count))") {
                            LazyVStack(alignment: .leading) {
                                ForEach(vault.touchedPaths, id: \.self) { path in
                                    HStack {
                                        if let assessment = vault.pathAssessments[path] {
                                            Text(assessment.label(lang))
                                                .foregroundStyle(TBTheme.textSecondary)
                                        }
                                        Text(path)
                                            .font(.system(size: 11, design: .monospaced))
                                            .foregroundStyle(TBTheme.textSecondary)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                            .textSelection(.enabled)
                                    }.font(.caption)
                                }
                            }
                        }
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .tbGlassCard(cornerRadius: 10)
                }
            }
        }
    }

    // MARK: - Ancestry & Signatures

    private func ancestryAndSignaturesSection(
        investigation: IncidentInvestigation,
        lang: ResolvedLanguage
    ) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            sectionTitle(
                L10n.tr("Process Ancestry & Code Signatures", "Drzewo procesów i podpisy kodu", lang: lang),
                symbol: "point.3.connected.trianglepath.dotted"
            )

            VStack(alignment: .leading, spacing: 10) {
                LazyVStack(alignment: .leading, spacing: 6) {
                    Text(L10n.tr("PROCESS LINEAGE", "DRZEWO WYWOŁAŃ", lang: lang))
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                    ForEach(investigation.ancestryChains) { chain in
                        Text(chain.displayChain)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(TBTheme.textPrimary)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                    }
                }

                Divider().overlay(TBTheme.hairline)

                LazyVStack(alignment: .leading, spacing: 8) {
                    Text(L10n.tr("OBSERVED EXECUTABLES & SIGNATURES", "PLIKI WYKONYWALNE I PODPISY", lang: lang))
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)

                    ForEach(investigation.signatures) { sig in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(L10n.sanitizeDisplayText(sig.processName))
                                    .font(.system(size: 12, weight: .bold))
                                    .foregroundStyle(TBTheme.textPrimary)
                                Text("PID: \(sig.pids.map(String.init).joined(separator: ", "))")
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(TBTheme.textMuted)
                                Spacer()
                                Text(sig.codeSignature.localizedStatusBadge(lang: lang))
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(sig.codeSignature.isSigned && sig.codeSignature.isValid ? TBTheme.good : TBTheme.warning)
                            }
                            Text(L10n.sanitizeDisplayText(sig.executablePath))
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(2)
                                .truncationMode(.middle)
                                .textSelection(.enabled)

                            let meta = signatureMetadataLine(for: sig, lang: lang)
                            if !meta.isEmpty {
                                Text(meta)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(TBTheme.textMuted)
                                    .textSelection(.enabled)
                            }
                            if !sig.suspiciousFlags.isEmpty {
                                Text(L10n.tr(
                                    "Flags: \(sig.suspiciousFlags.joined(separator: ", "))",
                                    "Flagi: \(sig.suspiciousFlags.joined(separator: ", "))",
                                    lang: lang
                                ))
                                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                .foregroundStyle(TBTheme.critical)
                            }
                        }
                        .padding(9)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.07), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
            .padding(14)
            .tbGlassCard(cornerRadius: 12)
        }
    }

    private func signatureMetadataLine(
        for sig: IncidentInvestigation.SignatureSummaryRecord,
        lang: ResolvedLanguage
    ) -> String {
        var parts: [String] = []
        if let bundle = sig.codeSignature.bundleID, !bundle.isEmpty {
            parts.append("Bundle: \(bundle)")
        }
        if let team = sig.codeSignature.teamID, !team.isEmpty {
            parts.append("Team: \(team)")
        }
        if let auth = sig.codeSignature.signingAuthority, !auth.isEmpty {
            parts.append(auth)
        }
        if let cdHash = sig.codeSignature.cdHash, !cdHash.isEmpty {
            parts.append("ID: \(cdHash.prefix(24))")
        }
        if let mgr = sig.supplyChainManager, !mgr.isEmpty {
            parts.append(L10n.tr("Package manager: \(mgr)", "Menedżer pakietów: \(mgr)", lang: lang))
        }
        return parts.joined(separator: " · ")
    }

    // MARK: - Supporting Event Timeline

    private func timelineSection(
        investigation: IncidentInvestigation,
        lang: ResolvedLanguage
    ) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            sectionTitle(
                L10n.tr(
                    "Supporting Event Timeline (\(investigation.timelineSteps.count), oldest first)",
                    "Oś czasu zdarzeń źródłowych (\(investigation.timelineSteps.count), od najstarszego)",
                    lang: lang
                ),
                symbol: "clock.arrow.circlepath"
            )

            LazyVStack(spacing: 8) {
                ForEach(investigation.timelineSteps.prefix(timelineLimit)) { step in
                    let ev = step.event
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Text("#\(step.stepNumber)")
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .foregroundStyle(TBTheme.accent)
                            Text(step.offsetLabel())
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .foregroundStyle(TBTheme.textMuted)
                            Text(ev.timestamp.formatted(date: .numeric, time: .standard))
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                            Text("· \(ev.backgroundServiceName(lang) ?? ev.actor.effectiveDisplayName) (PID \(ev.actor.pid))")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(TBTheme.textPrimary)
                                .lineLimit(1)
                            Spacer()
                            VerdictChip(verdict: ev.verdict, intervention: ev.intervention)
                            Button(L10n.tr("Show in Activity", "Pokaż w Aktywności", lang: lang)) {
                                onSelectEvent(ev.id)
                            }
                            .controlSize(.mini)
                        }

                        Text("\(ev.localizedTargetSummary(lang: lang)) — \(L10n.sanitizeDisplayText(ev.touchedPath))")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(2)
                            .truncationMode(.middle)
                            .textSelection(.enabled)

                        Text("\(ev.evidenceLabel(lang)) · \(step.outcomeExplanation(lang: lang))")
                            .font(.caption)
                            .foregroundStyle(ev.isProcessCurrentlyHeld ? TBTheme.warning : TBTheme.textSecondary)

                        if let transfer = ev.transferObservation {
                            Label(transfer.destinationPath, systemImage: transfer.destinationKind.symbolName)
                                .font(.callout.monospaced())
                                .textSelection(.enabled)
                            Text(IncidentInvestigation.TransferEvidence(transfer).summary(lang: lang))
                                .font(.callout)
                                .foregroundStyle(TBTheme.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .tbGlassCard(
                        cornerRadius: 10,
                        borderTint: ev.isProcessCurrentlyHeld ? TBTheme.warning.opacity(0.5) : TBTheme.glassBorder
                    )
                }
                if timelineLimit < investigation.timelineSteps.count {
                    Button(L10n.tr("Show more events", "Pokaż więcej zdarzeń", lang: lang)) { timelineLimit += 50 }
                }
            }
        }
    }

    private func sectionTitle(_ title: String, symbol: String) -> some View {
        Label(title, systemImage: symbol)
            .font(.system(size: 13.5, weight: .bold))
            .foregroundStyle(TBTheme.textPrimary)
    }

}

enum InvestigationExport {
    case json, text, clipboard

    @MainActor
    func run(_ incident: BehavioralIncident, coordinator: ProtectionCoordinator, lang: ResolvedLanguage,
             store: IncidentInvestigationStore = IncidentInvestigationStore()) {
        var destination: URL?
        if self != .clipboard {
            let panel = NSSavePanel()
            panel.allowedContentTypes = self == .json ? [.json] : [.plainText]
            panel.nameFieldStringValue = "thieftblock-incident-report." + (self == .json ? "json" : "txt")
            guard panel.runModal() == .OK, let url = panel.url else { return }
            destination = url
        }
        Task {
            let alert = NSAlert()
            do {
                guard coordinator.retains(incident) else {
                    alert.messageText = L10n.tr("Activity expired. Reopen the investigation.", "Zdarzenia wygasły. Otwórz analizę ponownie.", lang: lang)
                    alert.runModal()
                    return
                }
                let status = incident.resolutionStatus(in: coordinator.resolvedIncidentEvents)
                if let text = try await store.export(incident, status: status, lang: lang, json: self == .json, destination: destination) {
                    NSPasteboard.general.clearContents()
                    alert.messageText = NSPasteboard.general.setString(text, forType: .string)
                        ? L10n.tr("Redacted report copied", "Skopiowano zredagowany raport", lang: lang)
                        : L10n.tr("Could not copy report", "Nie udało się skopiować raportu", lang: lang)
                } else {
                    alert.messageText = L10n.tr("Redacted report saved", "Zapisano zredagowany raport", lang: lang)
                    alert.informativeText = destination?.path ?? ""
                }
            } catch {
                alert.alertStyle = .warning
                alert.messageText = L10n.tr("Could not export report", "Nie udało się wyeksportować raportu", lang: lang)
                alert.informativeText = error.localizedDescription
            }
            alert.runModal()
        }
    }
}
