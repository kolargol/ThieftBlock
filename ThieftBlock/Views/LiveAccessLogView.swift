import AppKit
import SwiftUI
import UniformTypeIdentifiers

public enum LogFilterKind: String, CaseIterable, Identifiable {
    case all = "All Activity"
    case threats = "Alerts"
    case allowed = "Allowed"
    case browsers = "Browsers"
    case passwordManagers = "Vaults & Keychain"
    case shellSecrets = "Shell Secrets"

    public var id: String { rawValue }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .all: return "Wszystko"
        case .threats: return "Alerty"
        case .allowed: return "Dozwolone"
        case .browsers: return "Przeglądarki"
        case .passwordManagers: return "Sejfy i Pęk"
        case .shellSecrets: return "Klucze powłoki"
        }
    }
}

enum AccessLogFeedRow: Identifiable {
    enum ID: Hashable {
        case event(UUID)
        case folder(String)
        case incident(String)
        case marker(UUID)
    }

    case event(AccessEvent)
    case folder(AllowedAccessGroup, isExpanded: Bool)
    case child(AccessEvent, isLast: Bool)
    case incident(BehavioralIncident, isExpanded: Bool)
    case incidentChild(AccessEvent, isLast: Bool)
    case marker(ActivityMarker)

    var id: ID {
        switch self {
        case .event(let event), .child(let event, _), .incidentChild(let event, _): .event(event.id)
        case .folder(let group, _): .folder(group.id)
        case .incident(let incident, _): .incident(incident.id)
        case .marker(let marker): .marker(marker.id)
        }
    }

    var endsItem: Bool {
        switch self {
        case .event, .marker: true
        case .folder(_, let isExpanded), .incident(_, let isExpanded): !isExpanded
        case .child(_, let isLast), .incidentChild(_, let isLast): isLast
        }
    }

    static func rows(
        for items: [AccessLogDisplayItem],
        expandedFolderIDs: Set<String>,
        expandedIncidentIDs: Set<String> = []
    ) -> [Self] {
        var rows: [Self] = []
        rows.reserveCapacity(items.count)
        for item in items {
            switch item {
            case .single(let event):
                rows.append(.event(event))
            case .marker(let marker):
                rows.append(.marker(marker))
            case .allowedFolder(let group):
                let isExpanded = expandedFolderIDs.contains(group.id)
                rows.append(.folder(group, isExpanded: isExpanded))
                if isExpanded {
                    for (index, event) in group.events.enumerated() {
                        rows.append(.child(event, isLast: index == group.events.count - 1))
                    }
                }
            case .incident(let incident):
                let isExpanded = expandedIncidentIDs.contains(incident.id)
                rows.append(.incident(incident, isExpanded: isExpanded))
                if isExpanded {
                    for (index, event) in incident.events.enumerated() {
                        rows.append(.incidentChild(event, isLast: index == incident.events.count - 1))
                    }
                }
            }
        }
        return rows
    }
}

struct ActivityLogPurgeButton: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    let lang: ResolvedLanguage
    var onPurge: () -> Void = {}
    @State private var confirmsPurge = false

    var body: some View {
        let title = L10n.tr("Purge Activity Log", "Wyczyść dziennik aktywności", lang: lang)
        Button(role: .destructive) {
            confirmsPurge = true
        } label: {
            Label(title, systemImage: "trash")
        }
        .disabled(coordinator.accessLog.isEmpty && coordinator.activityMarkers.isEmpty
                  && coordinator.activityHistoryError == nil)
        .alert(title, isPresented: $confirmsPurge) {
            Button(L10n.tr("Purge", "Wyczyść", lang: lang), role: .destructive) {
                coordinator.purgeActivityLog()
                onPurge()
            }
            Button(L10n.tr("Cancel", "Anuluj", lang: lang), role: .cancel) {}
        } message: {
            Text(L10n.tr(
                "Permanently delete recorded events and app markers? Pending decisions will stay available.",
                "Trwale usunąć zapisane zdarzenia i znaczniki aplikacji? Oczekujące decyzje pozostaną dostępne.",
                lang: lang
            ))
        }
    }
}

public struct LiveAccessLogView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @State private var searchQuery = ""
    @State private var filter: LogFilterKind = .all
    @State private var selectedEventID: UUID?
    @State private var expandedFolderIDs: Set<String> = []
    @State private var expandedIncidentIDs: Set<String> = []
    @State private var groupAllowedFolders = true
    @State private var correlateIncidents = true
    @State private var copiedFeedbackLabel: String?

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    private var filteredEvents: [AccessEvent] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if filter == .all && q.isEmpty { return coordinator.accessLog }
        let lang = l10n.activeLanguage
        return coordinator.accessLog.filter { entry in
            let matchesFilter: Bool
            switch filter {
            case .all:
                matchesFilter = true
            case .threats:
                matchesFilter = entry.wasAlerted
            case .allowed:
                matchesFilter = (entry.verdict == .allowed)
            case .browsers:
                matchesFilter = (entry.vaultCategory == .browser)
            case .passwordManagers:
                matchesFilter = (entry.vaultCategory == .passwordManager)
            case .shellSecrets:
                matchesFilter = (entry.vaultCategory == .shellCredential)
            }
            guard matchesFilter else { return false }

            guard !q.isEmpty else { return true }
            return entry.actor.processName.lowercased().contains(q)
                || entry.backgroundServiceName(lang)?.lowercased().contains(q) == true
                || entry.actor.displayChain.lowercased().contains(q)
                || entry.vaultName.lowercased().contains(q)
                || entry.localizedVaultDisplayName(lang: lang).lowercased().contains(q)
                || entry.touchedPath.lowercased().contains(q)
                || entry.verdict.rawValue.lowercased().contains(q)
                || entry.statusLabel(lang).lowercased().contains(q)
                || entry.evidenceLabel(lang).lowercased().contains(q)
                || "\(entry.actor.pid)".contains(q)
                || entry.actor.ancestry.contains(where: {
                    "\($0.pid)".contains(q) || ($0.scriptPath?.lowercased().contains(q) == true)
                })
        }
    }

    private var filteredMarkers: [ActivityMarker] {
        guard filter == .all else { return [] }
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return coordinator.activityMarkers }
        let lang = l10n.activeLanguage
        return coordinator.activityMarkers.filter {
            $0.title(lang: lang).localizedCaseInsensitiveContains(query)
                || $0.modeDescription(lang: lang).localizedCaseInsensitiveContains(query)
        }
    }

    private func displayItems(for events: [AccessEvent], markers: [ActivityMarker]) -> [AccessLogDisplayItem] {
        AccessLogGrouping.timeline(
            events: events,
            markers: markers,
            groupByApp: groupAllowedFolders,
            correlateIncidents: correlateIncidents
        )
    }

    private func containingIncident(for eventID: UUID, in items: [AccessLogDisplayItem]) -> BehavioralIncident? {
        for item in items {
            if case .incident(let incident) = item,
               incident.events.contains(where: { $0.id == eventID }) {
                return incident
            }
        }
        return nil
    }

    private func selectedEvent(in filteredEvents: [AccessEvent]) -> AccessEvent? {
        if let focused = coordinator.focusedEventID,
           let match = coordinator.accessLog.first(where: { $0.id == focused }) {
            return match
        }
        if let id = selectedEventID, let match = filteredEvents.first(where: { $0.id == id }) {
            return match
        }
        if let pending = filteredEvents.first(where: \.isProcessCurrentlyHeld) {
            return pending
        }
        // Prefer highlighting an active threat by default when one exists so important alerts stand out
        if let firstThreat = filteredEvents.first(where: { $0.verdict.isThreat }) {
            return firstThreat
        }
        return filteredEvents.first
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        let count = coordinator.alertsTodayCount
        let subtitleText = L10n.tr("Alerts logged today: \(count)", "Dzisiejsze alerty w dzienniku: \(count)", lang: lang)
        let events = filteredEvents
        let items = displayItems(for: events, markers: filteredMarkers)
        let rows = AccessLogFeedRow.rows(
            for: items,
            expandedFolderIDs: expandedFolderIDs,
            expandedIncidentIDs: expandedIncidentIDs
        )
        let inspected = selectedEvent(in: events)
        let inspectedIncident = inspected.flatMap { containingIncident(for: $0.id, in: items) }

        return VStack(alignment: .leading, spacing: 16) {
            if let error = coordinator.activityHistoryError {
                Label(error, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(TBTheme.critical)
            }

            HStack(alignment: .center, spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(ControlCenterTab.accessLog.localizedTitle(lang: lang))
                        .font(.title.bold())
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text(subtitleText)
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.88)
                    Text(L10n.tr("Stored events: \(coordinator.accessLog.count)",
                                 "Zapisane zdarzenia: \(coordinator.accessLog.count)", lang: lang))
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                }

                Spacer(minLength: 8)

                if !coordinator.pendingHeldEvents.isEmpty {
                    PendingDecisionMenu(events: coordinator.pendingHeldEvents, lang: lang) { event in
                        filter = .all
                        searchQuery = ""
                        coordinator.focusEventInAccessLog(event.id)
                    }
                }

                // Search Box
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 12))
                        .foregroundStyle(TBTheme.textMuted)
                    TextField(
                        L10n.tr("Search activity", "Szukaj w aktywności", lang: lang),
                        text: $searchQuery
                    )
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(TBTheme.textPrimary)
                    if !searchQuery.isEmpty {
                        Button {
                            searchQuery = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(TBTheme.textMuted)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 11)
                .frame(width: 285, height: 34)
                .background(TBTheme.panel, in: RoundedRectangle(cornerRadius: 9))
                .overlay(
                    RoundedRectangle(cornerRadius: 9)
                        .strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                )
            }

            HStack(spacing: 8) {
                Picker(L10n.tr("Filter", "Filtr", lang: lang), selection: $filter) {
                    ForEach(LogFilterKind.allCases) { kind in
                        Text(kind.localizedTitle(lang: lang)).tag(kind)
                    }
                }
                .fixedSize()

                Spacer(minLength: 6)

                HStack(spacing: 6) {
                    Toggle(isOn: $correlateIncidents) {
                        Label(
                            L10n.tr("Incidents", "Incydenty", lang: lang),
                            systemImage: "point.3.connected.trianglepath.dotted"
                        )
                    }
                    .toggleStyle(.button)
                    .onChange(of: correlateIncidents) { _, enabled in
                        if !enabled { expandedIncidentIDs.removeAll() }
                    }
                    .help(
                        L10n.tr(
                            "Group related security observations by verified process identity, birth time, and ancestry",
                            "Grupuj powiązane obserwacje według zweryfikowanej tożsamości procesu, czasu startu i drzewa procesów",
                            lang: lang
                        )
                    )

                    Toggle(isOn: $groupAllowedFolders) {
                        Label(L10n.tr("Group by app", "Grupuj według aplikacji", lang: lang), systemImage: "folder")
                    }
                    .toggleStyle(.button)
                    .onChange(of: groupAllowedFolders) { _, enabled in
                        if !enabled { expandedFolderIDs.removeAll() }
                    }
                    .help(
                        L10n.tr(
                            "Group repetitive allowed application accesses into collapsible folder rows",
                            "Grupuj powtarzające się dozwolone odczyty aplikacji w zwijane wiersze folderów",
                            lang: lang
                        )
                    )

                    if (!expandedFolderIDs.isEmpty && groupAllowedFolders)
                        || (!expandedIncidentIDs.isEmpty && correlateIncidents) {
                        Button(L10n.tr("Collapse All", "Zwiń", lang: lang)) {
                            expandedFolderIDs.removeAll()
                            expandedIncidentIDs.removeAll()
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11, design: .monospaced))
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .foregroundStyle(TBTheme.accent)
                    }

                    Button {
                        exportJSON()
                    } label: {
                        Label(L10n.tr("Export JSON", "Eksport JSON", lang: lang), systemImage: "square.and.arrow.up")
                    }
                    .disabled(coordinator.accessLog.isEmpty)

                    ActivityLogPurgeButton(coordinator: coordinator, lang: lang) {
                        expandedFolderIDs.removeAll()
                        expandedIncidentIDs.removeAll()
                    }
                }
                .fixedSize(horizontal: true, vertical: false)
            }

            // Split Main Feed + Forensic Detail Drawer
            HStack(spacing: 14) {
                // Left: Live Feed Panel (.aw-panel--log)
                ScrollViewReader { scrollProxy in
                    Group {
                        if rows.isEmpty {
                            emptyFeedPlaceholder
                        } else {
                            ScrollView {
                                LazyVStack(spacing: 0) {
                                    ForEach(rows) { row in
                                        VStack(spacing: 0) {
                                            feedRow(row, selectedID: inspected?.id)
                                            if row.endsItem && row.id != rows.last?.id {
                                                Divider().overlay(TBTheme.hairline)
                                            }
                                        }
                                    }
                                }
                                .padding(.vertical, 6)
                            }
                        }
                    }
                    .onChange(of: coordinator.focusedEventID, initial: true) { _, targetID in
                        if let targetID {
                            applyFocusAndScroll(to: targetID, filteredEvents: events, items: items, proxy: scrollProxy)
                        }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .tbGlassCard(cornerRadius: 14)

                // Right: Forensic Event Inspector
                if let inspected {
                    forensicInspector(for: inspected, incident: inspectedIncident)
                        .id("\(inspected.id.uuidString)-\(inspectedIncident?.id ?? "single")")
                        .frame(width: 340)
                        .frame(maxHeight: .infinity)
                        .tbGlassCard(cornerRadius: 14)
                }
            }
        }
        .padding(24)
    }

    private func applyFocusAndScroll(to targetID: UUID, filteredEvents: [AccessEvent],
                                     items: [AccessLogDisplayItem], proxy: ScrollViewProxy) {
        guard coordinator.accessLog.contains(where: { $0.id == targetID }) else { return }

        let isFilteredOut = !filteredEvents.contains(where: { $0.id == targetID })
        if isFilteredOut {
            filter = .all
            searchQuery = ""
        }

        // If the event sits inside a grouped allowed folder or correlated incident, expand it so the exact row is visible
        if groupAllowedFolders || correlateIncidents {
            let currentGroups = isFilteredOut
                ? displayItems(for: coordinator.accessLog, markers: coordinator.activityMarkers) : items
            for item in currentGroups {
                switch item {
                case .allowedFolder(let folder) where groupAllowedFolders && folder.events.contains(where: { $0.id == targetID }):
                    expandedFolderIDs.insert(folder.id)
                case .incident(let incident) where correlateIncidents && incident.events.contains(where: { $0.id == targetID }):
                    expandedIncidentIDs.insert(incident.id)
                default:
                    continue
                }
                break
            }
        }

        selectedEventID = targetID
        coordinator.focusedEventID = nil
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
            proxy.scrollTo(AccessLogFeedRow.ID.event(targetID), anchor: .center)
        }
    }

    @ViewBuilder
    private func feedRow(_ row: AccessLogFeedRow, selectedID: UUID?) -> some View {
        switch row {
        case .marker(let marker):
            markerRow(marker)
        case .folder(let group, let isExpanded):
            folderGroupView(group, isExpanded: isExpanded, selectedID: selectedID)
        case .incident(let incident, let isExpanded):
            incidentGroupView(incident, isExpanded: isExpanded, selectedID: selectedID)
        case .event(let event):
            eventRow(event, isSelected: selectedID == event.id,
                     background: event.verdict.isThreat ? TBTheme.critical.opacity(0.05) : .clear) {
                logRow(event)
            }
        case .child(let event, let isLast):
            eventRow(event, isSelected: selectedID == event.id, background: Color.secondary.opacity(0.05)) {
                folderChildRow(event, isLast: isLast)
            }
        case .incidentChild(let event, let isLast):
            eventRow(
                event,
                isSelected: selectedID == event.id,
                background: event.isProcessCurrentlyHeld
                    ? TBTheme.warning.opacity(0.08)
                    : Color.secondary.opacity(0.05)
            ) {
                incidentChildRow(event, isLast: isLast)
            }
        }
    }

    private func markerRow(_ marker: ActivityMarker) -> some View {
        let lang = l10n.activeLanguage
        let isModeChange = marker.kind == .modeChanged
        let tint = Color(nsColor: isModeChange ? .systemTeal : .systemIndigo)
        return HStack(spacing: 12) {
            Text(marker.timestamp.formatted(date: .abbreviated, time: .standard))
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
            Label {
                Text(marker.title(lang: lang))
                    .foregroundStyle(TBTheme.textPrimary)
            } icon: {
                Image(systemName: isModeChange ? "shield.lefthalf.filled" : "arrow.clockwise.circle.fill")
                    .foregroundStyle(tint)
            }
            .font(.system(size: 12, weight: .bold))
            Text(marker.modeDescription(lang: lang))
                .font(.system(size: 11.5))
                .foregroundStyle(TBTheme.textSecondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(tint.opacity(0.13))
        .overlay(alignment: .leading) {
            Rectangle().fill(tint).frame(width: 3)
        }
        .accessibilityElement(children: .combine)
    }

    private func eventRow<Content: View>(_ event: AccessEvent, isSelected: Bool, background: Color,
                                         @ViewBuilder content: () -> Content) -> some View {
        content()
            .background(isSelected ? TBTheme.accent.opacity(0.16) : background)
            .overlay(alignment: .leading) {
                if isSelected {
                    Rectangle().fill(TBTheme.accent).frame(width: 3)
                }
            }
            .contentShape(Rectangle())
            .onTapGesture {
                selectedEventID = event.id
                if event.wasAlerted { coordinator.markVaultAlertViewed(event.id) }
                coordinator.focusedEventID = nil
            }
            .contextMenu {
                eventContextMenu(for: event)
            }
    }

    // MARK: - Clipboard Copy Helpers

    private func copyToPasteboard(_ text: String, feedback: String = "Copied") {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)

        withAnimation(.snappy(duration: 0.16)) {
            copiedFeedbackLabel = feedback
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.6) {
            if copiedFeedbackLabel == feedback {
                withAnimation(.snappy(duration: 0.16)) {
                    copiedFeedbackLabel = nil
                }
            }
        }
    }

    @ViewBuilder
    private func eventContextMenu(for event: AccessEvent) -> some View {
        let lang = l10n.activeLanguage
        Button {
            copyToPasteboard(event.formattedForensicReport(lang: lang), feedback: L10n.tr("Copied Report", "Skopiowano raport", lang: lang))
        } label: {
            Label(L10n.tr("Copy Forensic Summary", "Kopiuj raport analizy", lang: lang), systemImage: "doc.on.doc")
        }

        Button {
            copyToPasteboard(event.touchedPath, feedback: L10n.tr("Copied Path", "Skopiowano ścieżkę", lang: lang))
        } label: {
            Label(L10n.tr("Copy Touched Path", "Kopiuj ścieżkę zasobu", lang: lang), systemImage: "folder")
        }

        if !event.actor.arguments.isEmpty {
            Button {
                copyToPasteboard(event.redactedCommandLine, feedback: L10n.tr("Copied Command", "Skopiowano polecenie", lang: lang))
            } label: {
                Label(L10n.tr("Copy Command Line", "Kopiuj wiersz poleceń", lang: lang), systemImage: "terminal")
            }
        }

        if let json = event.singleEventJSONString() {
            Divider()
            Button {
                copyToPasteboard(json, feedback: L10n.tr("Copied JSON", "Skopiowano JSON", lang: lang))
            } label: {
                Label(L10n.tr("Copy Event JSON", "Kopiuj JSON zdarzenia", lang: lang), systemImage: "curlybraces")
            }
        }
    }

    // MARK: - Collapsible Correlated Behavioral Incident Rows

    private func incidentTint(for severity: IncidentSeverity, pendingHeldCount: Int) -> Color {
        if pendingHeldCount > 0 { return TBTheme.warning }
        switch severity {
        case .high: return TBTheme.critical
        case .elevated: return TBTheme.warning
        case .low: return TBTheme.accent
        }
    }

    private func incidentGroupView(_ incident: BehavioralIncident, isExpanded: Bool, selectedID: UUID?) -> some View {
        let lang = l10n.activeLanguage
        let isGroupSelected = !isExpanded && incident.events.contains { $0.id == selectedID }
        let tint = incidentTint(for: incident.severity, pendingHeldCount: incident.pendingHeldCount)

        return HStack(spacing: 12) {
            Text(Self.clockString(incident.latestTimestamp))
                .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                .frame(width: 64, alignment: .leading)

            HStack(spacing: 8) {
                Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                    .font(.system(size: 10.5, weight: .bold))
                    .foregroundStyle(TBTheme.textSecondary)
                    .frame(width: 12)

                Image(systemName: incident.hasDecoyHit
                      ? "sensor.tag.radiowaves.forward.fill"
                      : "point.3.connected.trianglepath.dotted")
                    .foregroundStyle(tint)

                VStack(alignment: .leading, spacing: 1) {
                    Text(incident.actorTitle(lang: lang))
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text(incident.actorSubtitle(lang: lang))
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)
                }
            }
            .frame(width: 165, alignment: .leading)

            VStack(alignment: .leading, spacing: 2) {
                Text(incident.targetHeadline(lang: lang))
                    .font(.system(size: 12.5, weight: .bold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(incident.signalSummaryLine(lang: lang))
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 4) {
                Image(systemName: "square.stack.3d.up.fill")
                    .font(.system(size: 9.5))
                Text(L10n.tr("\(incident.events.count) events", "\(incident.events.count) zdarz.", lang: lang))
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .lineLimit(1)
            }
            .fixedSize(horizontal: true, vertical: false)
            .layoutPriority(1)
            .foregroundStyle(TBTheme.textSecondary)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(Color.secondary.opacity(0.08), in: Capsule())
            .overlay(
                Capsule().strokeBorder(TBTheme.glassBorder, lineWidth: 1)
            )

            if incident.pendingHeldCount > 0 {
                ProtectionStatusBadge(
                    title: L10n.tr("Held (\(incident.pendingHeldCount))", "Wstrzymano (\(incident.pendingHeldCount))", lang: lang),
                    tint: TBTheme.warning
                )
            } else {
                ProtectionStatusBadge(
                    title: incident.severity.badgeText(lang: lang),
                    tint: tint
                )
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(
            isGroupSelected
                ? TBTheme.accent.opacity(0.14)
                : tint.opacity(0.05)
        )
        .overlay(alignment: .leading) {
            Rectangle()
                .fill(isGroupSelected ? TBTheme.accent : tint.opacity(0.65))
                .frame(width: 3)
        }
        .contentShape(Rectangle())
        .onTapGesture {
            if isExpanded {
                expandedIncidentIDs.remove(incident.id)
            } else {
                expandedIncidentIDs.insert(incident.id)
            }
            let primary = incident.primaryEvent
            selectedEventID = primary.id
            if primary.wasAlerted { coordinator.markVaultAlertViewed(primary.id) }
            coordinator.focusedEventID = nil
        }
        .contextMenu {
            Button {
                copyToPasteboard(
                    incident.formattedIncidentReport(lang: lang),
                    feedback: L10n.tr("Copied Incident", "Skopiowano incydent", lang: lang)
                )
            } label: {
                Label(
                    L10n.tr("Copy Incident Summary", "Kopiuj podsumowanie incydentu", lang: lang),
                    systemImage: "doc.on.doc"
                )
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityHint(
            L10n.tr(
                isExpanded ? "Collapse correlated incident events" : "Expand correlated incident events",
                isExpanded ? "Zwiń zdarzenia powiązanego incydentu" : "Rozwiń zdarzenia powiązanego incydentu",
                lang: lang
            )
        )
    }

    private func incidentChildRow(_ event: AccessEvent, isLast: Bool) -> some View {
        let lang = l10n.activeLanguage
        return HStack(spacing: 10) {
            Text(Self.clockString(event.timestamp))
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                .frame(width: 64, alignment: .leading)

            HStack(spacing: 6) {
                Rectangle()
                    .fill(TBTheme.hairline)
                    .frame(width: 2, height: 22)
                    .padding(.leading, 18)

                Text(isLast ? "└─" : "├─")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)

                Text(event.backgroundServiceName(lang) ?? event.actor.effectiveDisplayName)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)

                Text("pid \(event.actor.pid)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
            }
            .frame(width: 165, alignment: .leading)

            VStack(alignment: .leading, spacing: 1) {
                Text(event.localizedTargetSummary(lang: lang))
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(event.evidenceLabel(lang))
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            VerdictChip(verdict: event.verdict, intervention: event.intervention)
                .layoutPriority(1)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 6)
    }

    // MARK: - Collapsible Folder Row for Grouped Allowed Application Accesses

    private func folderGroupView(_ group: AllowedAccessGroup, isExpanded: Bool, selectedID: UUID?) -> some View {
        let isGroupSelected = !isExpanded && group.events.contains { $0.id == selectedID }

        return VStack(alignment: .leading, spacing: 0) {
            // Folder Header Row
            HStack(spacing: 12) {
                // Timestamp (`HH:mm:ss` of most recent access)
                Text(Self.clockString(group.latestTimestamp))
                    .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                    .frame(width: 64, alignment: .leading)

                // Disclosure Chevron + Folder Icon + App Name
                HStack(spacing: 8) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10.5, weight: .bold))
                        .foregroundStyle(TBTheme.textSecondary)
                        .frame(width: 12)

                    Image(systemName: isExpanded ? "folder.fill" : "folder")
                        .foregroundStyle(.secondary)

                    VStack(alignment: .leading, spacing: 1) {
                        Text(group.localizedActorTitle(lang: l10n.activeLanguage))
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(1)
                        Text(group.localizedActorSubtitle(lang: l10n.activeLanguage))
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(group.latestEvent.isRoutineInitialObservation ? TBTheme.accent : TBTheme.textMuted)
                            .lineLimit(1)
                    }
                }
                .frame(width: 165, alignment: .leading)

                // Folder Target Summary + File Preview
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(L10n.localizedVaultName(id: group.vaultID, fallbackName: group.vaultName, lang: l10n.activeLanguage))
                            .font(.system(size: 12.5, weight: .bold))
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(1)
                    }
                    Text(group.localizedFilesPreviewText(lang: l10n.activeLanguage))
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                // Folder Count Badge
                HStack(spacing: 4) {
                    Image(systemName: "doc.on.doc.fill")
                        .font(.system(size: 9.5))
                    Text(L10n.tr("\(group.events.count) items", "\(group.events.count) poz.", lang: l10n.activeLanguage))
                        .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                        .lineLimit(1)
                }
                .fixedSize(horizontal: true, vertical: false)
                .layoutPriority(1)
                .foregroundStyle(TBTheme.textSecondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(Color.secondary.opacity(0.08), in: Capsule())
                .overlay(
                    Capsule().strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                )

                VerdictChip(verdict: .allowed)
                    .layoutPriority(1)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(
                isGroupSelected ? TBTheme.accent.opacity(0.10) : Color.clear
            )
            .contentShape(Rectangle())
            .onTapGesture {
                if isExpanded {
                    expandedFolderIDs.remove(group.id)
                } else {
                    expandedFolderIDs.insert(group.id)
                }
                selectedEventID = group.latestEvent.id
                coordinator.focusedEventID = nil
            }
        }
    }

    private func folderChildRow(_ event: AccessEvent, isLast: Bool) -> some View {
        HStack(spacing: 10) {
            Text(Self.clockString(event.timestamp))
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                .frame(width: 64, alignment: .leading)

            // Tree branch indicator
            HStack(spacing: 6) {
                Rectangle()
                    .fill(TBTheme.hairline)
                    .frame(width: 2, height: 22)
                    .padding(.leading, 18)

                Text(isLast ? "└─" : "├─")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)

                Text(event.backgroundServiceName(l10n.activeLanguage) ?? event.actor.processName)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)

                Text("pid \(event.actor.pid)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
            }
            .frame(width: 165, alignment: .leading)

            HStack(spacing: 5) {
                Image(systemName: "doc.text.fill")
                    .font(.system(size: 10))
                    .foregroundStyle(TBTheme.textMuted)
                Text(ProcessInspector.fastLastPathComponent(event.touchedPath))
                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            Text(event.evidenceLabel(l10n.activeLanguage))
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(event.isRoutineInitialObservation ? TBTheme.accent : TBTheme.textMuted)
                .lineLimit(1)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 6)
    }

    private func logRow(_ event: AccessEvent) -> some View {
        HStack(spacing: 12) {
            // Timestamp (`HH:mm:ss`)
            Text(Self.clockString(event.timestamp))
                .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                .frame(width: 64, alignment: .leading)

            // Actor Icon + Chain
            HStack(spacing: 8) {
                Image(systemName: event.threatKind.symbolName)
                    .foregroundStyle(event.isProcessCurrentlyHeld ? TBTheme.warning : TBTheme.textSecondary)
                    .frame(width: 20)

                VStack(alignment: .leading, spacing: 1) {
                    Text(event.backgroundServiceName(l10n.activeLanguage) ?? event.actor.displayChain)
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text("pid \(event.actor.pid) · \(event.actor.codeSignature.localizedStatusBadge(lang: l10n.activeLanguage))")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)
                }
            }
            .frame(width: 165, alignment: .leading)

            VStack(alignment: .leading, spacing: 2) {
                Text(event.evidenceLabel(l10n.activeLanguage))
                    .font(.caption)
                    .foregroundStyle(event.isRoutineInitialObservation ? TBTheme.accent : TBTheme.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text(event.localizedTargetSummary(lang: l10n.activeLanguage))
                    .font(.system(size: 12.5, weight: .bold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            VerdictChip(verdict: event.verdict, intervention: event.intervention)
                .layoutPriority(1)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .transition(.move(edge: .top).combined(with: .opacity))
    }

    private func forensicInspector(for event: AccessEvent, incident: BehavioralIncident? = nil) -> some View {
        let lang = l10n.activeLanguage
        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if let incident {
                    incidentInspectorSection(incident, lang: lang)
                    Divider().overlay(TBTheme.hairline)
                }

                HStack(spacing: 8) {
                    VerdictChip(verdict: event.verdict, intervention: event.intervention)

                    Spacer(minLength: 4)

                    Menu {
                        if let incident {
                            Button(L10n.tr("Copy Incident Summary", "Kopiuj podsumowanie incydentu", lang: lang)) {
                                copyToPasteboard(
                                    incident.formattedIncidentReport(lang: lang),
                                    feedback: L10n.tr("Copied!", "Skopiowano!", lang: lang)
                                )
                            }
                            Divider()
                        }
                        Button(L10n.tr("Copy Formatted Report", "Kopiuj raport analizy", lang: lang)) {
                            copyToPasteboard(event.formattedForensicReport(lang: lang), feedback: L10n.tr("Copied!", "Skopiowano!", lang: lang))
                        }
                        Button(L10n.tr("Copy Touched Path", "Kopiuj ścieżkę zasobu", lang: lang)) {
                            copyToPasteboard(event.touchedPath, feedback: L10n.tr("Copied!", "Skopiowano!", lang: lang))
                        }
                        if !event.actor.arguments.isEmpty {
                            Button(L10n.tr("Copy Command Line", "Kopiuj wiersz poleceń", lang: lang)) {
                                copyToPasteboard(event.redactedCommandLine, feedback: L10n.tr("Copied!", "Skopiowano!", lang: lang))
                            }
                        }
                        Button(L10n.tr("Copy Executable Path", "Kopiuj ścieżkę pliku wyk.", lang: lang)) {
                            copyToPasteboard(event.actor.executablePath, feedback: L10n.tr("Copied!", "Skopiowano!", lang: lang))
                        }
                        if let json = event.singleEventJSONString() {
                            Divider()
                            Button(L10n.tr("Copy Event JSON", "Kopiuj JSON zdarzenia", lang: lang)) {
                                copyToPasteboard(json, feedback: L10n.tr("Copied!", "Skopiowano!", lang: lang))
                            }
                        }
                    } label: {
                        Label(copiedFeedbackLabel ?? L10n.tr("Copy", "Kopiuj", lang: lang),
                              systemImage: copiedFeedbackLabel == nil ? "doc.on.doc" : "checkmark")
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }

                Text(event.localizedAlertHeadline(lang: lang))
                    .font(.system(size: 14, weight: .bold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(3)
                    .truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)

                Text(event.reason)
                    .font(.system(size: 11.5))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(4)
                    .truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)

                if let note = event.resolutionNote {
                    Text(L10n.localizedResolutionNote(note, lang: lang))
                        .font(.callout)
                        .foregroundStyle(.primary)
                        .lineLimit(3)
                        .truncationMode(.tail)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                }

                if event.isProcessCurrentlyHeld {
                    VStack(spacing: 6) {
                        Button(L10n.tr("Reopen Alert", "Pokaż alert ponownie", lang: lang)) {
                            coordinator.reopenPendingAlert(id: event.id)
                        }
                        .buttonStyle(.link)

                        Button {
                            coordinator.allowEvent(event, duration: .once)
                        } label: {
                            Label(L10n.tr("Allow Once & Resume (SIGCONT)", "Zezwól raz i wznów (SIGCONT)", lang: lang), systemImage: "play.fill")
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(TBTheme.accent)

                        if let caller = event.actor.keychainCaller, event.detectionLayer == "CLI Guard" {
                            Button {
                                coordinator.allowEvent(event, duration: .session)
                            } label: {
                                Label(L10n.tr("Allow for This Session", "Zezwól na tę sesję", lang: lang),
                                      systemImage: "clock")
                                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .help(L10n.tr("Same lookup until \(caller.name) exits",
                                          "To samo zapytanie do zakończenia procesu \(caller.name)", lang: lang))
                        }
                        Button {
                            coordinator.allowEvent(event, duration: .fiveMinutes)
                        } label: {
                            Label(event.actor.isKeychainPasswordLookup
                                  ? L10n.tr("Allow 5m · Same caller & lookup", "Zezwól 5 min · Ten sam proces i zapytanie", lang: lang)
                                  : L10n.tr("Allow 5m & Resume", "Zezwól na 5 min i wznów", lang: lang), systemImage: "clock.badge.checkmark")
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .disabled(event.actor.isKeychainPasswordLookup && event.actor.keychainCaller == nil)

                        Button {
                            coordinator.denyAndKillEvent(event, createPermanentBlockRule: false)
                        } label: {
                            Label(L10n.tr("Deny & Terminate (SIGKILL)", "Odrzuć i zakończ (SIGKILL)", lang: lang), systemImage: "xmark.octagon.fill")
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(TBTheme.critical)
                    }
                }

                Divider().overlay(TBTheme.hairline)

                inspectorField(
                    L10n.tr("VAULT", "SEJF", lang: lang),
                    "\(event.localizedVaultDisplayName(lang: lang)) (\(event.vaultCategory.localizedTitle(lang: lang)))"
                )
                inspectorField(L10n.tr("TOUCHED PATH", "ŚCIEŻKA ZASOBU", lang: lang), event.touchedPath)
                inspectorField(L10n.tr("EVIDENCE", "OBSERWACJA", lang: lang), event.evidenceLabel(lang))
                inspectorField(L10n.tr("DETECTION LAYER", "WARSTWA DETEKCJI", lang: lang), event.detectionLayer)
                inspectorField(L10n.tr("THREAT CLASS", "KLASA ZAGROŻENIA", lang: lang), event.threatKind.localizedTitle(lang: lang))

                Divider().overlay(TBTheme.hairline)

                if let service = event.backgroundServiceName(lang) {
                    inspectorField(L10n.tr("BACKGROUND SERVICE", "USŁUGA W TLE", lang: lang), service)
                }
                inspectorField(L10n.tr("PROCESS", "PROCES", lang: lang), "\(event.actor.processName) (PID \(event.actor.pid), PPID \(event.actor.ppid))")
                inspectorField(L10n.tr("EXECUTABLE", "PLIK WYKONYWALNY", lang: lang), event.actor.executablePath)
                inspectorField(L10n.tr("PROCESS TREE", "DRZEWO PROCESÓW", lang: lang), event.actor.displayChain)
                if !event.actor.arguments.isEmpty {
                    inspectorField(L10n.tr("COMMAND LINE", "WIERSZ POLECEŃ", lang: lang), event.redactedCommandLine)
                }
                inspectorField(L10n.tr("CODE SIGNATURE", "PODPIS KODU", lang: lang), event.actor.codeSignature.localizedStatusBadge(lang: lang))
                if let bundle = event.actor.codeSignature.bundleID {
                    inspectorField("BUNDLE ID", bundle)
                }
                if let team = event.actor.codeSignature.teamID {
                    inspectorField("TEAM ID", team)
                }
                if !event.actor.suspiciousFlags.isEmpty {
                    inspectorField(L10n.tr("INJECTION FLAGS", "FLAGI WSTRZYKIWANIA", lang: lang), event.actor.suspiciousFlags.joined(separator: ", "))
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .clipped()
    }

    private func incidentInspectorSection(_ incident: BehavioralIncident, lang: ResolvedLanguage) -> some View {
        let tint = incidentTint(for: incident.severity, pendingHeldCount: incident.pendingHeldCount)
        let spanText = String(format: "%.1fs", incident.durationSeconds)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                ProtectionStatusBadge(title: incident.severity.badgeText(lang: lang), tint: tint)
                Text(L10n.tr(
                    "\(incident.events.count) events · \(spanText)",
                    "\(incident.events.count) zdarz. · \(spanText)",
                    lang: lang
                ))
                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                .foregroundStyle(TBTheme.textSecondary)
                .lineLimit(1)
                Spacer(minLength: 2)
            }

            Text(L10n.tr("Correlated Incident", "Powiązany incydent", lang: lang))
                .font(.system(size: 13, weight: .bold))
                .foregroundStyle(TBTheme.textPrimary)

            VStack(alignment: .leading, spacing: 8) {
                ForEach(incident.signals) { sig in
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: sig.symbolName)
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(tint)
                            .frame(width: 15, alignment: .center)
                            .padding(.top, 2)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(sig.title(lang: lang))
                                .font(.system(size: 11, weight: .bold))
                                .foregroundStyle(TBTheme.textPrimary)
                            Text(sig.detail(lang: lang))
                                .font(.system(size: 11))
                                .foregroundStyle(TBTheme.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)
                                .textSelection(.enabled)
                        }
                    }
                }
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
        }
    }

    private func inspectorField(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(label)
                    .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                    .tracking(0.8)
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
                Spacer()
                Button {
                    copyToPasteboard(value, feedback: L10n.tr("Copied!", "Skopiowano!", lang: l10n.activeLanguage))
                } label: {
                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 9))
                        .foregroundStyle(TBTheme.textMuted)
                }
                .buttonStyle(.plain)
                .help(L10n.tr("Copy \(label.lowercased())", "Kopiuj: \(label.lowercased())", lang: l10n.activeLanguage))
            }
            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(TBTheme.textPrimary)
                .lineLimit(6)
                .truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var emptyFeedPlaceholder: some View {
        let lang = l10n.activeLanguage
        let filtered = !searchQuery.isEmpty || filter != .all
        return ContentUnavailableView {
            Label(filtered ? L10n.tr("No matches", "Brak wyników", lang: lang)
                           : L10n.tr("No activity yet", "Brak aktywności", lang: lang),
                  systemImage: filtered ? "magnifyingglass" : "list.bullet.rectangle")
        } description: {
            if !filtered {
                Text(coordinator.globalMode == .disabled
                     ? L10n.tr("Monitoring is paused. Change the mode in Protection.", "Monitorowanie wstrzymane. Zmień tryb w sekcji Ochrona.", lang: lang)
                     : L10n.tr("Detected events will appear here.", "Tutaj pojawią się wykryte zdarzenia.", lang: lang))
            }
        } actions: {
            if filtered {
                Button(L10n.tr("Clear filters", "Wyczyść filtry", lang: lang)) {
                    searchQuery = ""
                    filter = .all
                }
            }
        }
    }

    private func exportJSON() {
        guard let data = coordinator.exportAccessLogJSON() else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "thieftblock-access-log.json"
        if panel.runModal() == .OK, let url = panel.url {
            try? data.write(to: url, options: .atomic)
        }
    }

    private static let clockFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        f.timeZone = .autoupdatingCurrent
        return f
    }()

    private static func clockString(_ date: Date) -> String {
        clockFormatter.string(from: date)
    }
}
