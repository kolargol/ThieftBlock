import AppKit
import SwiftUI
import UniformTypeIdentifiers

public enum LogFilterKind: String, CaseIterable, Identifiable, Sendable {
    case all = "All Activity"
    case incidents = "Incidents"
    case high = "High-priority incidents"
    case unresolved = "Unresolved incidents"
    case resolved = "Resolved incidents"
    case newActivity = "New activity since review"
    case threats = "Alerts"
    case watched = "Watched"
    case allowed = "Allowed"
    case browsers = "Browsers"
    case mailClients = "Mail Clients"
    case passwordManagers = "Vaults & Keychain"
    case shellSecrets = "Shell Secrets"
    case agentWorkspaces = "Agent Workspaces"
    case transfers = "Transfers"

    public var id: String { rawValue }
    var requiresIncidents: Bool {
        switch self {
        case .incidents, .high, .unresolved, .resolved, .newActivity, .transfers: return true
        default: return false
        }
    }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .all: return "Wszystko"
        case .incidents: return "Incydenty"
        case .high: return "Incydenty wysokiego priorytetu"
        case .unresolved: return "Nierozwiązane incydenty"
        case .resolved: return "Rozwiązane incydenty"
        case .newActivity: return "Nowa aktywność po przeglądzie"
        case .threats: return "Alerty"
        case .watched: return "Nadzór"
        case .allowed: return "Dozwolone"
        case .browsers: return "Przeglądarki"
        case .mailClients: return "Poczta"
        case .passwordManagers: return "Sejfy i Pęk"
        case .shellSecrets: return "Klucze powłoki"
        case .agentWorkspaces: return "Obszary agentów"
        case .transfers: return "Transfery"
        }
    }
}

enum AccessLogFeedRow: Identifiable, Sendable {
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
        expandedIncidentIDs: Set<String> = [],
        matchingIDs: Set<UUID>? = nil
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
                    let visible = matchingIDs.map { ids in incident.events.filter { ids.contains($0.id) } } ?? incident.events
                    for (index, event) in visible.enumerated() {
                        rows.append(.incidentChild(event, isLast: index == visible.count - 1))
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
                coordinator.purgeActivityLog(triggerEvent: NSApp.currentEvent)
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

struct ActivityQuery: Equatable, Sendable {
    let revision: UInt64
    var searchQuery = ""
    var filter: LogFilterKind = .all
    var groupAllowedFolders = true
    var correlateIncidents = true
    var lang: ResolvedLanguage = .english

    var resolutionRevision: UInt64 = 0
    var groupsIncidents: Bool { correlateIncidents || filter.requiresIncidents }

    func filteredEvents(_ events: [AccessEvent], index: IncidentCorrelator.Index,
                        statuses: [String: IncidentResolutionStatus] = [:],
                        agentSummary: ((AccessEvent) -> String)? = nil) -> [AccessEvent] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if filter == .all && q.isEmpty { return events }
        return events.filter { entry in
            let matchesFilter: Bool
            switch filter {
            case .all:
                matchesFilter = true
            case .incidents:
                matchesFilter = (index.incident(for: entry.id)?.severity ?? .low) >= .elevated
            case .high:
                matchesFilter = index.incident(for: entry.id)?.severity == .high
            case .unresolved, .resolved, .newActivity:
                guard let incident = index.incident(for: entry.id) else { return false }
                let status = statuses[incident.id] ?? .open
                switch status {
                case .resolved: matchesFilter = filter == .resolved
                case .partiallyReviewed: matchesFilter = filter != .resolved
                case .open: matchesFilter = filter == .unresolved && incident.severity >= .elevated
                }
            case .threats:
                matchesFilter = entry.wasAlerted
            case .watched:
                matchesFilter = (entry.verdict == .watched)
            case .allowed:
                matchesFilter = (entry.verdict == .allowed)
            case .browsers:
                matchesFilter = (entry.vaultCategory == .browser)
            case .mailClients:
                matchesFilter = (entry.vaultCategory == .mailClient)
            case .passwordManagers:
                matchesFilter = (entry.vaultCategory == .passwordManager)
            case .shellSecrets:
                matchesFilter = (entry.vaultCategory == .shellCredential)
            case .agentWorkspaces:
                matchesFilter = (entry.vaultCategory == .agentWorkspace)
            case .transfers:
                matchesFilter = (entry.transferObservation != nil)
            }
            guard matchesFilter else { return false }

            guard !q.isEmpty else { return true }
            return entry.actor.processName.lowercased().contains(q)
                || entry.backgroundServiceName(lang)?.lowercased().contains(q) == true
                || entry.actor.displayChain.lowercased().contains(q)
                || entry.vaultName.lowercased().contains(q)
                || entry.localizedVaultDisplayName(lang: lang).lowercased().contains(q)
                || entry.touchedPath.lowercased().contains(q)
                || entry.transferObservation?.destinationLabel.localizedCaseInsensitiveContains(q) == true
                || entry.transferObservation?.destinationPath.localizedCaseInsensitiveContains(q) == true
                || entry.verdict.rawValue.lowercased().contains(q)
                || entry.statusLabel(lang).lowercased().contains(q)
                || entry.evidenceLabel(lang).lowercased().contains(q)
                || "\(entry.actor.pid)".contains(q)
                || entry.actor.ancestry.contains(where: {
                    "\($0.pid)".contains(q) || ($0.scriptPath?.lowercased().contains(q) == true)
                })
                || (agentSummary?(entry) ?? entry.agentAttribution.agentState.displaySummary(lang: lang).lowercased()).contains(q)
        }
    }

    func filteredMarkers(_ markers: [ActivityMarker]) -> [ActivityMarker] {
        guard filter == .all else { return [] }
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return markers }
        return markers.filter {
            $0.title(lang: lang).localizedCaseInsensitiveContains(query)
                || $0.modeDescription(lang: lang).localizedCaseInsensitiveContains(query)
        }
    }

}

struct WatchBaselineSuggestion: Identifiable, Equatable, Sendable {
    let id: String
    let latestEvent: AccessEvent
    let displaySubject: String
    let vaultID: String
    let vaultName: String
    let observedCount: Int
    let isVerifiedVendorOrApple: Bool
}

struct ActivityPage: Sendable {
    var query: ActivityQuery?
    var items: [AccessLogDisplayItem] = []
    var index = IncidentCorrelator.Index()
    var positions: [UUID: Int] = [:]
    var alertsToday = 0
    var matchingIDs: Set<UUID>?
    var preferredID: UUID?
    var folders = Set<String>()
    var incidents = Set<String>()
    var statuses: [String: IncidentResolutionStatus] = [:]
    var watchSuggestions: [WatchBaselineSuggestion] = []

    func matches(_ incident: BehavioralIncident) -> [AccessEvent] {
        guard let matchingIDs else { return incident.events }
        return incident.events.filter { matchingIDs.contains($0.id) }
    }
}

actor ActivityTimeline {
    private var revision: UInt64?
    private var eventCount = 0
    private var newestID: UUID?
    private var index = IncidentCorrelator.Index()
    private var alertsToday = 0
    private var agentSearchTerms: [UUID: String] = [:]
    private var agentSearchLanguage: ResolvedLanguage?
    private var agentSearchRevision: UInt64?

    func page(for query: ActivityQuery, events: [AccessEvent], markers: [ActivityMarker],
              resolved: [UUID: Date] = [:], rules: [TrustRule] = []) -> ActivityPage {
        guard !Task.isCancelled else { return ActivityPage() }
        if revision != query.revision {
            let added = events.count - eventCount
            // The coordinator increments once per insertion, disposition edit, marker or prune.
            // Only use the append path when every revision is accounted for by new leading rows.
            if !query.groupsIncidents {
                index = .init()
            } else if let revision, let newestID, added > 0, query.revision == revision &+ UInt64(added),
                      events[added].id == newestID, events[added - 1].timestamp > (markers.first?.timestamp ?? .distantPast) {
                index = index.prepending(added, in: events, after: markers.first?.timestamp)
            } else {
                index = IncidentCorrelator.index(events: events, markers: markers, previous: index)
            }
            eventCount = events.count
            newestID = events.first?.id
            revision = query.groupsIncidents ? query.revision : nil
            let today = Calendar.current.dateInterval(of: .day, for: Date())
            alertsToday = events.reduce(0) { count, event in
                count + (event.wasAlerted && today?.contains(event.timestamp) == true ? 1 : 0)
            }
        }
        var statuses: [String: IncidentResolutionStatus] = [:]
        if query.groupsIncidents && !resolved.isEmpty {
            for incident in index.incidents.values {
                let status = incident.resolutionStatus(in: resolved)
                if status != .open { statuses[incident.id] = status }
            }
        }
        if agentSearchRevision != query.revision || agentSearchLanguage != query.lang {
            agentSearchTerms.removeAll(keepingCapacity: true)
            agentSearchLanguage = query.lang
            agentSearchRevision = query.revision
        }
        let visible = query.filteredEvents(events, index: index, statuses: statuses) { entry in
            if let cached = self.agentSearchTerms[entry.id] { return cached }
            let term = entry.agentAttribution.agentState.displaySummary(lang: query.lang).lowercased()
            self.agentSearchTerms[entry.id] = term
            return term
        }
        let items = AccessLogGrouping.timeline(events: visible, markers: query.filteredMarkers(markers),
                                               groupByApp: query.groupAllowedFolders,
                                               correlateIncidents: query.groupsIncidents, index: index)
        var page = ActivityPage(query: query, items: items, index: query.groupsIncidents ? index : .init())
        page.alertsToday = alertsToday
        page.statuses = statuses
        page.positions.reserveCapacity(visible.count)
        if visible.count != events.count { page.matchingIDs = Set(visible.map(\.id)) }
        for i in events.indices where page.matchingIDs?.contains(events[i].id) != false {
            page.positions[events[i].id] = i
        }
        page.preferredID = visible.first(where: \.isProcessCurrentlyHeld)?.id
            ?? visible.first(where: { $0.verdict.isThreat })?.id ?? visible.first?.id
        for item in items {
            switch item {
            case .allowedFolder(let group): page.folders.insert(group.id)
            case .incident(let incident): page.incidents.insert(incident.id)
            default: break
            }
        }
        page.watchSuggestions = Self.computeWatchBaselineSuggestions(events: events, rules: rules, lang: query.lang)
        return page
    }

    static func computeWatchBaselineSuggestions(
        events: [AccessEvent],
        rules: [TrustRule],
        lang: ResolvedLanguage
    ) -> [WatchBaselineSuggestion] {
        var buckets: [String: (latest: AccessEvent, subject: String, count: Int, verified: Bool)] = [:]
        let now = Date()
        let activeRules = rules.filter { !$0.isExpired(at: now) && $0.allowedPID == nil }

        for entry in events.prefix(500) {
            guard entry.verdict == .watched,
                  entry.resolutionNote == nil,
                  entry.canManageFutureAccess,
                  entry.vaultCategory != .agentWorkspace,
                  entry.vaultCategory != .canaryTrap,
                  !entry.actor.isKeychainPasswordLookup else {
                continue
            }
            let subject = entry.actor.isScriptRunner
                ? entry.actor.effectiveDisplayName
                : entry.actor.processName
            let key = "\(entry.vaultID)::\(entry.actor.executablePath)::\(subject)"
            if var existing = buckets[key] {
                existing.count += 1
                buckets[key] = existing
                continue
            }
            let actionState = AlertActionState(event: entry, lang: lang)
            guard actionState.canAllowAlways else { continue }
            let alreadyCovered = activeRules.contains { rule in
                (rule.vaultID == nil || rule.vaultID == entry.vaultID)
                    && rule.executablePath == entry.actor.executablePath
                    && (!entry.actor.isScriptRunner || rule.matches(actor: entry.actor, targetVaultID: entry.vaultID, now: now))
            }
            guard !alreadyCovered else { continue }

            let sig = entry.actor.codeSignature
            let verified = (sig.isApplePlatformBinary && sig.isValid && !sig.isAdHoc) || sig.hasVerifiedDeveloperTeam
            buckets[key] = (entry, subject, 1, verified)
        }

        return buckets.map { key, value in
            WatchBaselineSuggestion(
                id: key,
                latestEvent: value.latest,
                displaySubject: value.subject,
                vaultID: value.latest.vaultID,
                vaultName: value.latest.vaultName,
                observedCount: value.count,
                isVerifiedVendorOrApple: value.verified
            )
        }
        .sorted { lhs, rhs in
            if lhs.isVerifiedVendorOrApple != rhs.isVerifiedVendorOrApple {
                return lhs.isVerifiedVendorOrApple && !rhs.isVerifiedVendorOrApple
            }
            if lhs.observedCount != rhs.observedCount {
                return lhs.observedCount > rhs.observedCount
            }
            return lhs.latestEvent.timestamp > rhs.latestEvent.timestamp
        }
        .prefix(8)
        .map { $0 }
    }
}

struct ActivityWidths {
    var timestamp = 78.0
    var process = 165.0
    var status = 128.0
    var inspector = 340.0

    // Keep room for the flexible target, row padding, three handles and the inspector divider.
    func fitted(to width: Double) -> Self {
        var result = self
        var space = width - 110 - 32 - 36 - 14
        result.inspector = min(max(300, inspector), max(300, space - 70 - 112 - 110))
        space -= result.inspector
        result.timestamp = min(max(70, timestamp), max(70, space - 112 - 110))
        space -= result.timestamp
        result.status = min(max(110, status), max(110, space - 112))
        result.process = min(max(112, process), max(112, space - result.status))
        return result
    }
}

public struct LiveAccessLogView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @State private var searchQuery = ""
    @State private var filter: LogFilterKind = .all
    @State private var selectedEventID: UUID?
    @State private var sessionPreview: KeychainSessionPreview?
    @State private var expandedFolderIDs: Set<String> = []
    @State private var expandedIncidentIDs: Set<String> = []
    @AppStorage("activity.groupAllowedFolders") private var groupAllowedFolders = true
    @AppStorage("activity.correlateIncidents") private var correlateIncidents = true
    @AppStorage("activity.timestampWidth") private var timestampWidth = ActivityWidths().timestamp
    @AppStorage("activity.processWidth") private var processWidth = ActivityWidths().process
    @AppStorage("activity.statusWidth") private var statusWidth = ActivityWidths().status
    @AppStorage("activity.inspectorWidth") private var inspectorWidth = ActivityWidths().inspector
    @State private var panelWidth = 860.0
    @GestureState private var resizing: ActivityWidths?
    @State private var copiedFeedbackLabel: String?
    @State private var investigatedIncident: BehavioralIncident?
    @State private var timeline = ActivityTimeline()
    @State private var page = ActivityPage()
    @State private var rows: [AccessLogFeedRow] = []
    @State private var pendingQuery: ActivityQuery?
    @State private var refreshCycle: UInt64 = 0
    @State private var showWatchSuggestions = false

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    private var fittedWidths: ActivityWidths {
        ActivityWidths(timestamp: timestampWidth, process: processWidth, status: statusWidth, inspector: inspectorWidth)
            .fitted(to: panelWidth)
    }

    private var widths: ActivityWidths { resizing ?? fittedWidths }

    private func resizeHandle(_ key: WritableKeyPath<ActivityWidths, Double>, saved: Binding<Double>,
                              title: String, fromRight: Bool = false) -> some View {
        let initial = fittedWidths
        func adjusted(_ delta: Double) -> ActivityWidths {
            var next = initial
            next[keyPath: key] += fromRight ? -delta : delta
            return next.fitted(to: panelWidth)
        }
        return Rectangle()
            .fill(Color.secondary.opacity(0.45))
            .frame(width: 1)
            .frame(width: key == \.inspector ? 14 : 12)
            .contentShape(Rectangle())
            .onHover { inside in
                if inside { NSCursor.resizeLeftRight.push() } else { NSCursor.pop() }
            }
            .gesture(DragGesture(minimumDistance: 1, coordinateSpace: .global)
                .updating($resizing) { value, state, _ in state = adjusted(value.translation.width) }
                .onEnded { value in saved.wrappedValue = adjusted(value.translation.width)[keyPath: key] })
            .onTapGesture(count: 2) { saved.wrappedValue = ActivityWidths()[keyPath: key] }
            .help(L10n.tr("Drag to resize. Double-click to reset.", "Przeciągnij, aby zmienić szerokość. Kliknij dwukrotnie, aby przywrócić.", lang: l10n.activeLanguage))
            .accessibilityLabel(title)
            .accessibilityAdjustableAction { direction in
                let delta = direction == .increment ? 10.0 : -10.0
                saved.wrappedValue = adjusted(fromRight ? -delta : delta)[keyPath: key]
            }
    }

    private func columnHeader(_ lang: ResolvedLanguage) -> some View {
        let date = L10n.tr("Date / time", "Data i czas", lang: lang)
        let process = L10n.tr("Process", "Proces", lang: lang)
        let status = L10n.tr("Status", "Stan", lang: lang)
        return HStack(spacing: 0) {
            Text(date).frame(width: widths.timestamp, alignment: .leading)
            resizeHandle(\.timestamp, saved: $timestampWidth, title: date)
            Text(process).frame(width: widths.process, alignment: .leading)
            resizeHandle(\.process, saved: $processWidth, title: process)
            Text(L10n.tr("Target", "Cel", lang: lang)).frame(maxWidth: .infinity, alignment: .leading)
            resizeHandle(\.status, saved: $statusWidth, title: status, fromRight: true)
            Text(status).frame(width: widths.status, alignment: .trailing)
        }
        .font(.caption.weight(.semibold))
        .foregroundStyle(.secondary)
        .frame(height: 22)
        .padding(.horizontal, 16)
        .padding(.vertical, 6)
    }

    private func updateRows() {
        rows = AccessLogFeedRow.rows(for: page.items, expandedFolderIDs: expandedFolderIDs,
                                     expandedIncidentIDs: expandedIncidentIDs, matchingIDs: page.matchingIDs)
    }

    private var selectedEvent: AccessEvent? {
        let selected = selectedEventID.flatMap { page.positions[$0] != nil ? $0 : nil } ?? page.preferredID
        guard let id = selected, let position = page.positions[id] else { return nil }
        // Decisions always use the live record, never the presentation snapshot.
        if coordinator.accessLog.indices.contains(position), coordinator.accessLog[position].id == id {
            return coordinator.accessLog[position]
        }
        return coordinator.accessLog.first { $0.id == id }
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        let count = page.alertsToday
        let subtitleText = L10n.tr("Alerts logged today: \(count)", "Dzisiejsze alerty w dzienniku: \(count)", lang: lang)
        let query = ActivityQuery(revision: coordinator.activityRevision, searchQuery: searchQuery, filter: filter,
                                  groupAllowedFolders: groupAllowedFolders, correlateIncidents: correlateIncidents, lang: lang,
                                  resolutionRevision: coordinator.resolutionRevision)
        let inspected = selectedEvent
        let inspectedIncident = inspected.flatMap { page.index.incident(for: $0.id) }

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
                    Menu {
                        Toggle(L10n.tr("Group routine & alert-only events", "Grupuj rutynowe i 'tylko alert'", lang: lang),
                               isOn: $groupAllowedFolders)
                        Toggle(L10n.tr("Group related events", "Grupuj powiązane zdarzenia", lang: lang),
                               isOn: Binding(get: { query.groupsIncidents }, set: { correlateIncidents = $0 }))
                            .disabled(filter.requiresIncidents)
                        Divider()
                        Button(L10n.tr("Expand All", "Rozwiń wszystko", lang: lang)) {
                            expandedFolderIDs = page.folders
                            expandedIncidentIDs = page.incidents
                        }
                        .disabled(page.folders.isEmpty && page.incidents.isEmpty)
                        Button(L10n.tr("Collapse All", "Zwiń", lang: lang)) {
                            expandedFolderIDs.removeAll()
                            expandedIncidentIDs.removeAll()
                        }
                        .disabled(expandedFolderIDs.isEmpty && expandedIncidentIDs.isEmpty)
                    } label: {
                        Label(L10n.tr("Grouping", "Grupowanie", lang: lang), systemImage: "folder")
                    }

                    Button {
                        exportJSON()
                    } label: {
                        Label(L10n.tr("Export JSON", "Eksport JSON", lang: lang), systemImage: "square.and.arrow.up")
                    }
                    .disabled(coordinator.accessLog.isEmpty)

                    ActivityLogPurgeButton(coordinator: coordinator, lang: lang) {
                        page = ActivityPage()
                        rows.removeAll()
                        selectedEventID = nil
                        pendingQuery = nil
                        investigatedIncident = nil
                        expandedFolderIDs.removeAll()
                        expandedIncidentIDs.removeAll()
                    }
                }
                .fixedSize(horizontal: true, vertical: false)
            }

            if !page.watchSuggestions.isEmpty {
                watchBaselineBanner(page.watchSuggestions, lang: lang)
            }

            // Split Main Feed + Forensic Detail Drawer
            HStack(spacing: 0) {
                // Left: Live Feed Panel (.aw-panel--log)
                ScrollViewReader { scrollProxy in
                    VStack(spacing: 0) {
                        columnHeader(lang)
                        Divider()
                        if page.query == nil {
                            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                        } else if rows.isEmpty {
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
                    .onChange(of: query, initial: true) { _, latest in
                        if pendingQuery == nil { refreshCycle &+= 1 }
                        pendingQuery = latest
                    }
                    .task(id: refreshCycle) {
                        guard refreshCycle > 0 else { return }
                        // Keep one scan in flight and coalesce incoming events instead of starving
                        // the display by cancelling every update during a sustained burst.
                        while let request = pendingQuery {
                            guard request.revision == coordinator.activityRevision else {
                                pendingQuery = nil
                                return
                            }
                            let updated = await timeline.page(for: request, events: coordinator.accessLog,
                                                              markers: coordinator.activityMarkers, resolved: coordinator.resolvedIncidentEvents,
                                                              rules: coordinator.trustRules)
                            guard !Task.isCancelled, pendingQuery != nil else { return }
                            page = updated
                            if let snapshot = investigatedIncident, liveIncident(for: snapshot) == nil {
                                investigatedIncident = nil
                            }
                            expandedFolderIDs.formIntersection(page.folders)
                            expandedIncidentIDs.formIntersection(page.incidents)
                            updateRows()
                            if request == pendingQuery {
                                pendingQuery = nil
                                if let target = coordinator.focusedEventID, request.revision == coordinator.activityRevision {
                                    applyFocusAndScroll(to: target, proxy: scrollProxy)
                                }
                            }
                        }
                    }
                    .onChange(of: expandedIncidentIDs) { updateRows() }
                    .onChange(of: expandedFolderIDs) { updateRows() }
                    .onChange(of: coordinator.focusedEventID) { _, targetID in
                        if let targetID, page.query == query { applyFocusAndScroll(to: targetID, proxy: scrollProxy) }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .tbGlassCard(cornerRadius: 14)

                // Right: Forensic Event Inspector
                if let inspected {
                    resizeHandle(\.inspector, saved: $inspectorWidth,
                                 title: L10n.tr("Inspector", "Inspektor", lang: lang), fromRight: true)
                    forensicInspector(for: inspected, incident: inspectedIncident)
                        .id("\(inspected.id.uuidString)-\(inspectedIncident?.id ?? "single")")
                        .frame(width: widths.inspector)
                        .frame(maxHeight: .infinity)
                        .tbGlassCard(cornerRadius: 14)
                }
            }
            .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { panelWidth = $0 }
        }
        .padding(24)
        .sheet(item: $investigatedIncident) { snapshot in
            if let current = liveIncident(for: snapshot) {
                IncidentInvestigationView(
                    coordinator: coordinator,
                    incident: current,
                    status: page.statuses[current.id] ?? .open,
                    onSelectEvent: { eventID in
                        investigatedIncident = nil
                        coordinator.focusEventInAccessLog(eventID)
                    },
                    onNavigateTab: { destination in
                        investigatedIncident = nil
                        coordinator.selectedTab = destination
                    },
                    onClose: {
                        investigatedIncident = nil
                    }
                )
            }
        }
    }

    private func liveIncident(for snapshot: BehavioralIncident) -> BehavioralIncident? {
        if let exact = page.index.incidents[snapshot.id] {
            return exact
        }
        for ev in snapshot.events {
            if let current = page.index.incident(for: ev.id) {
                return current
            }
        }
        return nil
    }

    private func applyFocusAndScroll(to targetID: UUID, proxy: ScrollViewProxy) {
        guard page.positions[targetID] != nil else {
            guard coordinator.accessLog.contains(where: { $0.id == targetID }) else {
                coordinator.focusedEventID = nil
                return
            }
            filter = .all
            searchQuery = ""
            return
        }

        if let incident = page.index.incident(for: targetID) {
            expandedIncidentIDs.insert(incident.id)
        } else if groupAllowedFolders {
            for item in page.items {
                switch item {
                case .allowedFolder(let folder) where folder.events.contains(where: { $0.id == targetID }):
                    expandedFolderIDs.insert(folder.id)
                default:
                    continue
                }
                break
            }
        }

        selectedEventID = targetID
        coordinator.focusedEventID = nil
        updateRows()
        DispatchQueue.main.async {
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
                     background: event.wasAlerted ? TBTheme.critical.opacity(0.05) : .clear) {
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

    private func incidentTint(
        for severity: IncidentSeverity,
        pendingHeldCount: Int
    ) -> Color {
        switch severity {
        case .high: return TBTheme.critical
        case .elevated: return TBTheme.warning
        case .low: return pendingHeldCount > 0 ? TBTheme.warning : TBTheme.textSecondary
        }
    }

    private func incidentGroupView(_ incident: BehavioralIncident, isExpanded: Bool, selectedID: UUID?) -> some View {
        let lang = l10n.activeLanguage
        let matches = page.matches(incident)
        let isGroupSelected = !isExpanded && matches.contains { $0.id == selectedID }
        let resolution = page.statuses[incident.id] ?? .open
        let tint = incidentTint(
            for: incident.severity,
            pendingHeldCount: incident.pendingHeldCount
        )

        return HStack(spacing: 12) {
            timestampCell(incident.latestTimestamp)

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
            .frame(width: widths.process, alignment: .leading)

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
                Label(matches.count == incident.events.count
                      ? L10n.tr(incident.events.count == 1 ? "1 event" : "\(incident.events.count) events", "\(incident.events.count) zdarz.", lang: lang)
                      : L10n.tr("\(matches.count) of \(incident.events.count)", "\(matches.count) z \(incident.events.count)", lang: lang),
                      systemImage: "square.stack.3d.up.fill")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            VStack(alignment: .trailing, spacing: 3) {
                ProtectionStatusBadge(title: incident.severity.badgeText(lang: lang), tint: tint)
                if incident.pendingHeldCount > 0 {
                    ProtectionStatusBadge(title: L10n.tr("Pending (\(incident.pendingHeldCount))", "Oczekujące (\(incident.pendingHeldCount))", lang: lang), tint: TBTheme.warning)
                }
                if resolution != .open || incident.severity >= .elevated {
                    ProtectionStatusBadge(title: resolution.badgeText(lang: lang),
                                          tint: resolution.isResolved ? TBTheme.good : TBTheme.textSecondary, wraps: true)
                }
            }
            .frame(width: widths.status, alignment: .trailing)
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
            guard let primary = matches.first(where: \.isProcessCurrentlyHeld) ?? matches.first else { return }
            selectedEventID = primary.id
            if primary.wasAlerted { coordinator.markVaultAlertViewed(primary.id) }
            coordinator.focusedEventID = nil
        }
        .contextMenu {
            Button {
                investigatedIncident = incident
            } label: {
                Label(
                    L10n.tr("Investigate & Recover…", "Analiza i odzyskiwanie…", lang: lang),
                    systemImage: "magnifyingglass"
                )
            }

            Button {
                exportReport(incident, .json)
            } label: {
                Label(
                    L10n.tr("Export Redacted Report…", "Eksportuj zredagowany raport…", lang: lang),
                    systemImage: "square.and.arrow.up"
                )
            }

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

            Divider()

            if resolution.isResolved {
                Button {
                    coordinator.reopenIncident(incident)
                } label: {
                    Label(
                        L10n.tr("Reopen Investigation", "Wznów analizę", lang: lang),
                        systemImage: "arrow.uturn.backward.circle"
                    )
                }
            } else {
                Button {
                    coordinator.markIncidentResolved(incident)
                } label: {
                    Label(
                        L10n.tr("Mark Incident Resolved", "Oznacz jako rozwiązany", lang: lang),
                        systemImage: "checkmark.circle"
                    )
                }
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
        return HStack(spacing: 12) {
            timestampCell(event.timestamp)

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
            .frame(width: widths.process, alignment: .leading)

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

            VerdictChip(verdict: event.verdict, intervention: event.intervention, isMuted: event.isMuted == true, wraps: true)
                .frame(width: widths.status, alignment: .trailing)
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
                timestampCell(group.latestTimestamp)

                // Disclosure Chevron + Folder Icon + App Name
                HStack(spacing: 8) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10.5, weight: .bold))
                        .foregroundStyle(TBTheme.textSecondary)
                        .frame(width: 12)

                    Image(systemName: isExpanded ? "folder.fill" : "folder")
                        .foregroundStyle(group.isAlertOnlyGroup && !group.isAllMuted ? TBTheme.warning : .secondary)

                    VStack(alignment: .leading, spacing: 1) {
                        Text(group.localizedActorTitle(lang: l10n.activeLanguage))
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(1)
                        Text(group.localizedActorSubtitle(lang: l10n.activeLanguage))
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(
                                (group.isAlertOnlyGroup && !group.isAllMuted)
                                    ? TBTheme.warning
                                    : (group.latestEvent.isRoutineInitialObservation ? TBTheme.accent : TBTheme.textMuted)
                            )
                            .lineLimit(1)
                    }
                }
                .frame(width: widths.process, alignment: .leading)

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

                VStack(alignment: .trailing, spacing: 2) {
                    if group.isAlertOnlyGroup {
                        VerdictChip(
                            verdict: group.latestEvent.verdict,
                            intervention: group.latestEvent.intervention,
                            isMuted: group.isAllMuted
                        )
                    } else {
                        VerdictChip(verdict: .allowed)
                    }
                    Label(L10n.tr("\(group.events.count) items", "\(group.events.count) poz.", lang: l10n.activeLanguage),
                          systemImage: "doc.on.doc.fill")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .frame(width: widths.status, alignment: .trailing)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(
                isGroupSelected
                    ? TBTheme.accent.opacity(0.10)
                    : ((group.isAlertOnlyGroup && !group.isAllMuted) ? TBTheme.warning.opacity(0.04) : Color.clear)
            )
            .contentShape(Rectangle())
            .onTapGesture {
                if isExpanded {
                    expandedFolderIDs.remove(group.id)
                } else {
                    expandedFolderIDs.insert(group.id)
                }
                selectedEventID = group.latestEvent.id
                if group.latestEvent.wasAlerted { coordinator.markVaultAlertViewed(group.latestEvent.id) }
                coordinator.focusedEventID = nil
            }
            .contextMenu {
                eventContextMenu(for: group.latestEvent)
            }
        }
    }

    private func folderChildRow(_ event: AccessEvent, isLast: Bool) -> some View {
        HStack(spacing: 12) {
            timestampCell(event.timestamp)

            // Tree branch indicator
            HStack(spacing: 6) {
                Rectangle()
                    .fill(TBTheme.hairline)
                    .frame(width: 2, height: 22)
                    .padding(.leading, 18)

                Text(isLast ? "└─" : "├─")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)

                let childActorTitle = (event.readerUnconfirmed && event.actor.processName == "Unknown reader")
                    ? L10n.tr("Unknown reader", "Nieznany czytelnik", lang: l10n.activeLanguage)
                    : (event.backgroundServiceName(l10n.activeLanguage) ?? event.actor.processName)
                Text(childActorTitle)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)

                if !(event.readerUnconfirmed && event.actor.pid == 0) {
                    Text("pid \(event.actor.pid)")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)
                }
            }
            .frame(width: widths.process, alignment: .leading)

            HStack(spacing: 5) {
                Image(systemName: "doc.text.fill")
                    .font(.system(size: 10))
                    .foregroundStyle(TBTheme.textMuted)
                Text(AccessEvent.shortTargetLabel(for: event.touchedPath))
                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)
            }

            .frame(maxWidth: .infinity, alignment: .leading)

            Text(event.evidenceLabel(l10n.activeLanguage))
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(event.isRoutineInitialObservation ? TBTheme.accent : TBTheme.textMuted)
                .lineLimit(2)
                .frame(width: widths.status, alignment: .trailing)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 6)
    }

    private func logRow(_ event: AccessEvent) -> some View {
        HStack(spacing: 12) {
            timestampCell(event.timestamp)

            // Actor Icon + Chain
            HStack(spacing: 8) {
                Image(systemName: event.threatKind.symbolName)
                    .foregroundStyle(event.isProcessCurrentlyHeld ? TBTheme.warning : TBTheme.textSecondary)
                    .frame(width: 20)

                VStack(alignment: .leading, spacing: 1) {
                    let rowActorTitle = (event.readerUnconfirmed && event.actor.processName == "Unknown reader")
                        ? L10n.tr("Unknown reader", "Nieznany czytelnik", lang: l10n.activeLanguage)
                        : (event.backgroundServiceName(l10n.activeLanguage) ?? event.actor.displayChain)
                    Text(event.isSelfGuardRecovery ? event.localizedAlertHeadline(lang: l10n.activeLanguage) : rowActorTitle)
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    let rowActorSubtitle = (event.readerUnconfirmed && event.actor.pid == 0)
                        ? (event.isMuted == true
                            ? L10n.tr("Muted by alert rule", "Wyciszono regułą alertów", lang: l10n.activeLanguage)
                            : L10n.tr("Reader exited before identification", "Proces zakończony przed identyfikacją", lang: l10n.activeLanguage))
                        : "pid \(event.actor.pid) · \(event.actor.codeSignature.localizedStatusBadge(lang: l10n.activeLanguage))"
                    Text(event.isSelfGuardNotice && event.actor.pid == 0 ? "Self-Guard" : rowActorSubtitle)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)
                }
            }
            .frame(width: widths.process, alignment: .leading)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(event.evidenceLabel(l10n.activeLanguage))
                        .font(.caption)
                        .foregroundStyle(
                            (event.isRoutineInitialObservation || event.isFirstWorkspaceAccess == true)
                                ? TBTheme.accent
                                : TBTheme.textSecondary
                        )
                        .lineLimit(1)
                        .truncationMode(.tail)
                    let attribution = event.agentAttribution
                    if (event.vaultCategory == .agentWorkspace || attribution.hasRoleSeparationContext),
                       let agentBadge = attribution.agentState.compactBadgeText(lang: l10n.activeLanguage) {
                        Text("· \(agentBadge)")
                            .font(.caption)
                            .foregroundStyle(TBTheme.textMuted)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                }
                Text(event.localizedTargetSummary(lang: l10n.activeLanguage))
                    .font(.system(size: 12.5, weight: .bold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if let transfer = event.transferObservation {
                    Text(transfer.compactRowBadge(lang: l10n.activeLanguage))
                        .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                        .foregroundStyle(transfer.isApprovedDestination ? TBTheme.good : TBTheme.warning)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            VerdictChip(verdict: event.verdict, intervention: event.intervention, isMuted: event.isMuted == true, wraps: true)
                .frame(width: widths.status, alignment: .trailing)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .transition(.move(edge: .top).combined(with: .opacity))
    }

    @ViewBuilder
    private func forensicInspector(for event: AccessEvent, incident: BehavioralIncident? = nil) -> some View {
        if event.isSelfGuardRecovery {
            let lang = l10n.activeLanguage
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Label("Self-Guard", systemImage: "shield.lefthalf.filled").font(.headline)
                    Text(event.localizedAlertHeadline(lang: lang)).font(.title3.bold())
                    Text(event.timestamp.formatted(date: .long, time: .standard)).foregroundStyle(.secondary)
                    Text(event.selfGuardMessage(lang))
                    if let report = event.selfGuardRecovery {
                        inspectorField(L10n.tr("PREVIOUS APP PID", "POPRZEDNI PID APLIKACJI", lang: lang),
                                       String(report.previousPID))
                    }
                    if let json = event.singleEventJSONString() {
                        Button(L10n.tr("Copy Event JSON", "Kopiuj JSON zdarzenia", lang: lang)) {
                            copyToPasteboard(json, feedback: L10n.tr("Copied!", "Skopiowano!", lang: lang))
                        }
                    }
                }
                .textSelection(.enabled)
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        } else {
            accessInspector(for: event, incident: incident)
        }
    }

    private func accessInspector(for event: AccessEvent, incident: BehavioralIncident?) -> some View {
        let lang = l10n.activeLanguage
        let session = sessionPreview?.eventID == event.id ? sessionPreview?.caller : nil
        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    VerdictChip(verdict: event.verdict, intervention: event.intervention)

                    Spacer(minLength: 4)

                    Menu {
                        if let incident {
                            Button(L10n.tr("Investigate & Recover…", "Analiza i odzyskiwanie…", lang: lang)) {
                                investigatedIncident = incident
                            }
                            Button(L10n.tr("Export Redacted Incident JSON…", "Eksportuj zredagowany JSON incydentu…", lang: lang)) {
                                exportReport(incident, .json)
                            }
                            Button(L10n.tr("Copy Investigation Report", "Kopiuj raport analizy incydentu", lang: lang)) {
                                exportReport(incident, .clipboard)
                            }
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

                Text(event.timestamp.formatted(date: .long, time: .standard))
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)

                Text(event.localizedReason(lang: lang))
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
                            coordinator.allowEvent(event, duration: .once, triggerEvent: NSApp.currentEvent)
                        } label: {
                            Label(L10n.tr("Allow Once & Resume (SIGCONT)", "Zezwól raz i wznów (SIGCONT)", lang: lang), systemImage: "play.fill")
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(TBTheme.accent)

                        if event.vaultCategory == .agentWorkspace {
                            let canTimedWorkspace = event.supportsWorkspaceTask(event.agentAttribution)
                            Menu {
                                ForEach([RuleDuration.session, .fiveMinutes, .fifteenMinutes, .oneHour]) { duration in
                                    Button(duration.localizedTitle(lang: lang)) {
                                        coordinator.allowEvent(event, duration: duration, triggerEvent: NSApp.currentEvent)
                                    }
                                }
                            } label: {
                                Label(L10n.tr("Allow Task in Workspace", "Zezwól na zadanie w obszarze", lang: lang),
                                      systemImage: "clock.badge.checkmark")
                                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                    .lineLimit(1)
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .disabled(!canTimedWorkspace)
                        } else if event.hasRepeatApprovalIdentity {
                            if let session {
                                Button {
                                    coordinator.allowEvent(event, duration: .session, triggerEvent: NSApp.currentEvent, expectedSession: session)
                                } label: {
                                    Label(L10n.tr("Allow for This Session (\(session.name))", "Zezwól na tę sesję (\(session.name))", lang: lang),
                                          systemImage: "clock")
                                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                        .frame(maxWidth: .infinity)
                                }
                                .buttonStyle(.bordered)
                                .help(L10n.tr("Same lookup until \(session.name) exits",
                                              "To samo zapytanie do zakończenia procesu \(session.name)", lang: lang))
                            }
                            Button {
                                coordinator.allowEvent(event, duration: .fiveMinutes, triggerEvent: NSApp.currentEvent)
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
                        }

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
                } else if event.canMuteAlert {
                    let localizedVault = event.localizedVaultDisplayName(lang: lang)
                    let shortTarget = AccessEvent.shortTargetLabel(for: event.touchedPath)
                    let hasDistinctTarget = !shortTarget.isEmpty && shortTarget != event.vaultName && shortTarget != localizedVault

                    if coordinator.isEventMuted(event) {
                        Button {
                            coordinator.selectedTab = .rules
                        } label: {
                            Label(L10n.tr("Alert Muted — Manage in Rules", "Alert wyciszony — zarządzaj w Regułach", lang: lang),
                                  systemImage: "bell.slash.fill")
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    } else {
                        Menu {
                            if hasDistinctTarget {
                                Button(L10n.tr("Mute Alert for \(shortTarget)", "Wycisz alert dla \(shortTarget)", lang: lang)) {
                                    coordinator.muteAlert(for: event, scope: .targetPath, triggerEvent: NSApp.currentEvent)
                                }
                            }
                            Button(L10n.tr("Mute All Alert-Only for \(localizedVault)", "Wycisz 'tylko alert' dla \(localizedVault)", lang: lang)) {
                                coordinator.muteAlert(for: event, scope: .vault, triggerEvent: NSApp.currentEvent)
                            }
                        } label: {
                            Label(L10n.tr("Mute Alert-Only Notification", "Wycisz powiadomienie 'tylko alert'", lang: lang),
                                  systemImage: "bell.slash.fill")
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                }

                if event.canManageFutureAccess {
                    if !event.requiresLiveDecision {
                        let actions = AlertActionState(event: event, lang: lang)
                        if actions.canAllowRepeat {
                            Menu {
                                ApprovalMenuItems(event: event, lang: lang, actionState: actions, session: session,
                                                  onSession: { expected in
                                    guard let current = coordinator.accessLog.first(where: { $0.id == event.id }),
                                          current.canManageFutureAccess, !current.requiresLiveDecision else { return }
                                    coordinator.allowEvent(current, duration: .session, triggerEvent: NSApp.currentEvent,
                                                           expectedSession: expected)
                                }) { duration, allVaults in
                                    guard let current = coordinator.accessLog.first(where: { $0.id == event.id }),
                                          current.canManageFutureAccess, !current.requiresLiveDecision else { return }
                                    coordinator.allowEvent(current, duration: duration, applyToAllVaults: allVaults, triggerEvent: NSApp.currentEvent)
                                }
                            } label: {
                                Label(L10n.tr("Allow future access", "Zezwól na przyszły dostęp", lang: lang),
                                      systemImage: "checkmark.shield")
                                    .frame(maxWidth: .infinity)
                            }
                            .help(actions.allowMenuTooltip ?? L10n.tr(
                                "Applies to future requests. Pending decisions stay open.",
                                "Dotyczy przyszłych żądań. Oczekujące decyzje pozostają otwarte.", lang: lang))
                        }
                    }
                    PermanentBlockButton(event: event, lang: lang, coordinator: coordinator)
                }

                if let incident {
                    Divider().overlay(TBTheme.hairline)
                    incidentInspectorSection(incident, lang: lang)
                }

                let nearMisses = coordinator.diagnoseNearMissRules(for: event, lang: lang)
                if !nearMisses.isEmpty {
                    VStack(alignment: .leading, spacing: 5) {
                        Label(
                            L10n.tr("Why existing rule didn't match", "Dlaczego istniejąca reguła nie zadziałała", lang: lang),
                            systemImage: "exclamationmark.shield"
                        )
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(TBTheme.warning)
                        ForEach(nearMisses) { diag in
                            Text("• \(diag.explanation)")
                                .font(.caption)
                                .foregroundStyle(TBTheme.textPrimary)
                                .fixedSize(horizontal: false, vertical: true)
                                .textSelection(.enabled)
                        }
                    }
                    .padding(9)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(TBTheme.warning.opacity(0.11), in: RoundedRectangle(cornerRadius: 8))
                }

                Divider().overlay(TBTheme.hairline)

                inspectorField(
                    L10n.tr("VAULT", "SEJF", lang: lang),
                    "\(event.localizedVaultDisplayName(lang: lang)) (\(event.vaultCategory.localizedTitle(lang: lang)))"
                )
                if let matchedRuleID = event.matchedRuleID {
                    let matchedSummary: String = {
                        if let rule = coordinator.trustRules.first(where: { $0.id == matchedRuleID }) {
                            let scope = rule.vaultID == nil
                                ? L10n.tr("All Vaults", "Wszystkie sejfy", lang: lang)
                                : event.localizedVaultDisplayName(lang: lang)
                            return L10n.tr(
                                "\(rule.action.localizedTitle(lang: lang)) · \(rule.processName) → \(scope) (hits: \(rule.hitCount))",
                                "\(rule.action.localizedTitle(lang: lang)) · \(rule.processName) → \(scope) (dopasowania: \(rule.hitCount))",
                                lang: lang
                            )
                        }
                        return L10n.tr(
                            "Single-use or expired rule (\(matchedRuleID.uuidString.prefix(8)))",
                            "Reguła jednorazowa lub wygasła (\(matchedRuleID.uuidString.prefix(8)))",
                            lang: lang
                        )
                    }()
                    inspectorField(L10n.tr("MATCHED RULE", "DOPASOWANA REGUŁA", lang: lang), matchedSummary)
                }
                inspectorField(L10n.tr("TOUCHED PATH", "ŚCIEŻKA ZASOBU", lang: lang), event.touchedPath)
                inspectorField(L10n.tr("EVIDENCE", "OBSERWACJA", lang: lang), event.evidenceLabel(lang))
                if event.intervention != nil {
                    inspectorField(L10n.tr("OUTCOME", "WYNIK", lang: lang), event.interventionExplanation(lang))
                }
                inspectorField(L10n.tr("DETECTION LAYER", "WARSTWA DETEKCJI", lang: lang), event.detectionLayer)
                inspectorField(L10n.tr("THREAT CLASS", "KLASA ZAGROŻENIA", lang: lang), event.threatKind.localizedTitle(lang: lang))

                if let transfer = event.transferObservation {
                    Divider().overlay(TBTheme.hairline)
                    transferInspectorSection(transfer, lang: lang)
                }

                Divider().overlay(TBTheme.hairline)

                let attribution = event.agentAttribution
                if event.vaultCategory == .agentWorkspace || attribution.hasRoleSeparationContext {
                    inspectorField(
                        L10n.tr("AGENT ATTRIBUTION", "PRZYPISANIE AGENTA", lang: lang),
                        attribution.agentState.displaySummary(lang: lang)
                    )
                    if let app = attribution.application {
                        inspectorField(L10n.tr("APPLICATION", "APLIKACJA", lang: lang), app.summaryLabel(lang: lang))
                    }
                    if let host = attribution.pluginHost {
                        inspectorField(L10n.tr("PLUGIN HOST", "HOST WTYCZEK", lang: lang), host.summaryLabel(lang: lang))
                    }
                    if let term = attribution.terminal {
                        inspectorField(L10n.tr("TERMINAL / SHELL", "TERMINAL / POWŁOKA", lang: lang), term.summaryLabel(lang: lang))
                    }
                    inspectorField(L10n.tr("CHILD PROCESS", "PROCES POTOMNY", lang: lang), attribution.child.summaryLabel(lang: lang))
                    Divider().overlay(TBTheme.hairline)
                }

                if let service = event.backgroundServiceName(lang) {
                    inspectorField(L10n.tr("BACKGROUND SERVICE", "USŁUGA W TLE", lang: lang), service)
                }
                inspectorField(L10n.tr("PROCESS", "PROCES", lang: lang), "\(event.actor.processName) (PID \(event.actor.pid), PPID \(event.actor.ppid))")
                inspectorField(L10n.tr("EXECUTABLE", "PLIK WYKONYWALNY", lang: lang), event.actor.executablePath)
                inspectorField(L10n.tr("PROCESS TREE", "DRZEWO PROCESÓW", lang: lang), event.actor.fullDisplayChainWithPIDs)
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
        .task(id: event.id) {
            let preview = await KeychainSessionPreview.resolve(event)
            if !Task.isCancelled { sessionPreview = preview }
        }
    }

    private func exportReport(_ incident: BehavioralIncident, _ format: InvestigationExport) {
        format.run(incident, coordinator: coordinator, lang: l10n.activeLanguage)
    }

    private func transferInspectorSection(_ transfer: TransferObservation, lang: ResolvedLanguage) -> some View {
        let connected = transfer.isDestinationCurrentlyConnected(in: coordinator.transferDestinationSnapshot)
        let isCurrentlyApproved = transfer.volumeIdentifier.map { coordinator.isTransferDriveApproved(id: $0) } ?? transfer.isApprovedDestination
        let destStateSuffix = connected ? "" : " · " + L10n.tr("Disconnected", "Odłączono", lang: lang)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Label(
                    L10n.tr("Transfer audit", "Audyt transferu", lang: lang),
                    systemImage: transfer.destinationKind.symbolName
                )
                .font(.system(size: 12.5, weight: .bold))
                .foregroundStyle(TBTheme.textPrimary)

                Spacer(minLength: 4)

                ProtectionStatusBadge(
                    title: transfer.confidence.localizedBadge(lang: lang),
                    tint: transfer.confidence == .high ? TBTheme.warning : TBTheme.textSecondary
                )
            }

            inspectorField(L10n.tr("TRANSFER SOURCE", "ŹRÓDŁO TRANSFERU", lang: lang), transfer.sourcePath)
            inspectorField(
                L10n.tr("TRANSFER DESTINATION", "CEL TRANSFERU", lang: lang),
                "\(transfer.destinationDisplayTitle(lang: lang))\(destStateSuffix)\n\(transfer.destinationPath)"
            )
            inspectorField(
                L10n.tr("DELIVERY STATUS", "STAN DOSTARCZENIA", lang: lang),
                transfer.deliveryState.localizedExplanation(destinationKind: transfer.destinationKind, lang: lang)
            )
            inspectorField(
                L10n.tr("CONFIDENCE BASIS", "PODSTAWA PEWNOŚCI", lang: lang),
                transfer.evidenceBasis.localizedExplanation(lang: lang)
            )

            if transfer.destinationKind == .removableMedia, let driveID = transfer.volumeIdentifier, !driveID.isEmpty {
                if isCurrentlyApproved {
                    Button(role: .destructive) {
                        coordinator.revokeApprovedTransferDrive(id: driveID)
                    } label: {
                        Label(
                            L10n.tr("Revoke Approved Drive (\(transfer.destinationLabel))",
                                    "Cofnij zatwierdzenie dysku (\(transfer.destinationLabel))", lang: lang),
                            systemImage: "externaldrive.badge.xmark"
                        )
                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                        .lineLimit(1)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                } else {
                    Button {
                        coordinator.approveTransferDrive(from: transfer, triggerEvent: NSApp.currentEvent)
                    } label: {
                        Label(
                            L10n.tr("Approve Drive (\(transfer.destinationLabel))",
                                    "Zatwierdź dysk (\(transfer.destinationLabel))", lang: lang),
                            systemImage: "externaldrive.badge.checkmark"
                        )
                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                        .lineLimit(1)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
    }

    private func incidentInspectorSection(_ incident: BehavioralIncident, lang: ResolvedLanguage) -> some View {
        let resolution = page.statuses[incident.id] ?? .open
        let tint = incidentTint(
            for: incident.severity,
            pendingHeldCount: incident.pendingHeldCount
        )
        let spanText = String(format: "%.1fs", incident.durationSeconds)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                ProtectionStatusBadge(title: incident.severity.badgeText(lang: lang), tint: tint)
                if resolution != .open {
                    ProtectionStatusBadge(
                        title: resolution.badgeText(lang: lang),
                        tint: resolution.isResolved ? TBTheme.good : TBTheme.warning
                    )
                }
                Spacer(minLength: 2)
                Text(L10n.tr(
                    "Events: \(incident.events.count) · \(spanText)",
                    "\(incident.events.count) zdarz. · \(spanText)",
                    lang: lang
                ))
                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                .foregroundStyle(TBTheme.textSecondary)
                .lineLimit(1)
            }

            Text(incident.severity == .low
                 ? L10n.tr("Related activity", "Powiązana aktywność", lang: lang)
                 : L10n.tr("Correlated incident", "Powiązany incydent", lang: lang))
                .font(.system(size: 13, weight: .bold))
                .foregroundStyle(TBTheme.textPrimary)
            Text(incident.signalSummaryLine(lang: lang))
                .font(.callout)
            if !resolution.isResolved {
                Text(incident.evidenceNote(lang: lang))
                    .font(.caption)
                    .foregroundStyle(TBTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if resolution.isResolved, incident.pendingHeldCount > 0 {
                Text(L10n.tr(
                    "Investigation resolved; process decisions are still pending.",
                    "Analiza zakończona; decyzje dotyczące procesów nadal oczekują.",
                    lang: lang
                ))
                .font(.caption)
                .foregroundStyle(TBTheme.warning)
                .fixedSize(horizontal: false, vertical: true)
            }
            if page.matches(incident).count != incident.events.count {
                Text(L10n.tr("Evidence and copied summary include all events, even those hidden by the filter.",
                             "Dowody i kopiowane podsumowanie obejmują także zdarzenia ukryte przez filtr.", lang: lang))
                    .font(.caption)
                    .foregroundStyle(TBTheme.textSecondary)
            }

            HStack(spacing: 6) {
                Button {
                    investigatedIncident = incident
                } label: {
                    Label(
                        L10n.tr("Investigate…", "Analiza…", lang: lang),
                        systemImage: "magnifyingglass"
                    )
                    .lineLimit(1)
                }
                .controlSize(.small)
                .buttonStyle(.borderedProminent)
                .tint(TBTheme.accent)

                if resolution.isResolved {
                    Button {
                        coordinator.reopenIncident(incident)
                    } label: {
                        Text(L10n.tr("Reopen", "Wznów", lang: lang))
                            .lineLimit(1)
                    }
                    .controlSize(.small)
                } else {
                    Button {
                        coordinator.markIncidentResolved(incident)
                    } label: {
                        Text(L10n.tr("Mark Resolved", "Rozwiąż", lang: lang))
                            .lineLimit(1)
                    }
                    .controlSize(.small)
                    .help(L10n.tr(
                        "Mark resolved without approving any app or resolving active holds",
                        "Oznacz jako rozwiązany bez zatwierdzania aplikacji i bez zmiany wstrzymań",
                        lang: lang
                    ))
                }

                Spacer(minLength: 2)

                Menu {
                    Button(L10n.tr("Export Redacted JSON…", "Eksportuj zredagowany JSON…", lang: lang)) {
                        exportReport(incident, .json)
                    }
                    Button(L10n.tr("Export Redacted Text…", "Eksportuj zredagowany tekst…", lang: lang)) {
                        exportReport(incident, .text)
                    }
                } label: {
                    Image(systemName: "square.and.arrow.up")
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .help(L10n.tr("Export redacted incident report", "Eksportuj zredagowany raport incydentu", lang: lang))
            }

            DisclosureGroup(L10n.tr("Detailed evidence", "Szczegółowe dowody", lang: lang)) {
                if resolution.isResolved {
                    Text(incident.evidenceNote(lang: lang)).font(.caption)
                }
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
        let safeValue = L10n.sanitizeDisplayText(value, allowNewlines: true)
        return VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(label)
                    .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                    .tracking(0.8)
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
                Spacer()
                Button {
                    copyToPasteboard(safeValue, feedback: L10n.tr("Copied!", "Skopiowano!", lang: l10n.activeLanguage))
                } label: {
                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 9))
                        .foregroundStyle(TBTheme.textMuted)
                }
                .buttonStyle(.plain)
                .help(L10n.tr("Copy \(label.lowercased())", "Kopiuj: \(label.lowercased())", lang: l10n.activeLanguage))
            }
            Text(safeValue)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(TBTheme.textPrimary)
                .lineLimit(10)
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
            try? SecureFileIO.writeOwnedRegularFileAtomically(
                data: data,
                to: url,
                mode: 0o600,
                enforceSecureParentMode: nil,
                createParentIfMissing: false,
                allowRootOwnedParent: true
            )
        }
    }

    private static let clockFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        f.timeZone = .autoupdatingCurrent
        return f
    }()

    private static let dayFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = "yyyy-MM-dd"
        return formatter
    }()

    private func timestampCell(_ date: Date) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(Self.dayFormatter.string(from: date))
                .font(.system(size: 10.5, design: .monospaced))
            Text(Self.clockFormatter.string(from: date))
                .font(.system(size: 11.5, weight: .medium, design: .monospaced))
        }
        .foregroundStyle(TBTheme.textSecondary)
        .frame(width: widths.timestamp, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private func watchBaselineBanner(_ suggestions: [WatchBaselineSuggestion], lang: ResolvedLanguage) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Image(systemName: "eye.circle.fill")
                    .foregroundStyle(TBTheme.accent)
                    .font(.system(size: 15))
                Text(
                    L10n.tr(
                        "Suggested owners from Watch Only activity (\(suggestions.count))",
                        "Sugerowani właściciele z trybu Nadzoru (\(suggestions.count))",
                        lang: lang
                    )
                )
                .font(.callout.weight(.semibold))
                .foregroundStyle(TBTheme.textPrimary)
                .lineLimit(1)

                Spacer(minLength: 8)

                if filter != .watched {
                    Button(L10n.tr("Filter Watched", "Filtruj Nadzór", lang: lang)) {
                        filter = .watched
                    }
                    .buttonStyle(.link)
                    .font(.caption.weight(.medium))
                }

                Button {
                    showWatchSuggestions.toggle()
                } label: {
                    Label(
                        showWatchSuggestions
                            ? L10n.tr("Hide", "Ukryj", lang: lang)
                            : L10n.tr("Review", "Przejrzyj", lang: lang),
                        systemImage: showWatchSuggestions ? "chevron.up" : "chevron.down"
                    )
                    .font(.caption.weight(.semibold))
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if showWatchSuggestions {
                Divider().overlay(TBTheme.hairline)
                ForEach(suggestions.prefix(4)) { item in
                    let localizedVault = L10n.localizedVaultName(id: item.vaultID, fallbackName: item.vaultName, lang: lang)
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text("\(item.displaySubject) → \(localizedVault)")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(TBTheme.textPrimary)
                                    .lineLimit(1)
                                if item.observedCount > 1 {
                                    Text("×\(item.observedCount)")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(TBTheme.textMuted)
                                }
                            }
                            Text("\(item.latestEvent.actor.executablePath) · \(item.latestEvent.actor.codeSignature.localizedStatusBadge(lang: lang))")
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        Button(L10n.tr("Inspect", "Pokaż", lang: lang)) {
                            selectedEventID = item.latestEvent.id
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button(L10n.tr("Trust for \(localizedVault)", "Zaufaj dla \(localizedVault)", lang: lang)) {
                            guard let current = coordinator.accessLog.first(where: { $0.id == item.latestEvent.id }),
                                  current.canManageFutureAccess, !current.requiresLiveDecision else { return }
                            coordinator.allowEvent(current, duration: .forever, applyToAllVaults: false, triggerEvent: NSApp.currentEvent)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    .padding(.vertical, 2)
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .tbGlassCard(cornerRadius: 11)
    }
}

private struct PermanentBlockButton: View {
    let event: AccessEvent
    let lang: ResolvedLanguage
    let coordinator: ProtectionCoordinator
    @State private var confirming = false

    var body: some View {
        Button(role: .destructive) {
            confirming = true
        } label: {
            Label(L10n.tr("Block access to this vault…", "Zablokuj dostęp do tego sejfu…", lang: lang),
                  systemImage: "hand.raised")
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.bordered)
        .alert(L10n.tr("Permanently block \(event.actor.processName)?",
                       "Trwale zablokować \(event.actor.processName)?", lang: lang), isPresented: $confirming) {
            Button(L10n.tr("Cancel", "Anuluj", lang: lang), role: .cancel) {}
            Button(L10n.tr("Create Block Rule", "Utwórz regułę blokady", lang: lang), role: .destructive) {
                guard let current = coordinator.accessLog.first(where: { $0.id == event.id }),
                      current.requiresLiveDecision == event.requiresLiveDecision else { return }
                coordinator.denyAndKillEvent(current, createPermanentBlockRule: true)
            }
        } message: {
            Text(event.permanentBlockWarning(lang))
        }
    }
}
