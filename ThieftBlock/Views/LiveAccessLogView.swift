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

public struct LiveAccessLogView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @State private var searchQuery = ""
    @State private var filter: LogFilterKind = .all
    @State private var selectedEventID: UUID?
    @State private var expandedFolderIDs: Set<String> = []
    @State private var groupAllowedFolders = true
    @State private var copiedFeedbackLabel: String?

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    private var filteredEvents: [AccessEvent] {
        coordinator.accessLog.filter { entry in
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

            let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !q.isEmpty else { return true }
            let lang = l10n.activeLanguage
            return entry.actor.processName.lowercased().contains(q)
                || entry.actor.displayChain.lowercased().contains(q)
                || entry.vaultName.lowercased().contains(q)
                || entry.localizedVaultDisplayName(lang: lang).lowercased().contains(q)
                || entry.touchedPath.lowercased().contains(q)
                || entry.verdict.rawValue.lowercased().contains(q)
                || entry.statusLabel(lang).lowercased().contains(q)
                || entry.evidenceLabel(lang).lowercased().contains(q)
                || "\(entry.actor.pid)".contains(q)
        }
    }

    private var displayItems: [AccessLogDisplayItem] {
        if groupAllowedFolders {
            return AccessLogGrouping.group(events: filteredEvents)
        }
        return filteredEvents.map { .single($0) }
    }

    private var selectedEvent: AccessEvent? {
        if let id = selectedEventID,
           let match = filteredEvents.first(where: { $0.id == id }) ?? coordinator.accessLog.first(where: { $0.id == id }) {
            return match
        }
        if let focused = coordinator.focusedEventID,
           let match = coordinator.accessLog.first(where: { $0.id == focused }) {
            return match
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
        let subtitleText = L10n.tr("Today's alerts in this log: \(count) · Alerts do not prove a read was prevented",
                                   "Dzisiejsze alerty w dzienniku: \(count) · Alert nie potwierdza zablokowania odczytu", lang: lang)

        return VStack(alignment: .leading, spacing: 16) {
            // Screen Header (matches antitheft.pro .aw-head)
            HStack(alignment: .center, spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(L10n.tr("Access log", "Dziennik dostępu", lang: lang))
                        .font(.system(size: 23, weight: .bold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text(subtitleText)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.88)
                }

                Spacer(minLength: 8)

                Button {
                    coordinator.runLiveProtectionSelfTest()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "bolt.shield.fill")
                        Text(L10n.tr("Simulate Attack", "Symuluj atak", lang: lang))
                            .lineLimit(1)
                    }
                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                    .fixedSize(horizontal: true, vertical: false)
                    .foregroundStyle(TBTheme.textPrimary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(TBTheme.accent.opacity(0.22), in: RoundedRectangle(cornerRadius: 9))
                    .overlay(
                        RoundedRectangle(cornerRadius: 9)
                            .strokeBorder(TBTheme.accent.opacity(0.5), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)

                // Search Box
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 12))
                        .foregroundStyle(TBTheme.textMuted)
                    TextField(
                        L10n.tr("Search process, vault, PID, path…", "Szukaj procesu, sejfu, PID, ścieżki…", lang: lang),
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
                .background(Color.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 9))
                .overlay(
                    RoundedRectangle(cornerRadius: 9)
                        .strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                )
            }

            // Filter Bar + Folder Grouping Toggle + Export/Clear (single-line locked, never wraps)
            HStack(spacing: 8) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(LogFilterKind.allCases) { kind in
                            Button {
                                filter = kind
                            } label: {
                                Text(kind.localizedTitle(lang: lang))
                                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                                    .lineLimit(1)
                                    .fixedSize(horizontal: true, vertical: false)
                                    .foregroundStyle(filter == kind ? TBTheme.textPrimary : TBTheme.textSecondary)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(
                                        RoundedRectangle(cornerRadius: 7)
                                            .fill(filter == kind ? Color.white.opacity(0.13) : Color.white.opacity(0.03))
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 7)
                                            .strokeBorder(filter == kind ? TBTheme.glassBorder : .clear, lineWidth: 1)
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                Spacer(minLength: 6)

                HStack(spacing: 6) {
                    Button {
                        withAnimation(.snappy(duration: 0.18)) {
                            groupAllowedFolders.toggle()
                            if !groupAllowedFolders {
                                expandedFolderIDs.removeAll()
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: groupAllowedFolders ? "folder.fill" : "list.bullet")
                                .font(.system(size: 10.5))
                            Text(
                                groupAllowedFolders
                                    ? L10n.tr("Grouped Folders", "Grupowanie", lang: lang)
                                    : L10n.tr("Flat List", "Płaska lista", lang: lang)
                            )
                                .lineLimit(1)
                        }
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .fixedSize(horizontal: true, vertical: false)
                        .foregroundStyle(groupAllowedFolders ? TBTheme.good : TBTheme.textSecondary)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(
                            (groupAllowedFolders ? TBTheme.good : Color.white).opacity(0.10),
                            in: RoundedRectangle(cornerRadius: 7)
                        )
                    }
                    .buttonStyle(.plain)
                    .help(
                        L10n.tr(
                            "Group repetitive allowed application accesses into collapsible folder rows",
                            "Grupuj powtarzające się dozwolone odczyty aplikacji w zwijane wiersze folderów",
                            lang: lang
                        )
                    )

                    if !expandedFolderIDs.isEmpty && groupAllowedFolders {
                        Button(L10n.tr("Collapse All", "Zwiń", lang: lang)) {
                            withAnimation(.snappy(duration: 0.18)) {
                                expandedFolderIDs.removeAll()
                            }
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11, design: .monospaced))
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .foregroundStyle(TBTheme.accent)
                    }

                    Text("·").foregroundStyle(TBTheme.textMuted)

                    Button {
                        exportJSON()
                    } label: {
                        Label(L10n.tr("Export JSON", "Eksport JSON", lang: lang), systemImage: "square.and.arrow.up")
                            .font(.system(size: 11, design: .monospaced))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .foregroundStyle(TBTheme.textSecondary)
                    }
                    .buttonStyle(.plain)
                    .disabled(coordinator.accessLog.isEmpty)

                    Text("·").foregroundStyle(TBTheme.textMuted)

                    Button {
                        coordinator.clearAccessLog()
                        expandedFolderIDs.removeAll()
                    } label: {
                        Label(L10n.tr("Clear", "Wyczyść", lang: lang), systemImage: "trash")
                            .font(.system(size: 11, design: .monospaced))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .foregroundStyle(TBTheme.textSecondary)
                    }
                    .buttonStyle(.plain)
                    .disabled(coordinator.accessLog.isEmpty)
                }
                .fixedSize(horizontal: true, vertical: false)
            }

            // Split Main Feed + Forensic Detail Drawer
            HStack(spacing: 14) {
                // Left: Live Feed Panel (.aw-panel--log)
                Group {
                    if displayItems.isEmpty {
                        emptyFeedPlaceholder
                    } else {
                        ScrollViewReader { scrollProxy in
                            ScrollView {
                                LazyVStack(spacing: 0) {
                                    ForEach(Array(displayItems.enumerated()), id: \.element.id) { index, item in
                                        switch item {
                                        case .single(let event):
                                            logRow(event)
                                                .id(event.id)
                                                .background(rowBackground(for: event))
                                                .overlay(alignment: .leading) {
                                                    if selectedEvent?.id == event.id {
                                                        Rectangle()
                                                            .fill(TBTheme.accent)
                                                            .frame(width: 3)
                                                    }
                                                }
                                                .contentShape(Rectangle())
                                                .onTapGesture {
                                                    selectedEventID = event.id
                                                    coordinator.focusedEventID = nil
                                                }
                                                .contextMenu {
                                                    eventContextMenu(for: event)
                                                }

                                        case .allowedFolder(let group):
                                            folderGroupView(group)
                                        }

                                        if index < displayItems.count - 1 {
                                            Divider().overlay(TBTheme.hairline)
                                        }
                                    }
                                }
                                .padding(.vertical, 6)
                            }
                            .onAppear {
                                if let targetID = coordinator.focusedEventID {
                                    applyFocusAndScroll(to: targetID, proxy: scrollProxy)
                                }
                            }
                            .onChange(of: coordinator.focusedEventID) { _, newTargetID in
                                if let targetID = newTargetID {
                                    applyFocusAndScroll(to: targetID, proxy: scrollProxy)
                                }
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .tbGlassCard(cornerRadius: 14)

                // Right: Forensic Event Inspector
                if let inspected = selectedEvent {
                    forensicInspector(for: inspected)
                        .frame(width: 380)
                        .frame(maxHeight: .infinity)
                        .tbGlassCard(cornerRadius: 14)
                }
            }
        }
        .padding(24)
    }

    private func applyFocusAndScroll(to targetID: UUID, proxy: ScrollViewProxy) {
        guard coordinator.accessLog.contains(where: { $0.id == targetID }) else { return }

        // Ensure active filter/search does not hide the event requested by the alert popup's DETAILS button
        if !filteredEvents.contains(where: { $0.id == targetID }) {
            filter = .all
            searchQuery = ""
        }

        // If the event sits inside a grouped allowed folder, expand that folder so the exact row is visible
        if groupAllowedFolders {
            let currentGroups = AccessLogGrouping.group(events: coordinator.accessLog)
            for item in currentGroups {
                if case .allowedFolder(let folder) = item,
                   folder.events.contains(where: { $0.id == targetID }) {
                    expandedFolderIDs.insert(folder.id)
                    break
                }
            }
        }

        selectedEventID = targetID
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
            withAnimation(.snappy(duration: 0.24)) {
                proxy.scrollTo(targetID, anchor: .center)
            }
        }
    }

    private func rowBackground(for event: AccessEvent) -> Color {
        if selectedEvent?.id == event.id {
            return TBTheme.accent.opacity(0.16)
        }
        if event.verdict.isThreat {
            return TBTheme.critical.opacity(0.05)
        }
        return Color.clear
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

    // MARK: - Collapsible Folder Row for Grouped Allowed Application Accesses

    private func folderGroupView(_ group: AllowedAccessGroup) -> some View {
        let isExpanded = expandedFolderIDs.contains(group.id)
        let isGroupSelected = group.events.contains { $0.id == selectedEvent?.id }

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

                    ZStack {
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(TBTheme.good.opacity(0.16))
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .strokeBorder(TBTheme.good.opacity(0.35), lineWidth: 1)
                            )
                        Image(systemName: isExpanded ? "folder.fill.badge.gearshape" : "folder.fill")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(TBTheme.good)
                    }
                    .frame(width: 26, height: 26)

                    VStack(alignment: .leading, spacing: 1) {
                        Text(group.localizedActorTitle(lang: l10n.activeLanguage))
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(1)
                        Text(group.localizedActorSubtitle(lang: l10n.activeLanguage))
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(TBTheme.textMuted)
                            .lineLimit(1)
                    }
                }
                .frame(width: 235, alignment: .leading)

                // Folder Target Summary + File Preview
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(L10n.tr("accessed", "odczytał", lang: l10n.activeLanguage))
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(TBTheme.textSecondary)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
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
                .background(Color.white.opacity(0.07), in: Capsule())
                .overlay(
                    Capsule().strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                )

                VerdictChip(verdict: .allowed)
                    .layoutPriority(1)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(
                isGroupSelected && !isExpanded
                    ? TBTheme.accent.opacity(0.10)
                    : Color.white.opacity(0.02)
            )
            .contentShape(Rectangle())
            .onTapGesture {
                withAnimation(.snappy(duration: 0.18)) {
                    if isExpanded {
                        expandedFolderIDs.remove(group.id)
                    } else {
                        expandedFolderIDs.insert(group.id)
                    }
                }
                selectedEventID = group.latestEvent.id
                coordinator.focusedEventID = nil
            }

            // Expanded Child File Rows inside Folder
            if isExpanded {
                VStack(spacing: 0) {
                    ForEach(Array(group.events.enumerated()), id: \.element.id) { childIdx, childEvent in
                        folderChildRow(childEvent, isLast: childIdx == group.events.count - 1)
                            .id(childEvent.id)
                            .background(
                                selectedEvent?.id == childEvent.id
                                    ? TBTheme.accent.opacity(0.16)
                                    : Color.black.opacity(0.16)
                            )
                            .overlay(alignment: .leading) {
                                if selectedEvent?.id == childEvent.id {
                                    Rectangle()
                                        .fill(TBTheme.accent)
                                        .frame(width: 3)
                                }
                            }
                            .contentShape(Rectangle())
                            .onTapGesture {
                                selectedEventID = childEvent.id
                                coordinator.focusedEventID = nil
                            }
                            .contextMenu {
                                eventContextMenu(for: childEvent)
                            }
                    }
                }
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
                    .fill(TBTheme.good.opacity(0.32))
                    .frame(width: 2, height: 22)
                    .padding(.leading, 18)

                Text(isLast ? "└─" : "├─")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)

                Text(event.actor.processName)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)

                Text("pid \(event.actor.pid)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
            }
            .frame(width: 235, alignment: .leading)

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

            Text(event.detectionLayer)
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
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
                ZStack {
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(
                            (event.verdict.isThreat ? TBTheme.critical : TBTheme.accent)
                                .opacity(0.16)
                        )
                    Image(systemName: event.threatKind.symbolName)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(event.verdict.isThreat ? TBTheme.critical : TBTheme.accent)
                }
                .frame(width: 26, height: 26)

                VStack(alignment: .leading, spacing: 1) {
                    Text(event.actor.displayChain)
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text("pid \(event.actor.pid) · \(event.actor.codeSignature.localizedStatusBadge(lang: l10n.activeLanguage))")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)
                }
            }
            .frame(width: 235, alignment: .leading)

            HStack(spacing: 5) {
                Text(event.evidenceLabel(l10n.activeLanguage))
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text(event.localizedTargetSummary(lang: l10n.activeLanguage))
                    .font(.system(size: 12.5, weight: .bold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            // Inline Quick Controls if Currently Held via SIGSTOP
            if event.isProcessCurrentlyHeld {
                HStack(spacing: 5) {
                    Button(L10n.tr("Allow", "Zezwól", lang: l10n.activeLanguage)) {
                        coordinator.allowEvent(event, duration: .once)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(TBTheme.accent)
                    .controlSize(.mini)

                    Button(L10n.tr("Kill", "Zakończ", lang: l10n.activeLanguage)) {
                        coordinator.denyAndKillEvent(event)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(TBTheme.critical)
                    .controlSize(.mini)
                }
                .fixedSize(horizontal: true, vertical: false)
                .layoutPriority(1)
            }

            VerdictChip(verdict: event.verdict, intervention: event.intervention)
                .layoutPriority(1)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .transition(.move(edge: .top).combined(with: .opacity))
    }

    private func forensicInspector(for event: AccessEvent) -> some View {
        let lang = l10n.activeLanguage
        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    Text(L10n.tr("EVENT FORENSICS", "ANALIZA ZDARZENIA", lang: lang))
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .tracking(1.0)
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)

                    Spacer(minLength: 4)

                    // One-click Copy Details button + quick-copy format menu
                    Button {
                        copyToPasteboard(event.formattedForensicReport(lang: lang), feedback: L10n.tr("Copied!", "Skopiowano!", lang: lang))
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: copiedFeedbackLabel != nil ? "checkmark" : "doc.on.doc")
                                .font(.system(size: 9.5, weight: .bold))
                            Text(copiedFeedbackLabel ?? L10n.tr("Copy", "Kopiuj", lang: lang))
                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                        }
                        .fixedSize(horizontal: true, vertical: false)
                        .foregroundStyle(copiedFeedbackLabel != nil ? TBTheme.good : TBTheme.textPrimary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(
                            (copiedFeedbackLabel != nil ? TBTheme.good : Color.white).opacity(0.10),
                            in: RoundedRectangle(cornerRadius: 6)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 6)
                                .strokeBorder(
                                    copiedFeedbackLabel != nil ? TBTheme.good.opacity(0.45) : TBTheme.glassBorder,
                                    lineWidth: 1
                                )
                        )
                    }
                    .buttonStyle(.plain)
                    .help(L10n.tr("Copy formatted forensic report to clipboard", "Kopiuj sformatowany raport analizy do schowka", lang: lang))

                    Menu {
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
                        Image(systemName: "ellipsis.circle")
                            .font(.system(size: 12))
                            .foregroundStyle(TBTheme.textSecondary)
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                    .help(L10n.tr("More copy options", "Więcej opcji kopiowania", lang: lang))

                    VerdictChip(verdict: event.verdict, intervention: event.intervention)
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
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.good)
                        .lineLimit(3)
                        .truncationMode(.tail)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(TBTheme.good.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                }

                if event.isProcessCurrentlyHeld {
                    VStack(spacing: 6) {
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
        return VStack(spacing: 12) {
            Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                .font(.system(size: 36))
                .foregroundStyle(TBTheme.accent.opacity(0.8))
            Text(L10n.tr("Live Guard Active — No Matching Events Yet", "Ochrona na żywo aktywna — brak pasujących zdarzeń", lang: lang))
                .font(.system(size: 15, weight: .bold))
                .foregroundStyle(TBTheme.textPrimary)
            Text(
                L10n.tr(
                    "Monitoring browser profiles, messaging sessions, wallets, password managers,\nmacOS Keychain, shell credentials and registry tokens.",
                    "Monitorowanie profili przeglądarek, sesji komunikatorów, portfeli, menedżerów haseł,\nPęku kluczy macOS, poświadczeń powłoki i tokenów rejestrów.",
                    lang: lang
                )
            )
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(TBTheme.textSecondary)
                .multilineTextAlignment(.center)

            Button {
                coordinator.runLiveProtectionSelfTest()
            } label: {
                Label(L10n.tr("Run Benign Attack Simulation", "Uruchom bezpieczną symulację ataku", lang: lang), systemImage: "bolt.shield.fill")
                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                    .lineLimit(1)
            }
            .buttonStyle(.borderedProminent)
            .tint(TBTheme.accent)
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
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

    private static func clockString(_ date: Date) -> String {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f.string(from: date)
    }
}
