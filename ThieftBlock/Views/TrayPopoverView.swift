import SwiftUI

struct PendingDecisionMenu: View {
    let events: [AccessEvent]
    let lang: ResolvedLanguage
    let select: (AccessEvent) -> Void

    var body: some View {
        let title = L10n.tr("Pending decisions: \(events.count)", "Oczekujące decyzje: \(events.count)", lang: lang)
        if events.count > 1 {
            Menu {
                ForEach(events) { event in
                    Button("PID \(event.actor.pid) · \(event.localizedAlertHeadline(lang: lang))") {
                        select(event)
                    }
                }
            } label: {
                Label(title, systemImage: "pause.circle.fill")
            }
            .menuStyle(.borderedButton)
            .controlSize(.small)
            .fixedSize()
        } else {
            Label(title, systemImage: "pause.circle.fill")
                .foregroundStyle(TBTheme.warning)
                .font(.subheadline.weight(.semibold))
        }
    }
}

public struct TrayPopoverView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @State private var selectedPendingID: UUID?
    let onOpenControlCenter: (ControlCenterTab) -> Void
    let onQuit: () -> Void

    public init(
        coordinator: ProtectionCoordinator,
        onOpenControlCenter: @escaping (ControlCenterTab) -> Void,
        onQuit: @escaping () -> Void
    ) {
        self.coordinator = coordinator
        self.onOpenControlCenter = onOpenControlCenter
        self.onQuit = onQuit
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        let pending = coordinator.pendingHeldEvents
        let selectedPending = pending.first(where: { $0.id == selectedPendingID }) ?? pending.first
        let recent = AccessLogGrouping.recentActivity(events: coordinator.accessLog)
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: coordinator.globalMode == .disabled ? "shield.slash" : "shield.lefthalf.filled")
                    .foregroundStyle(coordinator.globalMode.modeTint)
                    .accessibilityHidden(true)
                Text("ThieftBlock")
                    .font(.headline)
                Spacer()
                HStack(spacing: 6) {
                    Circle()
                        .fill(coordinator.globalMode.modeTint)
                        .frame(width: 7, height: 7)
                        .accessibilityHidden(true)
                    Menu {
                        Picker(L10n.tr("Protection mode", "Tryb ochrony", lang: lang), selection: Binding(
                            get: { coordinator.globalMode },
                            set: { coordinator.requestGlobalProtectionModeChange($0, triggerEvent: NSApp.currentEvent, allowVerifiedMenuSession: true) }
                        )) {
                            ForEach(VaultProtectionMode.allCases) { mode in
                                Text(mode.localizedTitle(lang: lang)).tag(mode)
                            }
                        }
                        .pickerStyle(.inline)
                        .labelsHidden()
                        if !pending.isEmpty {
                            Divider()
                            Text(L10n.tr("Turning off resumes held processes.", "Wyłączenie wznawia wstrzymane procesy.", lang: lang))
                        }
                    } label: {
                        Text(coordinator.globalMode.localizedShortLabel(lang: lang))
                    }
                    .menuStyle(.borderedButton)
                    .controlSize(.regular)
                    .fixedSize()
                    .help(coordinator.globalMode.localizedTitle(lang: lang))
                    .accessibilityLabel(L10n.tr("Protection mode", "Tryb ochrony", lang: lang))
                    .accessibilityValue(coordinator.globalMode.localizedTitle(lang: lang))
                }
            }
            if coordinator.isLearningModeActive {
                HStack(spacing: 8) {
                    Label(
                        L10n.tr("Learning Mode active", "Tryb nauki aktywny", lang: lang),
                        systemImage: "graduationcap.fill"
                    )
                    .font(.callout.weight(.medium))
                    .foregroundStyle(TBTheme.accent)
                    Spacer()
                    Button(L10n.tr("Review…", "Przejrzyj…", lang: lang)) {
                        onOpenControlCenter(.learning)
                    }
                    .controlSize(.small)
                }
            } else if coordinator.isLearningReviewPending {
                let eligibleCount = coordinator.learningSession.eligibleCandidates.count
                HStack(spacing: 8) {
                    Label(
                        L10n.tr(
                            "Learning finished (\(eligibleCount) to review)",
                            "Koniec nauki (do przeglądu: \(eligibleCount))",
                            lang: lang
                        ),
                        systemImage: "checkmark.shield.fill"
                    )
                    .font(.callout.weight(.medium))
                    .foregroundStyle(TBTheme.good)
                    Spacer()
                    Button(L10n.tr("Select Rules…", "Wybierz reguły…", lang: lang)) {
                        onOpenControlCenter(.learning)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
            }
            if let error = coordinator.configurationWarning {
                HStack {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundStyle(coordinator.configurationError == nil ? TBTheme.warning : TBTheme.critical)
                        .lineLimit(3)
                    if coordinator.configurationError == nil {
                        Button(L10n.tr("Review…", "Sprawdź…", lang: lang)) { onOpenControlCenter(.settings) }
                    }
                }
            }
            if let event = selectedPending {
                Divider()
                HStack {
                    PendingDecisionMenu(events: pending, lang: lang) { selectedPendingID = $0.id }
                    Spacer()
                    Text("PID \(event.actor.pid)").font(.caption.monospacedDigit())
                }
                Text(event.localizedAlertHeadline(lang: lang))
                    .lineLimit(3)
                    .truncationMode(.middle)
                HStack {
                    Button(L10n.tr("Details", "Szczegóły", lang: lang)) { open(event) }
                    Spacer()
                    Button(L10n.tr("Allow Once", "Zezwól raz", lang: lang)) {
                        coordinator.allowEvent(event, duration: .once, triggerEvent: NSApp.currentEvent)
                    }
                    Button(L10n.tr("Deny & Kill", "Zablokuj i zakończ", lang: lang), role: .destructive) {
                        coordinator.denyAndKillEvent(event)
                    }
                }
                .controlSize(.small)
                .id(event.id)
            }
            Divider()
            Text(L10n.tr("Recent activity", "Ostatnia aktywność", lang: lang))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
            if recent.isEmpty {
                Text(L10n.tr("No recent activity", "Brak ostatniej aktywności", lang: lang))
                    .foregroundStyle(.secondary)
            }
            ForEach(recent) { event in
                Button {
                    open(event)
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: event.vaultCategory.symbolName)
                            .foregroundStyle(.secondary)
                            .frame(width: 20)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(event.readerUnconfirmed ? event.evidenceLabel(lang) : event.backgroundServiceName(lang) ?? event.actor.effectiveDisplayName)
                                .font(.body.weight(.medium))
                            Text(event.localizedVaultDisplayName(lang: lang))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .lineLimit(1)
                        Spacer(minLength: 4)
                        VStack(alignment: .trailing, spacing: 2) {
                            VerdictChip(verdict: event.verdict, intervention: event.intervention)
                            Text(event.timestamp.formatted(date: Calendar.current.isDateInToday(event.timestamp) ? .omitted : .numeric,
                                                           time: .standard))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .fixedSize()
                        }
                        Image(systemName: "chevron.right").foregroundStyle(.secondary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(event.localizedAlertHeadline(lang: lang))
            }
            Divider()
            HStack {
                Button(L10n.tr("Open", "Otwórz", lang: lang)) {
                    if let event = selectedPending {
                        open(event)
                    } else {
                        onOpenControlCenter(.accessLog)
                    }
                }
                    .buttonStyle(.borderedProminent)
                Button(L10n.tr("Settings…", "Ustawienia…", lang: lang)) { onOpenControlCenter(.settings) }
                    .keyboardShortcut(",")
                Spacer()
                if coordinator.selfGuardEnabled {
                    Button(L10n.tr("Quit", "Zakończ", lang: lang), role: .destructive, action: onQuit)
                        .buttonStyle(.borderedProminent)
                        .tint(TBTheme.critical)
                } else {
                    Button(L10n.tr("Quit", "Zakończ", lang: lang), role: .destructive, action: onQuit)
                        .buttonStyle(.borderedProminent)
                        .tint(TBTheme.critical)
                        .keyboardShortcut("q")
                }
            }
        }
        .padding(16)
        .frame(width: 380)
        .onAppear { coordinator.refreshLegacySettingsWarning() }
    }

    private func open(_ event: AccessEvent) {
        coordinator.focusEventInAccessLog(event.id)
        onOpenControlCenter(.accessLog)
    }
}
