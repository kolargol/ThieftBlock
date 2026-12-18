import SwiftUI

public struct TrayPopoverView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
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
        let recent = coordinator.accessLog.lazy.filter { !$0.isProcessCurrentlyHeld }.prefix(3)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("ThieftBlock", systemImage: coordinator.globalMode == .disabled ? "shield.slash" : "shield")
                    .font(.headline)
                Spacer()
                Menu {
                    Picker(L10n.tr("Protection mode", "Tryb ochrony", lang: lang), selection: Binding(
                        get: { coordinator.globalMode },
                        set: { coordinator.setGlobalProtectionMode($0) }
                    )) {
                        ForEach(VaultProtectionMode.allCases) { mode in
                            Text(mode.localizedTitle(lang: lang)).tag(mode)
                        }
                    }
                    .pickerStyle(.inline)
                    if !pending.isEmpty {
                        Divider()
                        Text(L10n.tr("Turning off resumes held processes.", "Wyłączenie wznawia wstrzymane procesy.", lang: lang))
                    }
                } label: {
                    ProtectionStatusBadge(title: coordinator.globalMode.localizedShortLabel(lang: lang),
                                          tint: coordinator.globalMode.modeTint)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .accessibilityLabel(L10n.tr("Protection mode", "Tryb ochrony", lang: lang))
                .accessibilityValue(coordinator.globalMode.localizedTitle(lang: lang))
            }
            if let error = coordinator.configurationError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(TBTheme.critical)
                    .lineLimit(3)
            }
            if let event = pending.first {
                Divider()
                Label(L10n.tr("Pending decisions: \(pending.count)", "Oczekujące decyzje: \(pending.count)", lang: lang),
                      systemImage: "pause.circle.fill")
                    .foregroundStyle(TBTheme.warning)
                    .font(.headline)
                Text(event.localizedAlertHeadline(lang: lang))
                    .lineLimit(3)
                    .truncationMode(.middle)
                HStack {
                    Button(L10n.tr("Details", "Szczegóły", lang: lang)) { open(event) }
                    Spacer()
                    Button(L10n.tr("Allow Once", "Zezwól raz", lang: lang)) {
                        coordinator.allowEvent(event, duration: .once)
                    }
                    Button(L10n.tr("Deny & Kill", "Zablokuj i zakończ", lang: lang), role: .destructive) {
                        coordinator.denyAndKillEvent(event)
                    }
                }
                .controlSize(.small)
            }
            Divider()
            Text(L10n.tr("Recent activity", "Ostatnia aktywność", lang: lang))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
            if recent.isEmpty {
                Text(L10n.tr("No recent activity", "Brak ostatniej aktywności", lang: lang))
                    .foregroundStyle(.secondary)
            }
            ForEach(Array(recent)) { event in
                Button {
                    open(event)
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: event.vaultCategory.symbolName)
                            .foregroundStyle(.secondary)
                            .frame(width: 20)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(event.readerUnconfirmed ? event.evidenceLabel(lang) : event.actor.effectiveDisplayName)
                                .font(.body.weight(.medium))
                            Text(event.localizedVaultDisplayName(lang: lang))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .lineLimit(1)
                        Spacer(minLength: 4)
                        VerdictChip(verdict: event.verdict, intervention: event.intervention)
                        Image(systemName: "chevron.right").foregroundStyle(.secondary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(event.localizedAlertHeadline(lang: lang))
            }
            Divider()
            HStack {
                Button(L10n.tr("Open", "Otwórz", lang: lang)) { onOpenControlCenter(.accessLog) }
                    .buttonStyle(.borderedProminent)
                Button(L10n.tr("Settings…", "Ustawienia…", lang: lang)) { onOpenControlCenter(.settings) }
                    .keyboardShortcut(",")
                Spacer()
                Button(L10n.tr("Quit", "Zakończ", lang: lang), action: onQuit)
                    .keyboardShortcut("q")
            }
        }
        .padding(16)
        .frame(width: 380)
    }

    private func open(_ event: AccessEvent) {
        coordinator.focusEventInAccessLog(event.id)
        onOpenControlCenter(.accessLog)
    }
}
