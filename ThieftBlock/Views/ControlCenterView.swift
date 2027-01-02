import SwiftUI

public enum ControlCenterTab: String, CaseIterable, Identifiable, Sendable {
    case accessLog = "Activity"
    case hardening = "Protection"
    case vaults = "Vaults"
    case rules = "Rules"
    case learning = "Learning Mode"
    case workspaces = "AI Workspaces"
    case transfers = "Transfer Audit"
    case permissions = "File Permissions"
    case signatures = "App Signatures"
    case startup = "Startup Items"
    case settings = "Settings"

    public var id: String { rawValue }

    enum Group: CaseIterable {
        case monitoring, access, checks, app

        func title(_ lang: ResolvedLanguage) -> String {
            switch self {
            case .monitoring: return L10n.tr("Monitoring", "Monitorowanie", lang: lang)
            case .access: return L10n.tr("Access & Data", "Dostęp i dane", lang: lang)
            case .checks: return L10n.tr("System Checks", "Kontrola systemu", lang: lang)
            case .app: return L10n.tr("Application", "Aplikacja", lang: lang)
            }
        }
    }

    var group: Group {
        switch self {
        case .accessLog, .hardening: return .monitoring
        case .vaults, .rules, .learning, .workspaces, .transfers: return .access
        case .permissions, .signatures, .startup: return .checks
        case .settings: return .app
        }
    }

    public var symbolName: String {
        switch self {
        case .accessLog: return "list.bullet.rectangle"
        case .vaults: return "lock.square.stack"
        case .hardening: return "shield.lefthalf.filled"
        case .rules: return "checklist"
        case .learning: return "graduationcap"
        case .workspaces: return "folder.badge.gearshape"
        case .transfers: return "externaldrive"
        case .permissions: return "key.horizontal"
        case .signatures: return "checkmark.seal"
        case .startup: return "clock.arrow.circlepath"
        case .settings: return "gearshape"
        }
    }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .accessLog: return "Aktywność"
        case .vaults: return "Sejfy"
        case .hardening: return "Ochrona"
        case .rules: return "Reguły"
        case .learning: return "Tryb nauki"
        case .workspaces: return "Obszary AI"
        case .transfers: return "Audyt transferów"
        case .permissions: return "Uprawnienia plików"
        case .signatures: return "Podpisy aplikacji"
        case .startup: return "Autostart"
        case .settings: return "Ustawienia"
        }
    }
}

public struct ControlCenterView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        NavigationSplitView {
            List(selection: $coordinator.selectedTab) {
                ForEach(ControlCenterTab.Group.allCases, id: \.self) { group in
                    Section(group.title(lang)) {
                        ForEach(ControlCenterTab.allCases.filter { $0.group == group }) { tab in
                            sidebarRow(tab, lang: lang)
                        }
                    }
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 196, ideal: 212, max: 240)
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 8) {
                    if let badge = coordinator.autoUpdateStatus.localizedPendingVersionBadge(lang: lang) {
                        Button(badge) { coordinator.selectedTab = .settings }
                            .buttonStyle(.link)
                    }
                    Label(
                        coordinator.isLearningModeActive
                            ? L10n.tr("Learning Mode", "Tryb nauki", lang: lang)
                            : coordinator.globalMode.localizedShortLabel(lang: lang),
                        systemImage: coordinator.isLearningModeActive
                            ? "graduationcap.fill"
                            : (coordinator.globalMode == .disabled ? "shield.slash" : "shield")
                    )
                        .font(.callout)
                        .foregroundStyle(coordinator.isLearningModeActive ? TBTheme.accent : .secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
            }
        } detail: {
            VStack(spacing: 0) {
                if let error = coordinator.configurationError {
                    Label(error, systemImage: "exclamationmark.shield.fill")
                        .foregroundStyle(TBTheme.critical)
                        .padding(8)
                } else if let warning = coordinator.configurationWarning {
                    LegacySettingsBanner(coordinator: coordinator, warning: warning, lang: lang)
                }
                switch coordinator.selectedTab {
                case .accessLog: LiveAccessLogView(coordinator: coordinator)
                case .vaults: VaultsView(coordinator: coordinator)
                case .learning: LearningModeView(coordinator: coordinator)
                case .hardening, .workspaces, .transfers, .permissions, .signatures, .startup:
                    HardeningAndIdentityView(coordinator: coordinator)
                        .id(coordinator.selectedTab)
                case .rules, .settings:
                    RulesAndSettingsView(coordinator: coordinator)
                        .id(coordinator.selectedTab)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(TBTheme.canvas)
        }
        .navigationTitle("ThieftBlock")
        .onAppear { coordinator.refreshLegacySettingsWarning() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            coordinator.refreshLegacySettingsWarning()
        }
        .frame(minWidth: 1160, minHeight: 600)
    }

    private func sidebarRow(_ tab: ControlCenterTab, lang: ResolvedLanguage) -> some View {
        let count = switch tab {
        case .accessLog: coordinator.pendingHeldEvents.count
        case .learning: coordinator.learningSidebarBadgeCount
        case .permissions: coordinator.insecureCredentialsCount
        case .signatures: coordinator.hijackedAppsCount
        case .startup: coordinator.startupChangeCount
        default: 0
        }
        return Label {
            HStack {
                Text(tab.localizedTitle(lang: lang))
                    .font(.body.weight(coordinator.selectedTab == tab ? .semibold : .regular))
                    .lineLimit(1)
                if count > 0 {
                    Spacer(minLength: 2)
                    Text("\(count)")
                        .font(.caption.weight(.semibold))
                        .fixedSize()
                        .padding(.horizontal, 5)
                        .background(TBTheme.warning.opacity(0.18), in: Capsule())
                        .accessibilityLabel(tab == .accessLog
                            ? L10n.tr("Pending decisions: \(count)", "Oczekujące decyzje: \(count)", lang: lang)
                            : L10n.tr("Needs review: \(count)", "Do sprawdzenia: \(count)", lang: lang))
                }
            }
        } icon: {
            Image(systemName: tab.symbolName)
        }
        .tag(tab)
    }
}

private struct LegacySettingsBanner: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    let warning: String
    let lang: ResolvedLanguage
    @State private var confirmingArchive = false
    @State private var archiveError: String?

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.shield.fill").foregroundStyle(TBTheme.warning)
            VStack(alignment: .leading, spacing: 6) {
                Text(warning).font(.headline)
                Text(L10n.tr("Your signed settings are active. Review the old config.json and recreate only the vaults and rules you trust.",
                             "Podpisane ustawienia są aktywne. Sprawdź stary plik config.json i odtwórz tylko zaufane sejfy i reguły.", lang: lang))
                HStack {
                    Button(L10n.tr("Show Old File in Finder", "Pokaż stary plik w Finderze", lang: lang)) {
                        coordinator.refreshLegacySettingsWarning()
                        if coordinator.hasUnsignedLegacySettings {
                            NSWorkspace.shared.activateFileViewerSelecting([coordinator.legacySettingsURL])
                        }
                    }
                    Button(ControlCenterTab.vaults.localizedTitle(lang: lang)) { coordinator.selectedTab = .vaults }
                    Button(ControlCenterTab.rules.localizedTitle(lang: lang)) { coordinator.selectedTab = .rules }
                    Spacer()
                    Button(L10n.tr("Archive Old File…", "Archiwizuj stary plik…", lang: lang)) {
                        confirmingArchive = true
                    }
                }
                if let archiveError { Text(archiveError).foregroundStyle(TBTheme.critical) }
            }
        }
        .padding(12)
        .background(TBTheme.warning.opacity(0.08))
        .alert(L10n.tr("Archive previous settings?", "Zarchiwizować poprzednie ustawienia?", lang: lang),
               isPresented: $confirmingArchive) {
            Button(L10n.tr("Cancel", "Anuluj", lang: lang), role: .cancel) {}
            Button(L10n.tr("Archive and Show in Finder", "Archiwizuj i pokaż w Finderze", lang: lang)) {
                do {
                    if let backup = try coordinator.archiveLegacySettings() {
                        NSWorkspace.shared.activateFileViewerSelecting([backup])
                    }
                } catch {
                    archiveError = L10n.tr("Couldn’t archive the old file. ", "Nie udało się zarchiwizować starego pliku. ", lang: lang) + error.localizedDescription
                }
            }
        } message: {
            Text(L10n.tr("ThieftBlock will rename the unsigned config.json in the same folder and clear this warning. Your current settings will stay unchanged. No rules will be imported.",
                         "ThieftBlock zmieni nazwę niepodpisanego pliku config.json w tym samym folderze i usunie ostrzeżenie. Bieżące ustawienia pozostaną bez zmian. Reguły nie zostaną zaimportowane.", lang: lang))
        }
    }
}
