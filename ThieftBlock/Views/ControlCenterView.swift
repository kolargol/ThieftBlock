import SwiftUI

public enum ControlCenterTab: String, CaseIterable, Identifiable, Sendable {
    case accessLog = "Activity"
    case hardening = "Protection"
    case vaults = "Vaults"
    case rules = "Rules"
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
        case .vaults, .rules, .workspaces, .transfers: return .access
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
                    Label(coordinator.globalMode.localizedShortLabel(lang: lang),
                          systemImage: coordinator.globalMode == .disabled ? "shield.slash" : "shield")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
            }
        } detail: {
            VStack(spacing: 0) {
                if let error = coordinator.configurationWarning {
                    Label(error, systemImage: "exclamationmark.shield.fill")
                        .foregroundStyle(TBTheme.critical)
                        .padding(8)
                }
                switch coordinator.selectedTab {
                case .accessLog: LiveAccessLogView(coordinator: coordinator)
                case .vaults: VaultsView(coordinator: coordinator)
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
        .frame(minWidth: 1160, minHeight: 600)
    }

    private func sidebarRow(_ tab: ControlCenterTab, lang: ResolvedLanguage) -> some View {
        let count = switch tab {
        case .accessLog: coordinator.pendingHeldEvents.count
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
