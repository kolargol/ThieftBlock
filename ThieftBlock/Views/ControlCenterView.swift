import SwiftUI

public enum ControlCenterTab: String, CaseIterable, Identifiable, Sendable {
    case accessLog = "Activity"
    case vaults = "Vaults"
    case hardening = "Protection"
    case rules = "Rules"
    case settings = "Settings"

    public var id: String { rawValue }

    public var symbolName: String {
        switch self {
        case .accessLog: return "list.bullet.rectangle"
        case .vaults: return "lock.square.stack"
        case .hardening: return "shield.lefthalf.filled"
        case .rules: return "checklist"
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
                ForEach(ControlCenterTab.allCases) { tab in
                    Label {
                        HStack {
                            Text(tab.localizedTitle(lang: lang))
                                .font(.body.weight(coordinator.selectedTab == tab ? .semibold : .regular))
                            if tab == .accessLog && !coordinator.pendingHeldEvents.isEmpty {
                                Spacer(minLength: 2)
                                Text("\(coordinator.pendingHeldEvents.count)")
                                    .font(.caption.weight(.semibold))
                                    .padding(.horizontal, 5)
                                    .background(TBTheme.warning.opacity(0.18), in: Capsule())
                                    .accessibilityLabel(L10n.tr("Pending decisions: \(coordinator.pendingHeldEvents.count)",
                                                                 "Oczekujące decyzje: \(coordinator.pendingHeldEvents.count)", lang: lang))
                            }
                        }
                    } icon: {
                        Image(systemName: tab.symbolName)
                            .foregroundStyle(Color(nsColor: .secondaryLabelColor))
                    }
                    .foregroundStyle(Color(nsColor: .labelColor))
                    .tag(tab)
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 156, ideal: 184, max: 220)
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
                if let error = coordinator.configurationError {
                    Label(error, systemImage: "exclamationmark.shield.fill")
                        .foregroundStyle(TBTheme.critical)
                        .padding(8)
                }
                switch coordinator.selectedTab {
                case .accessLog: LiveAccessLogView(coordinator: coordinator)
                case .vaults: VaultsView(coordinator: coordinator)
                case .hardening: HardeningAndIdentityView(coordinator: coordinator)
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
}
