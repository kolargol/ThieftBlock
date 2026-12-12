import SwiftUI

public enum ControlCenterTab: String, CaseIterable, Identifiable, Sendable {
    case accessLog = "Access Log"
    case vaults = "Protected Vaults"
    case hardening = "Identity & Hardening"
    case settings = "Rules & Engine"

    public var id: String { rawValue }

    public var symbolName: String {
        switch self {
        case .accessLog: return "list.bullet.rectangle.portrait.fill"
        case .vaults: return "lock.shield.fill"
        case .hardening: return "checkmark.seal.fill"
        case .settings: return "slider.horizontal.3"
        }
    }
}

public struct ControlCenterView: View {
    @ObservedObject var coordinator: ProtectionCoordinator

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        ZStack {
            // Ambient glass canvas with radial blooms matching antitheft.pro .aw
            TBTheme.canvas.ignoresSafeArea()
            RadialGradient(
                colors: [TBTheme.accent.opacity(0.14), .clear],
                center: .topLeading,
                startRadius: 20,
                endRadius: 520
            )
            .ignoresSafeArea()

            RadialGradient(
                colors: [
                    (coordinator.pendingHeldEvents.isEmpty ? TBTheme.good : TBTheme.critical).opacity(0.10),
                    .clear
                ],
                center: .bottomTrailing,
                startRadius: 20,
                endRadius: 480
            )
            .ignoresSafeArea()

            VStack(spacing: 0) {
                // Top Navigation Bar (.aw-bar)
                topBar
                Divider().overlay(TBTheme.hairline)

                // Active Screen (fills window frame uniformly without triggering intrinsic window resize)
                ZStack {
                    switch coordinator.selectedTab {
                    case .accessLog:
                        LiveAccessLogView(coordinator: coordinator)
                    case .vaults:
                        VaultsView(coordinator: coordinator)
                    case .hardening:
                        HardeningAndIdentityView(coordinator: coordinator)
                    case .settings:
                        RulesAndSettingsView(coordinator: coordinator)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(minWidth: 1080, minHeight: 640)
        .preferredColorScheme(.dark)
    }

    private var appVersionBadge: String {
        let short = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.0"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"
        return "v\(short) (\(build))"
    }

    private var topBar: some View {
        HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 1) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text("thieftblock")
                        .font(.system(size: 15.5, weight: .bold, design: .rounded))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    Text(appVersionBadge)
                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)

                    if let updateBadge = coordinator.autoUpdateStatus.pendingVersionBadge {
                        Button {
                            coordinator.selectedTab = .settings
                        } label: {
                            Text(updateBadge)
                                .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                                .foregroundStyle(TBTheme.good)
                                .lineLimit(1)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(TBTheme.good.opacity(0.16), in: Capsule())
                        }
                        .buttonStyle(.plain)
                    }
                }
                Text("macOS secrets guard")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                    .lineLimit(1)
            }
            .fixedSize(horizontal: true, vertical: false)

            Spacer(minLength: 10)

            // Navigation Pills — single-line locked so menu titles never wrap
            HStack(spacing: 6) {
                ForEach(ControlCenterTab.allCases) { tab in
                    Button {
                        withAnimation(.snappy(duration: 0.18)) {
                            coordinator.selectedTab = tab
                        }
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: tab.symbolName)
                                .font(.system(size: 11.5))
                            Text(tab.rawValue)
                                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                .lineLimit(1)
                            if tab == .accessLog && !coordinator.pendingHeldEvents.isEmpty {
                                Text("\(coordinator.pendingHeldEvents.count)")
                                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                                    .foregroundStyle(.black)
                                    .lineLimit(1)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background(TBTheme.warning, in: Capsule())
                            }
                        }
                        .fixedSize(horizontal: true, vertical: false)
                        .foregroundStyle(coordinator.selectedTab == tab ? TBTheme.textPrimary : TBTheme.textSecondary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(coordinator.selectedTab == tab ? TBTheme.accent.opacity(0.24) : Color.white.opacity(0.04))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(
                                    coordinator.selectedTab == tab ? TBTheme.accent.opacity(0.55) : TBTheme.hairline,
                                    lineWidth: 1
                                )
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
            .fixedSize(horizontal: true, vertical: false)

            Spacer(minLength: 10)

            // Live Global Protection Mode Pill
            HStack(spacing: 7) {
                PulsingStatusDot(
                    color: coordinator.globalMode == .disabled
                        ? TBTheme.textMuted
                        : (!coordinator.pendingHeldEvents.isEmpty ? TBTheme.warning : TBTheme.good),
                    size: 7
                )
                Menu {
                    ForEach(VaultProtectionMode.allCases) { mode in
                        Button {
                            coordinator.setGlobalProtectionMode(mode)
                        } label: {
                            HStack {
                                Text(mode.rawValue)
                                if coordinator.globalMode == mode {
                                    Image(systemName: "checkmark")
                                }
                            }
                        }
                    }
                } label: {
                    Text(coordinator.globalMode.rawValue)
                        .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                        .lineLimit(1)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
            }
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 11)
            .padding(.vertical, 6)
            .background(Color.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .strokeBorder(TBTheme.glassBorder, lineWidth: 1)
            )
        }
        // Leading 84pt clears the macOS traffic-light window controls cleanly in fullSizeContentView
        .padding(.leading, 84)
        .padding(.trailing, 22)
        .frame(height: 56)
    }
}

#Preview("Control Center") {
    ControlCenterView(
        coordinator: ProtectionCoordinator(autoStartMonitoring: false)
    )
    .frame(width: 1160, height: 720)
}
