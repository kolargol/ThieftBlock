import AppKit
import ServiceManagement
import SwiftUI

public struct RulesAndSettingsView: View {
    @ObservedObject var coordinator: ProtectionCoordinator

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Rules & macOS Security Engine")
                        .font(.system(size: 23, weight: .bold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text("Manage trust exceptions, macOS EndpointSecurity / VNode / libproc hooks, and tray startup behavior")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                }

                // 1. macOS Native Defense Engine Status
                engineLayersCard

                // 2. Global Protection Mode & Tray Preferences
                preferencesCard

                // 3. Active User Trust & Deny Rules
                trustRulesCard
            }
            .padding(24)
        }
    }

    private var engineLayersCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("MACOS NATIVE PROTECTION LAYERS")
                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                .tracking(1.0)
                .foregroundStyle(TBTheme.textMuted)

            layerRow(
                icon: "cpu.fill",
                title: "Apple EndpointSecurity Framework (ES_EVENT_TYPE_AUTH_OPEN)",
                detail: coordinator.endpointSecurityStatus.displayTitle,
                badge: coordinator.endpointSecurityStatus.isKernelBlockingActive ? "KERNEL PRE-OPEN" : "READY",
                tint: coordinator.endpointSecurityStatus.isKernelBlockingActive ? TBTheme.good : TBTheme.accent
            )
            Divider().overlay(TBTheme.hairline)

            layerRow(
                icon: "terminal.fill",
                title: "XNU EVFILT_PROC Fork/Exec + Script & Symlink Analyzer + APFS Atime Sentinel",
                detail: "Intercepts sub-millisecond shell commands (cat ~/.ssh/key), scripts, symlinks & builtin redirections",
                badge: coordinator.globalMode == .disabled ? "PAUSED" : "ACTIVE",
                tint: coordinator.globalMode == .disabled ? TBTheme.textMuted : TBTheme.good
            )
            Divider().overlay(TBTheme.hairline)

            layerRow(
                icon: "waveform.path.ecg.rectangle.fill",
                title: "Darwin VNode kqueue + libproc FD & CLI Inspector",
                detail: "Real-time EVFILT_VNODE watchers + proc_pidfdinfo vnode attribution + security/osascript CLI guard",
                badge: coordinator.globalMode == .disabled ? "PAUSED" : "ACTIVE",
                tint: coordinator.globalMode == .disabled ? TBTheme.textMuted : TBTheme.good
            )
            Divider().overlay(TBTheme.hairline)

            layerRow(
                icon: "pause.circle.fill",
                title: "POSIX SIGSTOP Process Hold & SIGCONT / SIGKILL Gate",
                detail: "Freezes unauthorized user processes immediately on detection until you click ALLOW or DENY",
                badge: "ARMED",
                tint: TBTheme.good
            )
            Divider().overlay(TBTheme.hairline)

            HStack(spacing: 12) {
                Image(systemName: coordinator.hasFullDiskAccess ? "externaldrive.fill.badge.checkmark" : "externaldrive.fill.badge.exclamationmark")
                    .font(.system(size: 18))
                    .foregroundStyle(coordinator.hasFullDiskAccess ? TBTheme.good : TBTheme.warning)
                    .frame(width: 28)

                VStack(alignment: .leading, spacing: 2) {
                    Text("macOS Full Disk Access (TCC Permission)")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(coordinator.hasFullDiskAccess
                         ? "Granted — Safari & TCC-protected container vaults are directly observable."
                         : "Recommended for monitoring ~/Library/Safari and sandboxed password manager containers.")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                }

                Spacer()

                if !coordinator.hasFullDiskAccess {
                    Button("Open Privacy Settings") {
                        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
                            NSWorkspace.shared.open(url)
                        }
                    }
                    .buttonStyle(.bordered)
                } else {
                    Text("GRANTED")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(TBTheme.good)
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private func layerRow(icon: String, title: String, detail: String, badge: String, tint: Color) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 17))
                .foregroundStyle(tint)
                .frame(width: 28)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(TBTheme.textPrimary)
                Text(detail)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
            }

            Spacer()

            Text(badge)
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundStyle(tint)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 6))
        }
    }

    private var preferencesCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("TRAY & ENFORCEMENT PREFERENCES")
                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                .tracking(1.0)
                .foregroundStyle(TBTheme.textMuted)

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Default Enforcement Policy")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text("Armed freezes unauthorized readers with SIGSTOP and prompts you; Strict kills immediately.")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                }
                Spacer()
                Picker("", selection: Binding(
                    get: { coordinator.globalMode },
                    set: { coordinator.setGlobalProtectionMode($0) }
                )) {
                    ForEach(VaultProtectionMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .labelsHidden()
                .frame(width: 210)
            }

            Divider().overlay(TBTheme.hairline)

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Start ThieftBlock Automatically When macOS Starts")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(coordinator.launchAtLoginStatusNote)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(coordinator.launchAtLoginEnabled ? TBTheme.good : TBTheme.textSecondary)
                }
                Spacer()
                Toggle("", isOn: Binding(
                    get: { coordinator.launchAtLoginEnabled },
                    set: { coordinator.setLaunchAtLoginEnabled($0) }
                ))
                .toggleStyle(.switch)
                .labelsHidden()
            }

            Divider().overlay(TBTheme.hairline)

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Confirm Before Quitting ThieftBlock")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text("Shows a confirmation prompt before disarming protection and exiting the menu bar tray.")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                }
                Spacer()
                Toggle("", isOn: $coordinator.confirmBeforeQuit)
                    .toggleStyle(.switch)
                    .labelsHidden()
            }

            Divider().overlay(TBTheme.hairline)

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Automatically Download & Install Signed Updates")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(coordinator.autoUpdateStatus.summaryText)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(updateStatusTint)
                    Text("Feed: \(coordinator.updateManifestFeedURLString) · Pinned Developer ID Team 74K56878JF + SHA-256")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                }
                Spacer()

                if case .deferredPendingHeldAlerts = coordinator.autoUpdateStatus {
                    Button("Install & Restart") {
                        coordinator.installStagedUpdateNow()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                } else if case .readyToInstall = coordinator.autoUpdateStatus {
                    Button("Install & Restart") {
                        coordinator.installStagedUpdateNow()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                } else {
                    Button("Check Now") {
                        coordinator.checkForUpdates(userInitiated: true)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(coordinator.autoUpdateStatus == .checking)
                }

                Toggle("", isOn: $coordinator.autoUpdateEnabled)
                    .toggleStyle(.switch)
                    .labelsHidden()
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private var updateStatusTint: Color {
        switch coordinator.autoUpdateStatus {
        case .error:
            return TBTheme.critical
        case .upToDate, .readyToInstall, .installing:
            return TBTheme.good
        case .downloading, .verifyingSignature, .updateAvailable, .deferredPendingHeldAlerts:
            return TBTheme.warning
        case .idle, .checking:
            return TBTheme.textSecondary
        }
    }

    private var trustRulesCard: some View {
        let displayRules = coordinator.trustRules.filter { $0.allowedPID == nil }

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("ACTIVE USER ALLOW / DENY RULES (\(displayRules.count))")
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .tracking(1.0)
                    .foregroundStyle(TBTheme.textMuted)
                Spacer()
                if !displayRules.isEmpty {
                    Button("Purge Expired") {
                        coordinator.purgeExpiredRules()
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(TBTheme.accent)
                }
            }

            if displayRules.isEmpty {
                Text("No custom overrides active — only verified vault owner applications and CLI tools are permitted.")
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .padding(.vertical, 10)
            } else {
                ForEach(displayRules) { rule in
                    HStack(spacing: 12) {
                        Text(rule.action.rawValue.uppercased())
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(rule.action == .allow ? TBTheme.good : TBTheme.critical)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background((rule.action == .allow ? TBTheme.good : TBTheme.critical).opacity(0.15), in: RoundedRectangle(cornerRadius: 6))

                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(rule.processName) → \(rule.vaultID ?? "All Vaults")")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(TBTheme.textPrimary)
                            Text(rule.executablePath)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(1)
                        }

                        Spacer()

                        if let exp = rule.expiresAt {
                            Text("Expires \(exp.formatted(date: .omitted, time: .shortened))")
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textMuted)
                        } else {
                            Text("Permanent")
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textMuted)
                        }

                        Button {
                            coordinator.removeTrustRule(id: rule.id)
                        } label: {
                            Image(systemName: "trash")
                                .foregroundStyle(TBTheme.critical)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.vertical, 6)
                    Divider().overlay(TBTheme.hairline)
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }
}
