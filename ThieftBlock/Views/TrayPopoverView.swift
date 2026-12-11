import SwiftUI

public struct TrayPopoverView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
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

    private var statusTint: Color {
        if !coordinator.pendingHeldEvents.isEmpty {
            return TBTheme.warning
        }
        switch coordinator.globalMode {
        case .armedHold, .strictStop: return TBTheme.good
        case .watchOnly: return TBTheme.accent
        case .disabled: return TBTheme.textMuted
        }
    }

    private var statusHeadline: String {
        let heldCount = coordinator.pendingHeldEvents.count
        if heldCount > 0 {
            return "\(heldCount) process\(heldCount == 1 ? "" : "es") held for your verdict"
        }
        switch coordinator.globalMode {
        case .armedHold: return "Armed · Vaults locked to owners"
        case .strictStop: return "Strict · Unauthorized readers auto-stopped"
        case .watchOnly: return "Watch Only · Auditing secret reads"
        case .disabled: return "Protection Paused"
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Header
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(statusTint.opacity(0.16))
                    Image(systemName: coordinator.globalMode == .disabled ? "shield.slash.fill" : "lock.shield.fill")
                        .font(.system(size: 16, weight: .bold))
                        .foregroundStyle(statusTint)
                }
                .frame(width: 34, height: 34)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("thieftblock")
                            .font(.system(size: 15, weight: .bold, design: .rounded))
                            .foregroundStyle(TBTheme.textPrimary)
                            .lineLimit(1)
                        Text("macOS")
                            .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                            .foregroundStyle(TBTheme.textMuted)
                            .lineLimit(1)
                    }
                    Text(statusHeadline)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(statusTint)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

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
                    Text(coordinator.globalMode.shortLabel.uppercased())
                        .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                        .lineLimit(1)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                }
                .menuStyle(.borderedButton)
                .fixedSize()
            }

            // Urgent Held Process Banner (if any process is currently SIGSTOP'd)
            if let held = coordinator.pendingHeldEvents.first {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 6) {
                        PulsingStatusDot(color: TBTheme.warning, size: 7)
                        Text("HELD PROCESS (PID \(held.actor.pid))")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(TBTheme.warning)
                            .lineLimit(1)
                        Spacer()
                        Button("Inspect →") {
                            coordinator.focusEventInAccessLog(held.id)
                            onOpenControlCenter(.accessLog)
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.accent)
                        .fixedSize(horizontal: true, vertical: false)
                    }
                    Text("\(held.actor.displayChain) tried to access \(held.targetSummary)")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(2)

                    HStack(spacing: 8) {
                        Button {
                            coordinator.allowEvent(held, duration: .once, applyToAllVaults: false)
                        } label: {
                            Label("Allow Once", systemImage: "play.fill")
                                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(TBTheme.accent)

                        Button {
                            coordinator.denyAndKillEvent(held, createPermanentBlockRule: false)
                        } label: {
                            Label("Deny & Kill", systemImage: "xmark.octagon.fill")
                                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(TBTheme.critical)
                    }
                }
                .padding(12)
                .tbGlassCard(cornerRadius: 11, borderTint: TBTheme.warning.opacity(0.45))
            }

            // Quick Stats Strip
            HStack(spacing: 8) {
                statTile(
                    value: "\(coordinator.activeProtectedVaultCount)",
                    label: "Vaults Guarded",
                    tint: TBTheme.accent
                ) {
                    onOpenControlCenter(.vaults)
                }
                statTile(
                    value: "\(coordinator.threatsBlockedTodayCount)",
                    label: "Held / Stopped",
                    tint: coordinator.threatsBlockedTodayCount > 0 ? TBTheme.critical : TBTheme.good
                ) {
                    onOpenControlCenter(.accessLog)
                }
                statTile(
                    value: coordinator.isCanaryDeployed ? "ON" : "OFF",
                    label: "Canary Trap",
                    tint: coordinator.isCanaryDeployed ? TBTheme.good : TBTheme.textSecondary
                ) {
                    onOpenControlCenter(.hardening)
                }
            }

            // Live Mini Access Log (clean header without redundant "Full Log" button)
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("LIVE ACCESS LOG")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .tracking(1.0)
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)
                    Spacer()
                    if !coordinator.accessLog.isEmpty {
                        Text("\(coordinator.accessLog.count) event\(coordinator.accessLog.count == 1 ? "" : "s")")
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(TBTheme.textMuted)
                            .lineLimit(1)
                    }
                }

                if coordinator.accessLog.isEmpty {
                    VStack(spacing: 6) {
                        Image(systemName: "waveform.path.ecg")
                            .font(.system(size: 18))
                            .foregroundStyle(TBTheme.textMuted)
                        Text("Watching browsers, password vaults, Keychain & shell keys…")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(TBTheme.textSecondary)
                            .lineLimit(1)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 22)
                    .tbGlassCard(cornerRadius: 10)
                } else {
                    let groupedPreview = Array(AccessLogGrouping.group(events: coordinator.accessLog).prefix(6))
                    VStack(spacing: 0) {
                        ForEach(Array(groupedPreview.enumerated()), id: \.element.id) { idx, item in
                            switch item {
                            case .single(let entry):
                                HStack(spacing: 8) {
                                    Text(Self.shortClock(entry.timestamp))
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(TBTheme.textMuted)
                                        .fixedSize(horizontal: true, vertical: false)

                                    Text(entry.actor.effectiveDisplayName)
                                        .font(.system(size: 11.5, weight: .semibold))
                                        .foregroundStyle(TBTheme.textPrimary)
                                        .lineLimit(1)

                                    Text(entry.vaultName)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(TBTheme.textSecondary)
                                        .lineLimit(1)

                                    Spacer(minLength: 6)

                                    VerdictChip(verdict: entry.verdict)
                                }
                                .padding(.horizontal, 11)
                                .padding(.vertical, 7)
                                .contentShape(Rectangle())
                                .onTapGesture {
                                    coordinator.focusEventInAccessLog(entry.id)
                                    onOpenControlCenter(.accessLog)
                                }

                            case .allowedFolder(let group):
                                HStack(spacing: 8) {
                                    Text(Self.shortClock(group.latestTimestamp))
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(TBTheme.textMuted)
                                        .fixedSize(horizontal: true, vertical: false)

                                    Image(systemName: "folder.fill")
                                        .font(.system(size: 10.5))
                                        .foregroundStyle(TBTheme.good)

                                    Text(group.primaryProcessName)
                                        .font(.system(size: 11.5, weight: .semibold))
                                        .foregroundStyle(TBTheme.textPrimary)
                                        .lineLimit(1)

                                    Text("\(group.events.count)×")
                                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                                        .foregroundStyle(TBTheme.textSecondary)
                                        .lineLimit(1)
                                        .fixedSize(horizontal: true, vertical: false)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.white.opacity(0.08), in: Capsule())

                                    Spacer(minLength: 6)

                                    VerdictChip(verdict: .allowed)
                                }
                                .padding(.horizontal, 11)
                                .padding(.vertical, 7)
                                .contentShape(Rectangle())
                                .onTapGesture {
                                    coordinator.focusEventInAccessLog(group.latestEvent.id)
                                    onOpenControlCenter(.accessLog)
                                }
                            }

                            if idx < groupedPreview.count - 1 {
                                Divider().overlay(TBTheme.hairline)
                            }
                        }
                    }
                    .tbGlassCard(cornerRadius: 10)
                }
            }

            Divider().overlay(TBTheme.hairline)

            // Footer Actions — single-line locked across generous 460pt width so words never wrap
            HStack(spacing: 8) {
                Button {
                    onOpenControlCenter(.accessLog)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "macwindow")
                        Text("Control Center")
                            .lineLimit(1)
                    }
                    .font(.system(size: 11.5, weight: .semibold))
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(TBTheme.accent.opacity(0.22), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .strokeBorder(TBTheme.accent.opacity(0.48), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
                .foregroundStyle(TBTheme.textPrimary)

                Button {
                    coordinator.runLiveProtectionSelfTest()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "bolt.shield.fill")
                        Text("Self-Test")
                            .lineLimit(1)
                    }
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .foregroundStyle(TBTheme.textSecondary)

                Button {
                    coordinator.setLaunchAtLoginEnabled(!coordinator.launchAtLoginEnabled)
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: coordinator.launchAtLoginEnabled ? "checkmark.circle.fill" : "circle")
                            .foregroundStyle(coordinator.launchAtLoginEnabled ? TBTheme.good : TBTheme.textMuted)
                        Text("Autostart")
                            .lineLimit(1)
                    }
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(
                        (coordinator.launchAtLoginEnabled ? TBTheme.good : Color.white).opacity(0.08),
                        in: RoundedRectangle(cornerRadius: 8)
                    )
                }
                .buttonStyle(.plain)
                .foregroundStyle(coordinator.launchAtLoginEnabled ? TBTheme.textPrimary : TBTheme.textSecondary)
                .help("Start ThieftBlock automatically when macOS logs in")

                Spacer(minLength: 6)

                Button(action: onQuit) {
                    Image(systemName: "power")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(TBTheme.textMuted)
                        .frame(width: 30, height: 30)
                        .background(Color.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 7))
                }
                .buttonStyle(.plain)
                .help("Quit ThieftBlock")
            }
        }
        .padding(16)
        .frame(width: 460)
        .background(TBTheme.canvas)
        .preferredColorScheme(.dark)
    }

    private func statTile(value: String, label: String, tint: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 3) {
                Text(value)
                    .font(.system(size: 16, weight: .bold, design: .monospaced))
                    .foregroundStyle(tint)
                    .lineLimit(1)
                Text(label)
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 11)
            .padding(.vertical, 8)
            .tbGlassCard(cornerRadius: 9)
        }
        .buttonStyle(.plain)
    }

    private static func shortClock(_ date: Date) -> String {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f.string(from: date)
    }
}

#Preview("Menu Bar Tray Popover") {
    TrayPopoverView(
        coordinator: ProtectionCoordinator(autoStartMonitoring: false),
        onOpenControlCenter: { _ in },
        onQuit: {}
    )
}
