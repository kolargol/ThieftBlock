import SwiftUI

public struct CriticalAlertCardView: View {
    public let event: AccessEvent
    public let onAllow: (RuleDuration, Bool) -> Void
    public let onDenyKill: (Bool) -> Void
    public let onViewDetails: () -> Void
    public let onDismiss: () -> Void

    public init(
        event: AccessEvent,
        onAllow: @escaping (RuleDuration, Bool) -> Void,
        onDenyKill: @escaping (Bool) -> Void,
        onViewDetails: @escaping () -> Void,
        onDismiss: @escaping () -> Void
    ) {
        self.event = event
        self.onAllow = onAllow
        self.onDenyKill = onDenyKill
        self.onViewDetails = onViewDetails
        self.onDismiss = onDismiss
    }

    private var severityColor: Color {
        event.verdict == .held ? TBTheme.warning : TBTheme.critical
    }

    private var severityLabel: String {
        "CRITICAL · \(event.verdict.badgeText.uppercased())"
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Top Header Bar (matches antitheft.pro .notif-head)
            HStack(spacing: 10) {
                Text("thieftblock")
                    .font(.system(size: 14, weight: .bold, design: .rounded))
                    .foregroundStyle(TBTheme.textPrimary)

                HStack(spacing: 6) {
                    PulsingStatusDot(color: severityColor, size: 7)
                    Text(severityLabel)
                        .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                        .tracking(0.9)
                        .foregroundStyle(severityColor)
                }

                Spacer()

                Text(Self.timeString(event.timestamp))
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)

                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(TBTheme.textSecondary)
                        .frame(width: 24, height: 24)
                        .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 18)
            .padding(.top, 14)

            // Main Body
            VStack(alignment: .leading, spacing: 14) {
                Text(event.alertHeadline)
                    .font(.system(size: 16.5, weight: .bold))
                    .foregroundStyle(TBTheme.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
                if let note = event.resolutionNote {
                    Text(note).font(.caption).foregroundStyle(TBTheme.textSecondary)
                }

                // Actor Card
                HStack(spacing: 12) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .fill(severityColor.opacity(0.14))
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(severityColor.opacity(0.35), lineWidth: 1)
                            )
                        Image(systemName: event.actor.supplyChainManager != nil ? "shippingbox.fill" : "terminal.fill")
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(severityColor)
                    }
                    .frame(width: 38, height: 38)

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(event.actor.displayChain)
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(TBTheme.textPrimary)
                                .lineLimit(1)
                            Text("PID \(event.actor.pid)")
                                .font(.system(size: 10, weight: .medium, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.white.opacity(0.08), in: Capsule())
                        }
                        Text(event.actor.executablePath)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(TBTheme.textSecondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }

                // Facts Table (TOUCHED / TYPE / SIGNING)
                VStack(spacing: 0) {
                    Divider().overlay(TBTheme.hairline)
                    factRow(label: "TOUCHED", icon: event.vaultCategory.symbolName, value: "\(event.vaultName) · \(ProcessInspector.fastLastPathComponent(event.touchedPath))")
                    Divider().overlay(TBTheme.hairline)
                    factRow(label: "TYPE", icon: event.threatKind.symbolName, value: event.threatKind.rawValue)
                    Divider().overlay(TBTheme.hairline)
                    factRow(label: "SIGNING", icon: "checkmark.seal", value: event.actor.codeSignature.statusBadge)
                    Divider().overlay(TBTheme.hairline)
                }
            }
            .padding(.horizontal, 18)
            .padding(.top, 12)
            .padding(.bottom, 14)

            // Action Buttons Row (matches antitheft.pro macOS Held Controls: ALLOW ▾ / DENY ▾ / DETAILS)
            HStack(spacing: 8) {
                Menu {
                    if event.isProcessCurrentlyHeld {
                        Button("Allow Once (Resume Frozen PID \(event.actor.pid))") {
                            onAllow(.once, false)
                        }
                    } else {
                        Button("Allow Next Run Once (30s)") {
                            onAllow(.once, false)
                        }
                    }
                    Button("Allow for 5 Minutes (\(event.vaultName))") {
                        onAllow(.fiveMinutes, false)
                    }
                    Button("Allow for 1 Hour (\(event.vaultName))") {
                        onAllow(.oneHour, false)
                    }
                    Divider()
                    Button("Always Trust \(event.actor.processName) for \(event.vaultName)") {
                        onAllow(.forever, false)
                    }
                    Button("Always Trust \(event.actor.processName) for All Vaults") {
                        onAllow(.forever, true)
                    }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "play.fill")
                            .font(.system(size: 10))
                        Text("ALLOW")
                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }
                .menuStyle(.borderedButton)
                .tint(TBTheme.accent)

                Menu {
                    if event.isProcessCurrentlyHeld {
                        Button("Deny & Kill Process (SIGKILL)") {
                            onDenyKill(false)
                        }
                    }
                    Button(event.isProcessCurrentlyHeld ? "Kill & Permanently Block \(event.actor.processName)" : "Block Future Access by \(event.actor.processName)") {
                        onDenyKill(true)
                    }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "hand.raised.fill")
                            .font(.system(size: 10))
                        Text("DENY")
                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }
                .menuStyle(.borderedButton)
                .tint(TBTheme.critical)

                Button(action: onViewDetails) {
                    HStack(spacing: 4) {
                        Image(systemName: "arrow.up.right")
                            .font(.system(size: 10, weight: .bold))
                        Text("DETAILS")
                            .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    }
                    .foregroundStyle(TBTheme.textPrimary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 15)
        }
        .frame(width: 400)
        .background(
            ZStack {
                TBTheme.canvas
                RadialGradient(
                    colors: [severityColor.opacity(0.20), .clear],
                    center: .topTrailing,
                    startRadius: 10,
                    endRadius: 240
                )
            }
        )
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(severityColor.opacity(0.45), lineWidth: 1.2)
        )
        .shadow(color: .black.opacity(0.55), radius: 24, x: 0, y: 12)
        .preferredColorScheme(.dark)
    }

    private func factRow(label: String, icon: String, value: String) -> some View {
        HStack(spacing: 10) {
            Text(label)
                .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                .tracking(0.8)
                .foregroundStyle(TBTheme.textMuted)
                .frame(width: 60, alignment: .leading)

            Image(systemName: icon)
                .font(.system(size: 11))
                .foregroundStyle(TBTheme.accent)
                .frame(width: 14)

            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(TBTheme.textPrimary)
                .lineLimit(1)
                .truncationMode(.tail)

            Spacer(minLength: 0)
        }
        .padding(.vertical, 7)
    }

    private static func timeString(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter.string(from: date)
    }
}

#Preview("Critical Held Alert") {
    CriticalAlertCardView(
        event: AccessEvent(
            actor: ProcessInfoRecord(
                pid: 4821,
                executablePath: "/usr/bin/python3",
                processName: "python3",
                ancestry: [
                    AncestorProcess(pid: 901, name: "Terminal", executablePath: "/System/Applications/Utilities/Terminal.app"),
                    AncestorProcess(pid: 944, name: "zsh", executablePath: "/bin/zsh")
                ]
            ),
            vaultID: "browser.chrome",
            vaultName: "Google Chrome",
            vaultCategory: .browser,
            touchedPath: "~/Library/Application Support/Google/Chrome/Default/Login Data",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Terminal › zsh › python3 is not an authorized owner of Google Chrome.",
            isProcessCurrentlyHeld: true
        ),
        onAllow: { _, _ in },
        onDenyKill: { _ in },
        onViewDetails: {},
        onDismiss: {}
    )
}
