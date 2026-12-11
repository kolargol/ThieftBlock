import SwiftUI

public struct HardeningAndIdentityView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @State private var lastHardenedBanner: String?

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                // Header
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Identity, Hardening & Tripwires")
                            .font(.system(size: 23, weight: .bold))
                            .foregroundStyle(TBTheme.textPrimary)
                        Text("Cryptographic anti-hijack verification, SSH/cloud permission locking, canary honeypots & persistence watch")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(TBTheme.textSecondary)
                    }
                    Spacer()
                    Button {
                        coordinator.refreshSecurityPosture()
                    } label: {
                        Label("Re-Scan System", systemImage: "arrow.clockwise")
                            .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                    }
                    .buttonStyle(.bordered)
                }

                // 1. Canary Honeypot Tripwire Card
                canaryCard

                // 2. Installed Browser & Password Manager Cryptographic Identity Check
                identityCard

                // 3. Shell & Cloud Credential Hardening (.ssh, .aws, .azure, .gnupg, .kube)
                credentialHardeningCard

                // 4. macOS LaunchAgents & Shell Profile Persistence Watch
                persistenceWatchCard
            }
            .padding(24)
        }
    }

    private var canaryCard: some View {
        HStack(spacing: 16) {
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(TBTheme.critical.opacity(0.16))
                Image(systemName: "sensor.tag.radiowaves.forward.fill")
                    .font(.system(size: 22, weight: .semibold))
                    .foregroundStyle(TBTheme.critical)
            }
            .frame(width: 48, height: 48)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("Canary Honeypot Secret Trap")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(coordinator.isCanaryDeployed ? "ARMED" : "INACTIVE")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(coordinator.isCanaryDeployed ? TBTheme.good : TBTheme.textMuted)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background((coordinator.isCanaryDeployed ? TBTheme.good : Color.white).opacity(0.12), in: Capsule())
                }
                Text("Deploys realistic decoy credentials (`~/.thieftblock-canary/aws_recovery_keys.ini`). Because zero legitimate apps own this file, any infostealer or rogue agent enumerating secrets triggers an instant SIGSTOP freeze.")
                    .font(.system(size: 11.5))
                    .foregroundStyle(TBTheme.textSecondary)
            }

            Spacer()

            Toggle("", isOn: Binding(
                get: { coordinator.isCanaryDeployed },
                set: { coordinator.setCanaryTrapEnabled($0) }
            ))
            .toggleStyle(.switch)
            .labelsHidden()
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14, borderTint: coordinator.isCanaryDeployed ? TBTheme.good.opacity(0.4) : TBTheme.glassBorder)
    }

    private var identityCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("APP IDENTITY & ANTI-HIJACK VERIFICATION", systemImage: "checkmark.seal.fill")
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .tracking(1.0)
                    .foregroundStyle(TBTheme.textMuted)
                Spacer()
                Text("Security.framework SecStaticCode Check")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
            }

            VStack(spacing: 0) {
                ForEach(Array(coordinator.identityReports.enumerated()), id: \.element.id) { idx, report in
                    HStack(spacing: 12) {
                        Image(systemName: report.iconSymbol)
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(healthColor(report.health))
                            .frame(width: 28)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(report.vaultName)
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(TBTheme.textPrimary)
                                Text(report.vendor)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(TBTheme.textMuted)
                            }
                            Text(report.appPath)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(1)
                            if let sha = report.signature.sha256 {
                                Text("SHA-256: \(sha.prefix(24))… · \(report.signature.signingAuthority ?? report.signature.statusBadge)")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(TBTheme.textMuted)
                                    .lineLimit(1)
                            }
                            ForEach(report.issues, id: \.self) { issue in
                                Text("⚠ \(issue)")
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(TBTheme.critical)
                            }
                        }

                        Spacer()

                        Text(report.health.rawValue.uppercased())
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(healthColor(report.health))
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(healthColor(report.health).opacity(0.14), in: RoundedRectangle(cornerRadius: 7))
                            .overlay(
                                RoundedRectangle(cornerRadius: 7)
                                    .strokeBorder(healthColor(report.health).opacity(0.38), lineWidth: 1)
                            )
                    }
                    .padding(.vertical, 10)

                    if idx < coordinator.identityReports.count - 1 {
                        Divider().overlay(TBTheme.hairline)
                    }
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private var credentialHardeningCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("SHELL & CLOUD CREDENTIAL HARDENING (POSIX + BSD IMMUTABLE LOCK)", systemImage: "key.horizontal.fill")
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .tracking(1.0)
                    .foregroundStyle(TBTheme.textMuted)

                Spacer()

                if let banner = lastHardenedBanner {
                    Text(banner)
                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.good)
                }

                Button {
                    let count = coordinator.hardenAllShellCredentials()
                    lastHardenedBanner = "Locked \(count) item\(count == 1 ? "" : "s") to 0700/0600"
                } label: {
                    Label("Harden Permissions (0700/0600)", systemImage: "lock.fill")
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                }
                .buttonStyle(.borderedProminent)
                .tint(TBTheme.accent)
            }

            let existingItems = coordinator.credentialAuditItems.filter(\.exists)
            if existingItems.isEmpty {
                Text("No local shell credential files (~/.ssh, ~/.aws, ~/.azure, ~/.kube, ~/.gnupg) detected yet.")
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .padding(.vertical, 8)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(existingItems.enumerated()), id: \.element.id) { idx, item in
                        HStack(spacing: 12) {
                            Image(systemName: item.isSecure ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(item.isSecure ? TBTheme.good : TBTheme.warning)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.label)
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .foregroundStyle(TBTheme.textPrimary)
                                Text("\(item.path) · \(item.recommendation)")
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(item.isSecure ? TBTheme.textSecondary : TBTheme.warning)
                                    .lineLimit(1)
                            }

                            Spacer()

                            Text("MODE \(item.posixPermissionsOctal)")
                                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                .foregroundStyle(item.isSecure ? TBTheme.good : TBTheme.warning)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))

                            Button {
                                coordinator.toggleImmutableLock(for: item)
                            } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: item.isImmutableLocked ? "lock.shield.fill" : "lock.open")
                                    Text(item.isImmutableLocked ? "Immutable (uchg)" : "Mutable")
                                }
                                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                            }
                            .buttonStyle(.bordered)
                            .tint(item.isImmutableLocked ? TBTheme.good : nil)
                        }
                        .padding(.vertical, 9)

                        if idx < existingItems.count - 1 {
                            Divider().overlay(TBTheme.hairline)
                        }
                    }
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private var persistenceWatchCard: some View {
        let changedCount = coordinator.persistenceEntries.filter(\.isNewlyAddedOrChanged).count

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("AUTOSTART & PERSISTENCE WATCH (LAUNCHAGENTS & SHELL PROFILES)", systemImage: "clock.badge.checkmark.fill")
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .tracking(1.0)
                    .foregroundStyle(TBTheme.textMuted)
                Spacer()
                if changedCount > 0 {
                    Button("Mark \(changedCount) Change\(changedCount == 1 ? "" : "s") Reviewed") {
                        coordinator.acknowledgePersistenceChanges()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(TBTheme.warning)
                    .controlSize(.small)
                } else {
                    Text("\(coordinator.persistenceEntries.count) entries match baseline")
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(TBTheme.good)
                }
            }

            ForEach(coordinator.persistenceEntries.prefix(10)) { entry in
                HStack(spacing: 10) {
                    Image(systemName: entry.isNewlyAddedOrChanged ? "exclamationmark.triangle.fill" : "checkmark.circle")
                        .foregroundStyle(entry.isNewlyAddedOrChanged ? TBTheme.warning : TBTheme.good)
                        .font(.system(size: 12))

                    Text(entry.locationType)
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .frame(width: 130, alignment: .leading)

                    Text(entry.path)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    Spacer()

                    Text(entry.isNewlyAddedOrChanged ? "MODIFIED" : "CLEAR")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(entry.isNewlyAddedOrChanged ? TBTheme.warning : TBTheme.good)
                }
                .padding(.vertical, 3)
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private func healthColor(_ health: IdentityHealth) -> Color {
        switch health {
        case .verified: return TBTheme.good
        case .notInstalled: return TBTheme.textMuted
        case .tamperedOrHijacked: return TBTheme.critical
        }
    }
}
