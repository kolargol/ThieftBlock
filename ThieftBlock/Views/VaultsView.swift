import SwiftUI

public struct VaultsView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @State private var searchText = ""
    @State private var showingAddCustomSheet = false
    @State private var customName = ""
    @State private var customPath = "~/Projects/.env"
    @State private var customOwners = "node, python3"

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    private var filteredVaults: [ProtectedVault] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return coordinator.vaults }
        return coordinator.vaults.filter { v in
            v.name.lowercased().contains(q)
                || v.vendor.lowercased().contains(q)
                || v.category.rawValue.lowercased().contains(q)
                || v.monitoredPaths.contains(where: { $0.lowercased().contains(q) })
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            // Header (matches antitheft.pro "Your vault")
            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Your vault")
                        .font(.system(size: 23, weight: .bold))
                        .foregroundStyle(TBTheme.textPrimary)
                    Text(vaultSummarySubtitle)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                }

                Spacer()

                Button {
                    showingAddCustomSheet = true
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "plus.circle.fill")
                        Text("Protect Custom Secret")
                            .lineLimit(1)
                    }
                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                    .fixedSize(horizontal: true, vertical: false)
                    .foregroundStyle(TBTheme.textPrimary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(TBTheme.accent.opacity(0.22), in: RoundedRectangle(cornerRadius: 9))
                    .overlay(
                        RoundedRectangle(cornerRadius: 9)
                            .strokeBorder(TBTheme.accent.opacity(0.5), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)

                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 12))
                        .foregroundStyle(TBTheme.textMuted)
                    TextField("Search vaults…", text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(TBTheme.textPrimary)
                }
                .padding(.horizontal, 11)
                .frame(width: 220, height: 34)
                .background(Color.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 9))
                .overlay(
                    RoundedRectangle(cornerRadius: 9)
                        .strokeBorder(TBTheme.glassBorder, lineWidth: 1)
                )
            }

            // Grouped Vault List Panel (.aw-panel)
            ScrollView {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(VaultCategory.allCases) { category in
                        let items = filteredVaults.filter { $0.category == category }
                        if !items.isEmpty {
                            groupHeader(title: category.rawValue, symbol: category.symbolName, count: items.count)
                            ForEach(items) { vault in
                                vaultRow(vault)
                            }
                        }
                    }
                }
                .padding(.horizontal, 22)
                .padding(.vertical, 14)
            }
            .tbGlassCard(cornerRadius: 14)
        }
        .padding(24)
        .sheet(isPresented: $showingAddCustomSheet) {
            addCustomVaultSheet
        }
    }

    private var vaultSummarySubtitle: String {
        let browsers = coordinator.vaults.filter { $0.category == .browser && $0.mode != .disabled }.count
        let pms = coordinator.vaults.filter { $0.category == .passwordManager && $0.mode != .disabled }.count
        let shells = coordinator.vaults.filter { $0.category == .shellCredential && $0.mode != .disabled }.count
        return "Guarding \(browsers) browsers, \(pms) password vaults & Keychain, \(shells) shell credential stores"
    }

    private func groupHeader(title: String, symbol: String, count: Int) -> some View {
        HStack(spacing: 8) {
            Image(systemName: symbol)
                .font(.system(size: 11))
                .foregroundStyle(TBTheme.textMuted)
            Text(title.uppercased())
                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                .tracking(1.1)
                .foregroundStyle(TBTheme.textMuted)
            Rectangle()
                .fill(TBTheme.hairline)
                .frame(height: 1)
            Text("\(count)")
                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
        }
        .padding(.top, 16)
        .padding(.bottom, 6)
    }

    private func vaultRow(_ vault: ProtectedVault) -> some View {
        let accent = TBTheme.color(fromHex: vault.accentHex)
        let installed = vault.isInstalled(homeDirectory: coordinator.homeDirectory)
        let existingCount = vault.existingPaths(homeDirectory: coordinator.homeDirectory).count
        let isRecentlyHit = (coordinator.lastHighlightedVaultID == vault.id)

        return HStack(spacing: 14) {
            // App / Vault Icon Badge
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(accent.opacity(0.18))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(isRecentlyHit ? TBTheme.warning : accent.opacity(0.45), lineWidth: isRecentlyHit ? 1.6 : 1)
                    )
                Image(systemName: vault.iconSymbol)
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(accent)
            }
            .frame(width: 38, height: 38)

            // Vault Name & Monitored Paths Metadata
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(vault.name)
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)

                    Text(installed ? "Detected (\(max(existingCount, 1)) path\(existingCount == 1 ? "" : "s"))" : "Pre-guarded")
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .foregroundStyle(installed ? TBTheme.good : TBTheme.textMuted)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background((installed ? TBTheme.good : Color.white).opacity(0.09), in: Capsule())

                    if isRecentlyHit {
                        Text("Attempt intercepted")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(TBTheme.warning)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(TBTheme.warning.opacity(0.14), in: Capsule())
                    }
                }

                Text("\(vault.vendor) · \(vault.monitoredPaths.joined(separator: " · "))")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: 12)

            // Allowed Owner Summary
            Text(ownerSummary(for: vault))
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                .lineLimit(1)
                .frame(maxWidth: 210, alignment: .trailing)

            // Protection Mode Selector
            Menu {
                ForEach(VaultProtectionMode.allCases) { mode in
                    Button {
                        coordinator.setVaultMode(vaultID: vault.id, mode: mode)
                    } label: {
                        HStack {
                            Text(mode.rawValue)
                            if vault.mode == mode {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
                if vault.category == .custom {
                    Divider()
                    Button("Remove Custom Vault", role: .destructive) {
                        coordinator.removeCustomVault(id: vault.id)
                    }
                }
            } label: {
                HStack(spacing: 5) {
                    Circle()
                        .fill(modeTint(vault.mode))
                        .frame(width: 6, height: 6)
                    Text(vault.mode.shortLabel)
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                }
                .frame(width: 86)
            }
            .menuStyle(.borderedButton)
            .fixedSize()
        }
        .padding(.vertical, 10)
        .overlay(alignment: .bottom) {
            Divider().overlay(TBTheme.hairline)
        }
    }

    private func ownerSummary(for vault: ProtectedVault) -> String {
        if vault.category == .canaryTrap {
            return "Zero owners (Tripwire)"
        }
        if !vault.ownerMatcher.allowedTeamIDs.isEmpty {
            return "Team \(vault.ownerMatcher.allowedTeamIDs.sorted().joined(separator: ","))"
        }
        if !vault.ownerMatcher.allowedExecutableNames.isEmpty {
            return "CLI: \(vault.ownerMatcher.allowedExecutableNames.sorted().prefix(3).joined(separator: ", "))"
        }
        if !vault.ownerMatcher.allowedBundleIDPrefixes.isEmpty {
            return vault.ownerMatcher.allowedBundleIDPrefixes[0]
        }
        return "Signed owner only"
    }

    private func modeTint(_ mode: VaultProtectionMode) -> Color {
        switch mode {
        case .armedHold: return TBTheme.good
        case .strictStop: return TBTheme.critical
        case .watchOnly: return TBTheme.accent
        case .disabled: return TBTheme.textMuted
        }
    }

    private var addCustomVaultSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Protect Custom Secret File or Folder")
                .font(.system(size: 17, weight: .bold))
                .foregroundStyle(TBTheme.textPrimary)

            Text("Add a project `.env` file, private certificate directory, or custom vault path to monitor and block unauthorized processes.")
                .font(.system(size: 12))
                .foregroundStyle(TBTheme.textSecondary)

            VStack(alignment: .leading, spacing: 6) {
                Text("DISPLAY NAME")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                TextField("e.g. Production .env Secrets", text: $customName)
                    .textFieldStyle(.roundedBorder)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("PATH (SUPPORTS ~/ EXPANSION)")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                TextField("e.g. ~/Work/myapp/.env", text: $customPath)
                    .textFieldStyle(.roundedBorder)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("ALLOWED OWNER EXECUTABLES (COMMA-SEPARATED, LEAVE EMPTY TO HOLD ALL)")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                TextField("e.g. node, dotenv", text: $customOwners)
                    .textFieldStyle(.roundedBorder)
            }

            HStack {
                Spacer()
                Button("Cancel") {
                    showingAddCustomSheet = false
                }
                Button("Add Protected Secret") {
                    let owners = customOwners.components(separatedBy: ",")
                    coordinator.addCustomVault(name: customName, path: customPath, allowedExecutables: owners)
                    customName = ""
                    showingAddCustomSheet = false
                }
                .buttonStyle(.borderedProminent)
                .disabled(customName.trimmingCharacters(in: .whitespaces).isEmpty || customPath.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(22)
        .frame(width: 460)
        .background(TBTheme.canvas)
        .preferredColorScheme(.dark)
    }
}
