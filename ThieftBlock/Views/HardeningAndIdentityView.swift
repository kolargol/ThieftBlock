import AppKit
import SwiftUI

public struct HardeningAndIdentityView: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @State private var lastHardenedCount: Int?
    @State private var confirmHardening = false
    @State private var selectedRepair: CredentialAuditItem?
    @State private var showAllPersistenceEntries = false
    @State private var searchText = ""
    @State private var needsReviewOnly = false
    @State private var showingAddWorkspaceSheet = false
    @State private var workspaceName = ""
    @State private var workspacePath = ""
    @State private var workspaceInitialMode: VaultProtectionMode = .watchOnly

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        let tab = coordinator.selectedTab
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 14) {
                Text(tab.localizedTitle(lang: lang))
                    .font(.title.bold())
                Spacer()
                if tab == .permissions || tab == .startup {
                    Toggle(tab == .permissions
                           ? L10n.tr("Insecure only", "Tylko niezabezpieczone", lang: lang)
                           : L10n.tr("Changes only", "Tylko zmiany", lang: lang), isOn: $needsReviewOnly)
                        .toggleStyle(.checkbox)
                    HStack {
                        Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                        TextField(L10n.tr("Search name or path…", "Szukaj nazwy lub ścieżki…", lang: lang), text: $searchText)
                            .textFieldStyle(.plain)
                        if !searchText.isEmpty {
                            Button {
                                searchText = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(L10n.tr("Clear search", "Wyczyść wyszukiwanie", lang: lang))
                        }
                    }
                    .padding(.horizontal, 11)
                    .frame(width: 240, height: 34)
                    .background(TBTheme.panel, in: RoundedRectangle(cornerRadius: 9))
                    .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(TBTheme.glassBorder))
                }
                if tab == .hardening || tab.group == .checks {
                    Button {
                        coordinator.refreshSelectedCheck()
                    } label: {
                        Label(tab == .hardening
                              ? L10n.tr("Re-Scan System", "Skanuj ponownie", lang: lang)
                              : L10n.tr("Rescan", "Skanuj ponownie", lang: lang), systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                }
            }
            .padding(.horizontal, 24)
            .padding(.top, 24)

            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    switch tab {
                    case .workspaces: agentWorkspacesCard(lang: lang)
                    case .transfers: transferDestinationsCard(lang: lang)
                    case .signatures: identityCard(lang: lang)
                    case .permissions: credentialHardeningCard(lang: lang)
                    case .startup: persistenceWatchCard(lang: lang)
                    default:
                        protectionControls(lang: lang)
                        canaryCard(lang: lang)
                        EngineStatusView(coordinator: coordinator)
                    }
                }
                .padding(24)
            }
        }
        .onAppear { coordinator.refreshSelectedCheck() }
        .sheet(isPresented: $showingAddWorkspaceSheet, onDismiss: {
            workspaceName = ""
            workspacePath = ""
            workspaceInitialMode = .watchOnly
        }) {
            addAgentWorkspaceSheet(lang: lang)
        }
    }

    private func protectionControls(lang: ResolvedLanguage) -> some View {
        let canaryMode = coordinator.vaults.first { $0.id == "canary.honeypot" }?.mode ?? .armedHold
        let effective = PolicyEngine.resolveEffectiveMode(globalMode: coordinator.globalMode, vaultMode: canaryMode)
        let canTest = effective == .armedHold || effective == .strictStop
        return VStack(alignment: .leading, spacing: 12) {
            Picker(L10n.tr("Protection mode", "Tryb ochrony", lang: lang), selection: Binding(
                get: { coordinator.globalMode },
                set: { coordinator.requestGlobalProtectionModeChange($0, triggerEvent: NSApp.currentEvent) }
            )) {
                ForEach(VaultProtectionMode.allCases) { mode in
                    Text(mode.localizedShortLabel(lang: lang)).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            Text(L10n.tr("Armed asks you to decide. Strict requests termination. Watch Only records activity. Pausing resumes held processes.",
                         "Tryb uzbrojony pyta o decyzję, ścisły żąda zakończenia procesu, a nadzór tylko rejestruje zdarzenia. Pauza wznawia wstrzymane procesy.", lang: lang))
                .foregroundStyle(.secondary)
                .font(.callout)
            Divider()
            HStack {
                Text(canTest
                     ? L10n.tr("Test detection with a harmless process and a decoy file. The decoy stays enabled.", "Sprawdź wykrywanie za pomocą bezpiecznego procesu i pliku przynęty. Przynęta pozostanie włączona.", lang: lang)
                     : L10n.tr("Self-Test requires Armed or Strict protection for the decoy.", "Autotest wymaga trybu uzbrojonego lub ścisłego dla przynęty.", lang: lang))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Spacer()
                Button(L10n.tr("Run Self-Test", "Uruchom autotest", lang: lang)) {
                    coordinator.runLiveProtectionSelfTest()
                }
                .disabled(!canTest)
            }
            if let status = coordinator.canaryStatus {
                Label(status, systemImage: "info.circle")
            }
        }
        .padding(18)
        .tbGlassCard()
    }

    private func agentWorkspacesCard(lang: ResolvedLanguage) -> some View {
        let workspaces = coordinator.agentWorkspaces
        let now = Date()

        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Label(
                    L10n.tr("AI agent workspaces", "Obszary robocze agentów AI", lang: lang),
                    systemImage: "folder.badge.gearshape"
                )
                .font(.headline)
                .lineLimit(1)

                Spacer()

                Button {
                    showingAddWorkspaceSheet = true
                } label: {
                    Label(
                        L10n.tr("Add Workspace", "Dodaj obszar", lang: lang),
                        systemImage: "plus"
                    )
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .lineLimit(1)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .fixedSize(horizontal: true, vertical: false)
            }

            Text(
                L10n.tr(
                    "Watch Only logs first access in Activity without pausing processes. Armed can pause any unexpected process, not just AI agents. Task approvals apply only to this folder, not separate vaults. This is not a sandbox.",
                    "Tryb Tylko nadzór zapisuje pierwszy dostęp w Aktywności bez wstrzymywania procesów. Tryb Uzbrojony może wstrzymać każdy nieoczekiwany proces, nie tylko agenta AI. Zgody dotyczą tylko tego katalogu, nie osobnych sejfów. To nie jest izolowane środowisko.",
                    lang: lang
                )
            )
            .font(.system(size: 11.5))
            .foregroundStyle(TBTheme.textSecondary)
            .fixedSize(horizontal: false, vertical: true)

            if let error = coordinator.workspaceActionError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(TBTheme.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if workspaces.isEmpty {
                Text(
                    L10n.tr(
                        "No agent workspace boundaries configured.",
                        "Brak skonfigurowanych obszarów roboczych agentów.",
                        lang: lang
                    )
                )
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                .padding(.vertical, 4)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(workspaces.enumerated()), id: \.element.id) { idx, workspace in
                        let activeTaskRules = coordinator.trustRules.filter {
                            $0.vaultID == workspace.id && $0.action == .allow && !$0.isExpired(at: now) && $0.allowedPID == nil
                        }.count

                        HStack(spacing: 12) {
                            Image(systemName: "folder.badge.gearshape")
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(TBTheme.accent)
                                .frame(width: 24)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 8) {
                                    Text(workspace.name)
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(TBTheme.textPrimary)
                                        .lineLimit(1)

                                    if activeTaskRules > 0 {
                                        Text(
                                            L10n.tr(
                                                "\(activeTaskRules) active grant\(activeTaskRules == 1 ? "" : "s")",
                                                "Aktywne zgody: \(activeTaskRules)",
                                                lang: lang
                                            )
                                        )
                                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(TBTheme.good)
                                        .lineLimit(1)
                                        .fixedSize(horizontal: true, vertical: false)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(TBTheme.good.opacity(0.12), in: Capsule())
                                    }
                                }
                                Text(workspace.monitoredPaths.joined(separator: " · "))
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(TBTheme.textSecondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            let effectiveMode = PolicyEngine.resolveEffectiveMode(
                                globalMode: coordinator.globalMode,
                                vaultMode: workspace.mode
                            )
                            let isOverriddenByGlobal = effectiveMode != workspace.mode
                            Menu {
                                if isOverriddenByGlobal {
                                    Text(
                                        L10n.tr(
                                            "Active: \(effectiveMode.localizedTitle(lang: lang)) (Global: \(coordinator.globalMode.localizedShortLabel(lang: lang)))",
                                            "Aktywne: \(effectiveMode.localizedTitle(lang: lang)) (Globalnie: \(coordinator.globalMode.localizedShortLabel(lang: lang)))",
                                            lang: lang
                                        )
                                    )
                                    Divider()
                                }
                                ForEach(VaultProtectionMode.allCases) { mode in
                                    Button {
                                        coordinator.setVaultMode(vaultID: workspace.id, mode: mode, triggerEvent: NSApp.currentEvent)
                                    } label: {
                                        HStack {
                                            Text(mode.localizedTitle(lang: lang))
                                            if workspace.mode == mode {
                                                Image(systemName: "checkmark")
                                            }
                                        }
                                    }
                                }
                                Divider()
                                Button(
                                    L10n.tr("Remove Workspace Boundary", "Usuń granicę obszaru", lang: lang),
                                    role: .destructive
                                ) {
                                    coordinator.removeAgentWorkspace(id: workspace.id, triggerEvent: NSApp.currentEvent)
                                }
                            } label: {
                                HStack(spacing: 5) {
                                    Circle()
                                        .fill(effectiveMode.modeTint)
                                        .frame(width: 6, height: 6)
                                    Text(
                                        isOverriddenByGlobal
                                            ? "\(effectiveMode.localizedShortLabel(lang: lang))*"
                                            : workspace.mode.localizedShortLabel(lang: lang)
                                    )
                                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                        .lineLimit(1)
                                }
                                .frame(minWidth: 104)
                            }
                            .menuStyle(.borderedButton)
                            .fixedSize()
                            .help(
                                isOverriddenByGlobal
                                    ? L10n.tr(
                                        "Workspace setting: \(workspace.mode.localizedTitle(lang: lang)) · Overridden by global mode (\(coordinator.globalMode.localizedTitle(lang: lang)))",
                                        "Ustawienie obszaru: \(workspace.mode.localizedTitle(lang: lang)) · Nadpisane przez tryb globalny (\(coordinator.globalMode.localizedTitle(lang: lang)))",
                                        lang: lang
                                    )
                                    : workspace.mode.localizedTitle(lang: lang)
                            )
                        }
                        .padding(.vertical, 9)

                        if idx < workspaces.count - 1 {
                            Divider().overlay(TBTheme.hairline)
                        }
                    }
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private func transferDestinationsCard(lang: ResolvedLanguage) -> some View {
        let snap = coordinator.transferDestinationSnapshot
        let activeTargets = snap.destinations.filter { $0.kind != .systemBackup }
        let mountedIDs = Set(activeTargets.compactMap(\.volumeIdentifier))
        let disconnectedApproved = coordinator.approvedTransferDrives.filter { !mountedIDs.contains($0.id) }

        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Label(
                    L10n.tr("Removable media and cloud sync audit", "Audyt nośników i synchronizacji chmurowej", lang: lang),
                    systemImage: "externaldrive.fill.badge.arrow.right"
                )
                .font(.headline)
                .lineLimit(1)

                Spacer()

                Button {
                    coordinator.refreshTransferDestinations()
                } label: {
                    Label(
                        L10n.tr("Refresh Mounts", "Odśwież nośniki", lang: lang),
                        systemImage: "arrow.clockwise"
                    )
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .lineLimit(1)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .fixedSize(horizontal: true, vertical: false)
            }

            Text(
                L10n.tr(
                    "Observes transfers involving protected vaults and removable drives, network shares or local cloud-sync folders. Local sync-folder writes do not confirm remote upload. Approved drives mark expected backups from authorized readers without disabling vault protection.",
                    "Obserwuje transfery między chronionymi sejfami a nośnikami wymiennymi, udziałami sieciowymi i lokalnymi katalogami synchronizacji. Zapis w katalogu synchronizacji nie potwierdza wysłania w chmurę. Zatwierdzone dyski oznaczają oczekiwane kopie bez wyłączania ochrony sejfów.",
                    lang: lang
                )
            )
            .font(.system(size: 11.5))
            .foregroundStyle(TBTheme.textSecondary)
            .fixedSize(horizontal: false, vertical: true)

            if activeTargets.isEmpty && disconnectedApproved.isEmpty {
                Text(
                    L10n.tr(
                        "No external drives, network shares, or local cloud-sync folders detected.",
                        "Nie wykryto zewnętrznych nośników, udziałów sieciowych ani katalogów synchronizacji.",
                        lang: lang
                    )
                )
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                .padding(.vertical, 4)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(activeTargets.enumerated()), id: \.element.id) { idx, target in
                        let isApproved = snap.isApproved(target)
                        HStack(spacing: 12) {
                            Image(systemName: target.kind.symbolName)
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(isApproved ? TBTheme.good : TBTheme.textSecondary)
                                .frame(width: 24)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 8) {
                                    Text(target.displayName)
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(TBTheme.textPrimary)
                                        .lineLimit(1)

                                    Text(target.kind.localizedTitle(lang: lang))
                                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                                        .foregroundStyle(TBTheme.textSecondary)
                                        .lineLimit(1)
                                        .fixedSize(horizontal: true, vertical: false)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.secondary.opacity(0.09), in: Capsule())
                                }
                                Text((target.rootPath as NSString).abbreviatingWithTildeInPath)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(TBTheme.textSecondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            if target.kind == .removableMedia, let driveID = target.volumeIdentifier, !driveID.isEmpty {
                                if isApproved {
                                    Button {
                                        coordinator.revokeApprovedTransferDrive(id: driveID)
                                    } label: {
                                        Label(
                                            L10n.tr("Approved", "Zatwierdzony", lang: lang),
                                            systemImage: "checkmark.circle.fill"
                                        )
                                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                        .lineLimit(1)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .tint(TBTheme.good)
                                    .fixedSize(horizontal: true, vertical: false)
                                } else {
                                    Button {
                                        coordinator.approveTransferDrive(target, triggerEvent: NSApp.currentEvent)
                                    } label: {
                                        Text(L10n.tr("Approve Drive", "Zatwierdź dysk", lang: lang))
                                            .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                            .lineLimit(1)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .fixedSize(horizontal: true, vertical: false)
                                }
                            } else {
                                ProtectionStatusBadge(
                                    title: L10n.tr("Observed", "Obserwowany", lang: lang),
                                    tint: TBTheme.textMuted
                                )
                            }
                        }
                        .padding(.vertical, 9)

                        if idx < activeTargets.count - 1 || !disconnectedApproved.isEmpty {
                            Divider().overlay(TBTheme.hairline)
                        }
                    }

                    ForEach(Array(disconnectedApproved.enumerated()), id: \.element.id) { idx, drive in
                        HStack(spacing: 12) {
                            Image(systemName: "externaldrive.badge.checkmark")
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(TBTheme.textMuted)
                                .frame(width: 24)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 8) {
                                    Text(drive.displayName)
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(TBTheme.textPrimary)
                                        .lineLimit(1)

                                    Text(L10n.tr("Approved · Disconnected", "Zatwierdzony · Odłączony", lang: lang))
                                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                                        .foregroundStyle(TBTheme.textMuted)
                                        .lineLimit(1)
                                        .fixedSize(horizontal: true, vertical: false)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.secondary.opacity(0.08), in: Capsule())
                                }
                                Text(drive.lastMountPath)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(TBTheme.textMuted)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            Button(role: .destructive) {
                                coordinator.revokeApprovedTransferDrive(id: drive.id)
                            } label: {
                                Text(L10n.tr("Revoke", "Cofnij", lang: lang))
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .lineLimit(1)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .fixedSize(horizontal: true, vertical: false)
                        }
                        .padding(.vertical, 9)

                        if idx < disconnectedApproved.count - 1 {
                            Divider().overlay(TBTheme.hairline)
                        }
                    }
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
    }

    private func addAgentWorkspaceSheet(lang: ResolvedLanguage) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(L10n.tr("Add AI Agent Workspace Boundary", "Dodaj granicę obszaru roboczego agenta AI", lang: lang))
                .font(.system(size: 17, weight: .bold))
                .foregroundStyle(TBTheme.textPrimary)

            Text(
                L10n.tr(
                    "Choose a repository or project folder. Watch Only logs first-access notices without pausing processes. Armed holds unapproved agent commands until you grant a temporary workspace task approval.",
                    "Wybierz katalog repozytorium lub projektu. Tylko nadzór rejestruje pierwszy dostęp bez wstrzymywania procesów. Uzbrojony wstrzymuje niezatwierdzone polecenia agentów do czasu nadania tymczasowej zgody.",
                    lang: lang
                )
            )
            .font(.system(size: 12))
            .foregroundStyle(TBTheme.textSecondary)
            .fixedSize(horizontal: false, vertical: true)

            VStack(alignment: .leading, spacing: 6) {
                Text(L10n.tr("WORKSPACE NAME", "NAZWA OBSZARU ROBOCZEGO", lang: lang))
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                TextField(L10n.tr("e.g. Payments Service Repo", "np. Repozytorium płatności", lang: lang), text: $workspaceName)
                    .textFieldStyle(.roundedBorder)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text(L10n.tr("PROJECT DIRECTORY", "KATALOG PROJEKTU", lang: lang))
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                HStack {
                    TextField(L10n.tr("e.g. ~/Work/payments-service", "np. ~/Work/payments-service", lang: lang), text: $workspacePath)
                        .textFieldStyle(.roundedBorder)
                    Button(L10n.tr("Browse…", "Wybierz…", lang: lang)) {
                        let panel = NSOpenPanel()
                        panel.canChooseFiles = false
                        panel.canChooseDirectories = true
                        panel.allowsMultipleSelection = false
                        panel.showsHiddenFiles = false
                        if panel.runModal() == .OK, let url = panel.url {
                            workspacePath = url.path
                            if workspaceName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                workspaceName = url.lastPathComponent
                            }
                        }
                    }
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text(L10n.tr("INITIAL BOUNDARY MODE", "POCZĄTKOWY TRYB GRANICY", lang: lang))
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                Picker(L10n.tr("Initial mode", "Tryb początkowy", lang: lang), selection: $workspaceInitialMode) {
                    Text(VaultProtectionMode.watchOnly.localizedTitle(lang: lang)).tag(VaultProtectionMode.watchOnly)
                    Text(VaultProtectionMode.armedHold.localizedTitle(lang: lang)).tag(VaultProtectionMode.armedHold)
                    Text(VaultProtectionMode.strictStop.localizedTitle(lang: lang)).tag(VaultProtectionMode.strictStop)
                }
                .labelsHidden()
            }

            if let error = coordinator.workspaceActionError {
                Text(error)
                    .font(.system(size: 11.5))
                    .foregroundStyle(TBTheme.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Spacer()
                Button(L10n.tr("Cancel", "Anuluj", lang: lang)) {
                    showingAddWorkspaceSheet = false
                }
                Button(L10n.tr("Add Workspace", "Dodaj obszar", lang: lang)) {
                    if coordinator.addAgentWorkspace(
                        name: workspaceName,
                        path: workspacePath,
                        mode: workspaceInitialMode
                    ) != nil {
                        showingAddWorkspaceSheet = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    workspaceName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || workspacePath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }
        }
        .padding(22)
        .frame(width: 520)
        .background(TBTheme.canvas)
    }

    private func canaryCard(lang: ResolvedLanguage) -> some View {
        HStack(spacing: 16) {
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color.secondary.opacity(0.1))
                Image(systemName: "sensor.tag.radiowaves.forward.fill")
                    .font(.system(size: 22, weight: .semibold))
                    .foregroundStyle(.secondary)
            }
            .frame(width: 48, height: 48)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(L10n.tr("Decoy credentials", "Plik przynęty", lang: lang))
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                }
                Text(
                    L10n.tr(
                        "Monitors decoy credentials in ~/.thieftblock-canary. Detection is best effort. Watch Only logs activity without stopping processes.",
                        "Monitoruje przynętę w ~/.thieftblock-canary. Wykrycie nie jest gwarantowane. Tryb nadzoru tylko zapisuje zdarzenia.",
                        lang: lang
                    )
                )
                    .font(.system(size: 11.5))
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Toggle(L10n.tr("Decoy credentials", "Plik przynęty", lang: lang), isOn: Binding(
                get: { coordinator.isCanaryDeployed },
                set: { coordinator.setCanaryTrapEnabled($0, triggerEvent: NSApp.currentEvent) }
            ))
            .toggleStyle(.switch)
            .labelsHidden()
        }
        .padding(18)
        .tbGlassCard()
    }

    private func identityCard(lang: ResolvedLanguage) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(
                    L10n.tr("App signatures", "Podpisy aplikacji", lang: lang),
                    systemImage: "checkmark.seal.fill"
                )
                    .font(.headline)
                Spacer()
                if coordinator.isCheckingSignatures {
                    ProgressView().controlSize(.small)
                    Text(L10n.tr("Checking signatures…", "Sprawdzanie podpisów…", lang: lang))
                        .font(.caption)
                } else if let checked = coordinator.lastSignatureCheck {
                    Text(L10n.tr("Checked", "Sprawdzono", lang: lang) + " " + checked.formatted(date: .abbreviated, time: .shortened))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            LazyVStack(spacing: 0) {
                ForEach(Array(coordinator.identityReports.enumerated()), id: \.element.id) { idx, report in
                    HStack(spacing: 12) {
                        Image(systemName: report.iconSymbol)
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(.secondary)
                            .frame(width: 28)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(L10n.localizedVaultName(id: report.id, fallbackName: report.vaultName, lang: lang))
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(TBTheme.textPrimary)
                                    .lineLimit(1)
                                Text(L10n.localizedVaultVendor(report.vendor, lang: lang))
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(TBTheme.textMuted)
                                    .lineLimit(1)
                            }
                            Text(report.appPath)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(TBTheme.textSecondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            if let sha = report.signature.sha256 {
                                Text("SHA-256: \(sha.prefix(24))… · \(report.signature.signingAuthority ?? report.signature.localizedStatusBadge(lang: lang))")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(TBTheme.textMuted)
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                            }
                            ForEach(report.issues, id: \.self) { issue in
                                Text("⚠ \(L10n.localizedIdentityIssue(issue, lang: lang))")
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(TBTheme.critical)
                                    .lineLimit(2)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        ProtectionStatusBadge(title: report.health.localizedTitle(lang: lang), tint: healthColor(report.health))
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

    private func credentialHardeningCard(lang: ResolvedLanguage) -> some View {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let filtering = needsReviewOnly || !query.isEmpty
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(
                    L10n.tr(
                        "Credential file permissions",
                        "Uprawnienia plików poświadczeń",
                        lang: lang
                    ),
                    systemImage: "key.horizontal.fill"
                )
                    .font(.headline)
                    .lineLimit(1)

                Spacer()

                if let count = lastHardenedCount {
                    let bannerText = lang == .polish
                        ? "Zabezpieczono \(count) \(L10n.polishPlural(count, one: "element", few: "elementy", many: "elementów")) (0700/0600)"
                        : "Locked \(count) item\(count == 1 ? "" : "s") to 0700/0600"
                    Text(bannerText)
                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.good)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }

                Button {
                    if coordinator.vaults.contains(where: { $0.category == .custom }) {
                        confirmHardening = true
                    } else {
                        hardenCredentials()
                    }
                } label: {
                    Label(
                        L10n.tr("Harden Permissions (0700/0600)", "Utwardź uprawnienia (0700/0600)", lang: lang),
                        systemImage: "lock.fill"
                    )
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .lineLimit(1)
                }
                .buttonStyle(.borderedProminent)
                .tint(TBTheme.accent)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(filtering || coordinator.isScanningCredentials || coordinator.isHardeningCredentials)
                .confirmationDialog(
                    L10n.tr("Harden credentials and all nested custom vault items?",
                            "Zabezpieczyć poświadczenia i całą zawartość własnych sejfów?", lang: lang),
                    isPresented: $confirmHardening, titleVisibility: .visible
                ) {
                    Button(L10n.tr("Harden Permissions", "Utwardź uprawnienia", lang: lang)) {
                        hardenCredentials()
                    }
                } message: {
                    Text(L10n.tr("This removes group and other access to custom vaults, including all nested files and folders, even hidden items not shown in this list.",
                                 "Usunie to dostęp grupy i innych użytkowników do własnych sejfów oraz wszystkich plików i podkatalogów, także ukrytych i niewidocznych na liście.", lang: lang))
                }
            }

            if let error = coordinator.credentialActionError {
                Text(error).foregroundStyle(TBTheme.warning)
            }
            if filtering {
                Text(L10n.tr("Clear filters to harden all permissions.", "Wyczyść filtry, aby zabezpieczyć wszystkie uprawnienia.", lang: lang))
                    .font(.callout).foregroundStyle(.secondary)
            }
            let existingItems = coordinator.credentialAuditItems.filter { item in
                item.exists && (!needsReviewOnly || !item.isSecure)
                    && (query.isEmpty || item.path.localizedCaseInsensitiveContains(query)
                        || L10n.localizedCredentialAuditLabel(id: item.id, fallback: item.label, lang: lang).localizedCaseInsensitiveContains(query))
            }
            let busy = coordinator.isScanningCredentials || coordinator.isHardeningCredentials
            if busy {
                ProgressView().controlSize(.small)
            }
            if existingItems.isEmpty && !busy && filtering {
                Text(L10n.tr("No matching files.", "Brak pasujących plików.", lang: lang))
                    .foregroundStyle(.secondary)
            } else if existingItems.isEmpty && !busy {
                Text(
                    L10n.tr(
                        "No local credentials or custom vault files detected.",
                        "Nie wykryto lokalnych poświadczeń ani plików własnych sejfów.",
                        lang: lang
                    )
                )
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .padding(.vertical, 8)
            } else {
                LazyVStack(spacing: 0) {
                    ForEach(existingItems) { item in
                        HStack(spacing: 12) {
                            if item.permissionRepair != nil {
                                Button {
                                    selectedRepair = item
                                } label: {
                                    Label(L10n.tr("Fix", "Napraw", lang: lang), systemImage: "exclamationmark.triangle.fill")
                                }
                                .controlSize(.small)
                                .tint(TBTheme.warning)
                                .disabled(busy)
                                .help(L10n.tr("Fix permissions for \(item.path)", "Napraw uprawnienia: \(item.path)", lang: lang))
                            } else {
                                Image(systemName: item.isSecure ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                    .foregroundStyle(item.isSecure ? TBTheme.textSecondary : TBTheme.warning)
                            }

                            VStack(alignment: .leading, spacing: 2) {
                                Text(L10n.localizedCredentialAuditLabel(id: item.id, fallback: item.label, lang: lang))
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .foregroundStyle(TBTheme.textPrimary)
                                    .lineLimit(1)
                                Text("\(item.path) · \(L10n.localizedCredentialRecommendation(item.recommendation, lang: lang))")
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(item.isSecure ? TBTheme.textSecondary : TBTheme.warning)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .help("\(item.path)\n\(L10n.localizedCredentialRecommendation(item.recommendation, lang: lang))")
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            Text("\(L10n.tr("MODE", "TRYB", lang: lang)) \(item.posixPermissionsOctal)")
                                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                .foregroundStyle(item.isSecure ? TBTheme.good : TBTheme.warning)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))

                            Button {
                                coordinator.toggleImmutableLock(for: item, triggerEvent: NSApp.currentEvent)
                            } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: item.isImmutableLocked ? "lock.shield.fill" : "lock.open")
                                    Text(
                                        item.isImmutableLocked
                                            ? L10n.tr("Immutable (uchg)", "Niezmienny (uchg)", lang: lang)
                                            : L10n.tr("Mutable", "Zapisywalny", lang: lang)
                                    )
                                        .lineLimit(1)
                                }
                                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                            }
                            .buttonStyle(.bordered)
                            .fixedSize(horizontal: true, vertical: false)
                            .tint(item.isImmutableLocked ? TBTheme.good : nil)
                            .disabled(busy)
                        }
                        .padding(.vertical, 9)

                        if item.id != existingItems.last?.id {
                            Divider().overlay(TBTheme.hairline)
                        }
                    }
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14)
        .alert(item: $selectedRepair) { item in
            guard let repair = item.permissionRepair else {
                return Alert(title: Text(L10n.tr("Rescan before fixing permissions.", "Przeskanuj ponownie przed naprawą uprawnień.", lang: lang)))
            }
            let mode = String(format: "0%03o", repair.mode)
            return Alert(
                title: Text(L10n.tr("Fix permissions for this item?", "Naprawić uprawnienia tego elementu?", lang: lang)),
                message: Text(verbatim: "\(item.path)\n\(item.posixPermissionsOctal) → \(mode)\n\n" + L10n.tr(
                    "Only this item will change. Folder contents are not affected.",
                    "Zmiana dotyczy tylko tego elementu, bez zawartości katalogu.", lang: lang)),
                primaryButton: .default(Text(L10n.tr("Fix Permissions", "Napraw uprawnienia", lang: lang))) {
                    lastHardenedCount = nil
                    Task { await coordinator.hardenCredential(item) }
                },
                secondaryButton: .cancel(Text(L10n.tr("Cancel", "Anuluj", lang: lang)))
            )
        }
    }

    private func hardenCredentials() {
        Task { lastHardenedCount = await coordinator.hardenAllShellCredentials() }
    }

    private func persistenceWatchCard(lang: ResolvedLanguage) -> some View {
        let sortedEntries = coordinator.persistenceEntries
        let changedCount = coordinator.startupChangeCount
        let defaultLimit = max(10, changedCount)
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let filtering = needsReviewOnly || !query.isEmpty
        let visibleEntries = filtering ? sortedEntries.filter { entry in
            (!needsReviewOnly || entry.isNewlyAddedOrChanged)
                && (query.isEmpty || entry.path.localizedCaseInsensitiveContains(query)
                    || L10n.localizedPersistenceLocationType(entry.locationType, lang: lang).localizedCaseInsensitiveContains(query))
        } : (showAllPersistenceEntries ? sortedEntries : Array(sortedEntries.prefix(defaultLimit)))

        return LazyVStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Label(
                    L10n.tr(
                        "Launch agents, daemons and shell profiles",
                        "Agenty, demony i profile powłoki",
                        lang: lang
                    ),
                    systemImage: "clock.badge.checkmark.fill"
                )
                    .font(.headline)
                    .lineLimit(1)
                Spacer()

                if !filtering && sortedEntries.count > defaultLimit {
                    Button(
                        showAllPersistenceEntries
                            ? L10n.tr("Show Less", "Pokaż mniej", lang: lang)
                            : L10n.tr("Show All (\(sortedEntries.count))", "Pokaż wszystkie (\(sortedEntries.count))", lang: lang)
                    ) {
                        withAnimation(.snappy(duration: 0.16)) {
                            showAllPersistenceEntries.toggle()
                        }
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(TBTheme.accent)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                }

                if changedCount > 0 {
                    let buttonTitle = lang == .polish
                        ? "Oznacz \(changedCount) \(L10n.polishPlural(changedCount, one: "zmianę", few: "zmiany", many: "zmian")) jako sprawdzone"
                        : "Mark \(changedCount) Change\(changedCount == 1 ? "" : "s") Reviewed"
                    Button(buttonTitle) {
                        coordinator.acknowledgePersistenceChanges(triggerEvent: NSApp.currentEvent)
                    }
                    .disabled(!query.isEmpty)
                    .buttonStyle(.borderedProminent)
                    .tint(TBTheme.warning)
                    .controlSize(.small)
                    .fixedSize(horizontal: true, vertical: false)
                } else {
                    let total = sortedEntries.count
                    let statusText = lang == .polish
                        ? "\(total) \(L10n.polishPlural(total, one: "wpis zgodny", few: "wpisy zgodne", many: "wpisów zgodnych")) z bazą"
                        : "\(total) entries match baseline"
                    Text(statusText)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(TBTheme.good)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }
            }

            if !query.isEmpty && changedCount > 0 {
                Text(L10n.tr("Clear search to review all changes.", "Wyczyść wyszukiwanie, aby sprawdzić wszystkie zmiany.", lang: lang))
                    .font(.callout).foregroundStyle(.secondary)
            }
            if filtering && visibleEntries.isEmpty {
                Text(L10n.tr("No matching startup items.", "Brak pasujących wpisów autostartu.", lang: lang))
                    .foregroundStyle(.secondary)
            }
            ForEach(visibleEntries) { entry in
                HStack(spacing: 10) {
                    Image(systemName: entry.isNewlyAddedOrChanged ? "exclamationmark.triangle.fill" : "checkmark.circle")
                        .foregroundStyle(.secondary)
                        .font(.system(size: 12))

                    Text(L10n.localizedPersistenceLocationType(entry.locationType, lang: lang))
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(TBTheme.textMuted)
                        .lineLimit(1)
                        .frame(width: 175, alignment: .leading)

                    Text((entry.path as NSString).abbreviatingWithTildeInPath)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(entry.isNewlyAddedOrChanged ? TBTheme.warning : TBTheme.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    Text(persistenceStatus(entry, lang: lang))
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(entry.isNewlyAddedOrChanged ? TBTheme.warning : TBTheme.good)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .layoutPriority(1)
                }
                .padding(.vertical, 4)
                .padding(.horizontal, 6)
                .background(
                    entry.isNewlyAddedOrChanged ? TBTheme.warning.opacity(0.08) : Color.clear,
                    in: RoundedRectangle(cornerRadius: 6)
                )
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14, borderTint: changedCount > 0 ? TBTheme.warning.opacity(0.45) : TBTheme.glassBorder)
    }

    private func persistenceStatus(_ entry: PersistenceWatchEntry, lang: ResolvedLanguage) -> String {
        switch entry.availability {
        case .missing: return L10n.tr("MISSING", "BRAK", lang: lang)
        case .unreadable: return L10n.tr("UNREADABLE", "BRAK ODCZYTU", lang: lang)
        case nil:
            if entry.isNewlyAdded { return L10n.tr("NEW", "NOWY", lang: lang) }
            if entry.isNewlyAddedOrChanged { return L10n.tr("MODIFIED", "ZMIENIONO", lang: lang) }
            return L10n.tr("CLEAR", "OK", lang: lang)
        }
    }

    private func healthColor(_ health: IdentityHealth) -> Color {
        switch health {
        case .verified: return TBTheme.good
        case .notInstalled: return TBTheme.textMuted
        case .tamperedOrHijacked: return TBTheme.critical
        }
    }
}
