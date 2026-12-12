import AppKit
import Combine
import Foundation

private struct PolicySnapshot: Sendable {
    var vaults: [ProtectedVault]
    var rules: [TrustRule]
    var globalMode: VaultProtectionMode
    var homeDirectory: String
}

private final class SynchronizedSnapshotBox: @unchecked Sendable {
    private let lock = NSLock()
    private var snapshot: PolicySnapshot

    init(_ initial: PolicySnapshot) {
        self.snapshot = initial
    }

    func read() -> PolicySnapshot {
        lock.lock()
        defer { lock.unlock() }
        return snapshot
    }

    func write(_ newValue: PolicySnapshot) {
        lock.lock()
        snapshot = newValue
        lock.unlock()
    }

    func consumeRuleUse(id: UUID) {
        lock.lock()
        defer { lock.unlock() }
        guard let idx = snapshot.rules.firstIndex(where: { $0.id == id }),
              let remaining = snapshot.rules[idx].remainingUses else {
            return
        }
        if remaining <= 1 {
            snapshot.rules.remove(at: idx)
        } else {
            snapshot.rules[idx].remainingUses = remaining - 1
        }
    }
}

@MainActor
public final class ProtectionCoordinator: ObservableObject {
    @Published public var selectedTab: ControlCenterTab = .accessLog
    @Published public var focusedEventID: UUID?
    @Published public var globalMode: VaultProtectionMode {
        didSet {
            syncSnapshot()
            persistConfiguration()
        }
    }
    @Published public var vaults: [ProtectedVault] {
        didSet {
            syncSnapshot()
            persistConfiguration()
        }
    }
    @Published public var trustRules: [TrustRule] {
        didSet {
            syncSnapshot()
            persistConfiguration()
        }
    }
    @Published public var confirmBeforeQuit: Bool {
        didSet {
            persistConfiguration()
        }
    }
    @Published public var autoUpdateEnabled: Bool {
        didSet {
            persistConfiguration()
            configurePeriodicAutoUpdateTimer()
        }
    }
    @Published public private(set) var autoUpdateStatus: AutoUpdateStatus = .idle
    @Published public private(set) var stagedUpdateManifest: UpdateManifest?
    @Published public private(set) var stagedUpdateAppURL: URL?
    @Published public private(set) var isRestartingForVerifiedUpdate: Bool = false
    @Published public private(set) var launchAtLoginEnabled: Bool = false
    @Published public private(set) var launchAtLoginStatusNote: String = ""
    @Published public private(set) var accessLog: [AccessEvent] = []
    @Published public private(set) var pendingHeldEvents: [AccessEvent] = []
    @Published public private(set) var identityReports: [AppIdentityReport] = []
    @Published public private(set) var credentialAuditItems: [CredentialAuditItem] = []
    @Published public private(set) var persistenceEntries: [PersistenceWatchEntry] = []
    @Published public private(set) var endpointSecurityStatus: EndpointSecurityStatus = .disabled
    @Published public private(set) var hasFullDiskAccess: Bool = false
    @Published public private(set) var isCanaryDeployed: Bool = false
    @Published public private(set) var lastHighlightedVaultID: String?

    public var onCriticalAlert: ((AccessEvent) -> Void)?

    public let homeDirectory: String
    private let storageDirectory: URL
    private let policyEngine: PolicyEngine
    private let interceptor: ProcessInterceptor
    private let hardener: CredentialHardener
    private let autoStartManager: AutoStartManager
    private let autoUpdateManager: AutoUpdateManager
    private let monitor: FileAccessMonitor
    private let snapshotBox: SynchronizedSnapshotBox
    private var persistenceBaselineHashes: [String: String] = [:]
    private var selfTestProcesses: [Int32: Process] = [:]
    private var autoUpdateTimer: DispatchSourceTimer?
    private var isUpdateCheckInFlight: Bool = false
    private let allowBackgroundUpdateSchedule: Bool

    private struct PersistedConfig: Codable {
        var globalMode: VaultProtectionMode
        var vaults: [ProtectedVault]
        var trustRules: [TrustRule]
        var persistenceBaselineHashes: [String: String]
        var confirmBeforeQuit: Bool?
        var autoUpdateEnabled: Bool?
    }

    public init(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        storageDirectory: URL? = nil,
        policyEngine: PolicyEngine = PolicyEngine(),
        interceptor: ProcessInterceptor = .shared,
        hardener: CredentialHardener = CredentialHardener(),
        autoStartManager: AutoStartManager = AutoStartManager(),
        autoUpdateManager: AutoUpdateManager = AutoUpdateManager(),
        monitor: FileAccessMonitor = FileAccessMonitor(),
        autoStartMonitoring: Bool = true
    ) {
        self.homeDirectory = homeDirectory
        let defaultStorage = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("ThieftBlock", isDirectory: true)
        self.storageDirectory = storageDirectory ?? defaultStorage
        self.policyEngine = policyEngine
        self.interceptor = interceptor
        self.hardener = hardener
        self.autoStartManager = autoStartManager
        self.autoUpdateManager = autoUpdateManager
        self.monitor = monitor
        self.allowBackgroundUpdateSchedule = autoStartMonitoring
            && ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil

        let initialVaults = VaultCatalog.defaultVaults()
        self.globalMode = .armedHold
        self.vaults = initialVaults
        self.trustRules = []
        self.confirmBeforeQuit = true
        self.autoUpdateEnabled = true
        self.snapshotBox = SynchronizedSnapshotBox(
            PolicySnapshot(
                vaults: initialVaults,
                rules: [],
                globalMode: .armedHold,
                homeDirectory: homeDirectory
            )
        )

        loadConfigurationIfPresent()
        autoStartManager.refreshExecutablePathIfNeeded(homeDirectory: homeDirectory)
        syncLaunchAtLoginState()
        syncCanaryState()
        syncSnapshot()
        refreshSecurityPosture()

        if autoStartMonitoring {
            startMonitoring()
        }
        configurePeriodicAutoUpdateTimer()
    }

    // MARK: - Computed Dashboard Metrics

    public var activeProtectedVaultCount: Int {
        vaults.filter { $0.mode != .disabled }.count
    }

    public var installedVaultCount: Int {
        vaults.filter { $0.mode != .disabled && $0.isInstalled(homeDirectory: homeDirectory) }.count
    }

    public var threatsBlockedTodayCount: Int {
        let cal = Calendar.current
        return accessLog.filter {
            ($0.verdict == .held || $0.verdict == .stopped) && cal.isDateInToday($0.timestamp)
        }.count
    }

    public var hijackedAppsCount: Int {
        identityReports.filter { $0.health == .tamperedOrHijacked }.count
    }

    public var insecureCredentialsCount: Int {
        credentialAuditItems.filter { $0.exists && !$0.isSecure }.count
    }

    // MARK: - Monitoring Lifecycle

    public func startMonitoring() {
        // Ensure no Apple system daemons (e.g. AuthenticationServicesAgent) remain suspended from a prior run
        interceptor.resumeSuspendedSystemDaemons()

        guard globalMode != .disabled else {
            monitor.stop()
            endpointSecurityStatus = .disabled
            return
        }

        let preFreeze = makePreExecFreezeCallback()
        let handler = makeDetectionCallback()
        monitor.start(
            vaults: vaults,
            homeDirectory: homeDirectory,
            shouldPreemptivelyFreeze: preFreeze,
            onDetection: handler
        )

        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 350_000_000)
            guard let self else { return }
            self.endpointSecurityStatus = self.monitor.endpointSecurityStatus
            self.hasFullDiskAccess = self.monitor.hasFullDiskAccess
        }
    }

    public func stopMonitoring() {
        autoUpdateTimer?.cancel()
        autoUpdateTimer = nil
        monitor.stop()
        let outcomes = interceptor.resumeAllHeldProcesses()
        for event in pendingHeldEvents {
            let outcome = event.holdID.flatMap { outcomes[$0] } ?? .notHeld
            if outcome == .resumed {
                updateEventState(event, newVerdict: .held, note: "Monitoring stopped; process resumed (SIGCONT)")
            } else if let failure = outcome.failureDescription {
                recordSignalFailure(event, note: "Monitoring stopped; resume: " + failure)
            }
        }
        cleanupSelfTestProcesses()
        endpointSecurityStatus = .disabled
    }

    private func makePreExecFreezeCallback() -> ProcessLifecycleMonitor.PreExecFreezeCheck {
        let engine = self.policyEngine
        let box = self.snapshotBox

        return { pid, executablePath, processName, arguments, matchedVaultPaths in
            let snap = box.read()
            guard snap.globalMode == .armedHold || snap.globalMode == .strictStop else {
                return false
            }
            guard !ProcessInterceptor.isInteractiveShellSession(executablePath: executablePath, arguments: arguments) else {
                return false
            }
            // Skip installed GUI .app bundles in /Applications and Apple Signed System Volume services
            // (never exempt CLI runtimes like Homebrew Python.framework/.../Python.app/Contents/MacOS/Python!)
            let normHome = PolicyEngine.normalizePath(snap.homeDirectory, homeDirectory: snap.homeDirectory)
            if executablePath.hasPrefix("/System/")
                || executablePath.hasPrefix("/Applications/")
                || executablePath.hasPrefix(normHome + "/Applications/") {
                return false
            }

            // Allow macOS Terminal's built-in session history manager (`/etc/zshrc_Apple_Terminal` & `/etc/bashrc_Apple_Terminal`)
            if PolicyEngine.isAppleTerminalShellSessionArchiverFast(
                pid: pid,
                executablePath: executablePath,
                arguments: arguments,
                homeDirectory: snap.homeDirectory
            ) {
                return false
            }

            let now = Date()

            // A. Hot-path (<5 µs) vault-path target check FIRST so fast CLI readers (`cat ~/.ssh/id_ed25519`) freeze
            //    with SIGSTOP before executing a single read()/write(stdout) syscall!
            for path in matchedVaultPaths {
                guard let vault = engine.matchingVault(
                    forPath: path,
                    in: snap.vaults,
                    homeDirectory: snap.homeDirectory
                ) else {
                    continue
                }
                let effectiveMode = PolicyEngine.resolveEffectiveMode(
                    globalMode: snap.globalMode,
                    vaultMode: vault.mode
                )
                guard effectiveMode == .armedHold || effectiveMode == .strictStop else {
                    continue
                }

                let hasActiveDenyRule = snap.rules.contains { rule in
                    rule.action == .deny
                        && !rule.isExpired(at: now)
                        && (rule.vaultID == nil || rule.vaultID == vault.id)
                        && rule.executablePath == executablePath
                }
                if hasActiveDenyRule {
                    return true
                }

                let hasActiveAllowRule = snap.rules.contains { rule in
                    rule.action == .allow
                        && !rule.isExpired(at: now)
                        && (rule.allowedPID == nil || rule.allowedPID == pid)
                        && (rule.vaultID == nil || rule.vaultID == vault.id)
                        && rule.executablePath == executablePath
                }
                if hasActiveAllowRule {
                    continue
                }

                let isCandidateCLI = vault.ownerMatcher.allowedExecutableNames.contains(processName)
                    || vault.ownerMatcher.allowedAppleProcessNames.contains(processName)
                if isCandidateCLI {
                    let suspiciousDirs = ["/tmp/", "/private/tmp/", "/var/tmp/", "/Downloads/"]
                    if !suspiciousDirs.contains(where: { executablePath.contains($0) }) {
                        continue
                    }
                }

                return true
            }

            // B. CLI credential-harvester & heuristic check (`security`, `osascript`, `gpg --export-secret*`, `op`, `git credential fill`, heuristics)
            let lowerName = processName.lowercased()
            let joinedLower = arguments.joined(separator: " ").lowercased()
            let isSecDump = lowerName == "security" && (
                joinedLower.contains("dump-keychain")
                || joinedLower.contains("find-generic-password")
                || joinedLower.contains("find-internet-password")
                || joinedLower.contains("find-key")
                || joinedLower.contains("dump-trust-settings")
                || joinedLower.contains(" export")
                || (joinedLower.contains("unlock-keychain") && joinedLower.contains(" -p"))
            )
            let isFakeDialog = lowerName == "osascript"
                && joinedLower.contains("display dialog")
                && joinedLower.contains("hidden answer")
            let isGPGSecretExport = (lowerName == "gpg" || lowerName == "gpg2")
                && joinedLower.contains("--export-secret")
            let is1PasswordDump = lowerName == "op" && (
                joinedLower.contains("op://")
                || joinedLower.contains(" read ")
                || (joinedLower.contains("item get") && joinedLower.contains("--reveal"))
                || joinedLower.contains("document get")
            )
            let isGitCredentialDump = (lowerName == "git" && joinedLower.contains("credential") && joinedLower.contains("fill"))
            let heuristicHit = (isSecDump || isFakeDialog || isGPGSecretExport || is1PasswordDump || isGitCredentialDump)
                ? nil
                : ExfiltrationHeuristicEngine.evaluateCommandHeuristics(
                    processName: processName,
                    arguments: arguments,
                    displayChain: processName
                )

            if isSecDump || isFakeDialog || isGPGSecretExport || is1PasswordDump || isGitCredentialDump || heuristicHit != nil {
                let targetVaultID: String = {
                    if let h = heuristicHit { return h.preferredVaultID }
                    if isGPGSecretExport { return "shell.gnupg" }
                    if is1PasswordDump { return "pm.1password" }
                    if isGitCredentialDump { return "shell.tokens" }
                    if isSecDump,
                       let matched = snap.vaults.first(where: { v in
                           v.mode != .disabled && v.keychainServiceLabels.contains { joinedLower.contains($0.lowercased()) }
                       }) {
                        return matched.id
                    }
                    return "pm.keychain"
                }()
                if let targetVault = snap.vaults.first(where: { $0.id == targetVaultID }) ?? snap.vaults.first(where: { $0.id == "pm.keychain" }) {
                    let effectiveMode = PolicyEngine.resolveEffectiveMode(
                        globalMode: snap.globalMode,
                        vaultMode: targetVault.mode
                    )
                    guard effectiveMode == .armedHold || effectiveMode == .strictStop else {
                        return false
                    }
                } else {
                    return false
                }
                let hasDenyRule = snap.rules.contains { rule in
                    rule.action == .deny
                        && !rule.isExpired(at: now)
                        && (rule.vaultID == nil || rule.vaultID == targetVaultID)
                        && rule.executablePath == executablePath
                }
                if hasDenyRule {
                    return true
                }
                let hasAllowRule = snap.rules.contains { rule in
                    rule.action == .allow
                        && !rule.isExpired(at: now)
                        && (rule.allowedPID == nil || rule.allowedPID == pid)
                        && (rule.vaultID == nil || rule.vaultID == targetVaultID)
                        && rule.executablePath == executablePath
                }
                return !hasAllowRule
            }

            return false
        }
    }

    private func makeDetectionCallback() -> FileAccessMonitor.DetectionCallback {
        let engine = self.policyEngine
        let procInterceptor = self.interceptor
        let box = self.snapshotBox

        return { [weak self] actor, touchedPath, operation, layer, isKernelPreOpen, payloadMatch in
            let snap = box.read()
            let decision: PolicyDecision?
            if layer == "CLI Guard" {
                decision = engine.evaluateCommandLineThreat(
                    actor: actor,
                    vaults: snap.vaults,
                    rules: snap.rules,
                    globalMode: snap.globalMode
                )
            } else if let match = payloadMatch {
                decision = engine.evaluatePayloadMatch(
                    actor: actor,
                    match: match,
                    vaults: snap.vaults,
                    rules: snap.rules,
                    globalMode: snap.globalMode,
                    homeDirectory: snap.homeDirectory
                )
            } else {
                decision = engine.evaluateFileAccess(
                    actor: actor,
                    touchedPath: touchedPath,
                    operation: operation,
                    vaults: snap.vaults,
                    rules: snap.rules,
                    globalMode: snap.globalMode,
                    homeDirectory: snap.homeDirectory
                )
            }

            guard let resolvedDecision = decision else {
                return true
            }

            if let matchedRuleID = resolvedDecision.matchedRuleID {
                box.consumeRuleUse(id: matchedRuleID)
            }

            let (finalVerdict, holdID, note) = Self.enforce(
                resolvedDecision.verdict, actor: actor, kernelPreOpen: isKernelPreOpen, interceptor: procInterceptor
            )

            let event = AccessEvent(
                actor: actor,
                vaultID: resolvedDecision.vault.id,
                vaultName: resolvedDecision.vault.name,
                vaultCategory: resolvedDecision.vault.category,
                touchedPath: resolvedDecision.touchedPath,
                operation: resolvedDecision.operation,
                verdict: finalVerdict,
                threatKind: resolvedDecision.threatKind,
                reason: resolvedDecision.reason,
                detectionLayer: layer,
                isProcessCurrentlyHeld: holdID != nil, holdID: holdID, resolutionNote: note
            )

            let matchedRuleID = resolvedDecision.matchedRuleID
            Task { @MainActor [weak self] in
                self?.ingestDetectedEvent(event, matchedRuleID: matchedRuleID)
            }

            return finalVerdict == .allowed || finalVerdict == .watched
        }
    }

    nonisolated static func enforce(_ requested: AccessVerdict, actor: ProcessInfoRecord, kernelPreOpen: Bool,
                                    interceptor: ProcessInterceptor) -> (AccessVerdict, UUID?, String?) {
        guard requested == .held || requested == .stopped else { return (requested, nil, nil) }
        if kernelPreOpen { return (.stopped, nil, "Open denied at kernel gate; no process signal sent") }
        if ProcessInterceptor.isInteractiveShellSession(executablePath: actor.executablePath, arguments: actor.arguments),
           ProcessInspector.executablePath(for: actor.pid) == actor.executablePath {
            return (.notEnforced, nil, "Interactive shell; no signal sent")
        }
        let outcome = requested == .held
            ? interceptor.holdProcess(pid: actor.pid, executablePath: actor.executablePath)
            : interceptor.terminateProcess(pid: actor.pid, executablePath: actor.executablePath)
        switch outcome {
        case .held(let id): return (.held, id, nil)
        case .stopped: return (.stopped, nil, "SIGKILL sent")
        default:
            if let id = interceptor.holdID(for: actor.pid), outcome != .targetChanged {
                return (.held, id, outcome.failureDescription)
            }
            return (.notEnforced, nil, outcome.failureDescription)
        }
    }

    /// Direct entry point used by live callbacks and deterministic unit tests.
    public func ingestDetectedEvent(_ event: AccessEvent, matchedRuleID: UUID? = nil) {
        let currentID = interceptor.holdID(for: event.actor.pid)
        // A later intervention (e.g. strict stop on another vault) can supersede an earlier hold.
        for pending in pendingHeldEvents where pending.actor.pid == event.actor.pid && pending.holdID != nil && pending.holdID != currentID {
            updateEventState(pending, newVerdict: .held, note: "Previous hold is no longer active")
        }
        var event = event
        if let id = event.holdID, id != currentID {
            event.isProcessCurrentlyHeld = false
            event.resolutionNote = "Previous hold is no longer active"
        }
        if let ruleID = matchedRuleID,
           let idx = trustRules.firstIndex(where: { $0.id == ruleID }),
           let remaining = trustRules[idx].remainingUses {
            if remaining <= 1 {
                trustRules.remove(at: idx)
            } else {
                trustRules[idx].remainingUses = remaining - 1
            }
        }

        if event.verdict.isThreat {
            // Avoid re-logging or re-alerting if this exact PID + vault is already awaiting user resolution
            if event.verdict == .held,
               pendingHeldEvents.contains(where: { $0.holdID == event.holdID && $0.actor.pid == event.actor.pid && $0.vaultID == event.vaultID && $0.resolutionNote == event.resolutionNote }) {
                return
            }
        } else if event.verdict == .allowed && event.resolutionNote == nil {
            // Deduplicate overlapping multi-layer detections for the exact same allowed PID & vault within 3s
            // (e.g. `ssh` audited at CLI Guard exec and simultaneously connecting to `SSH_AUTH_SOCK`).
            let isDuplicateAllowed = accessLog.prefix(16).contains { existing in
                existing.verdict == .allowed
                    && existing.resolutionNote == nil
                    && existing.actor.pid == event.actor.pid
                    && existing.vaultID == event.vaultID
                    && abs(event.timestamp.timeIntervalSince(existing.timestamp)) < 3.0
                    && (existing.touchedPath == event.touchedPath
                        || existing.detectionLayer == "CLI Guard"
                        || event.detectionLayer == "CLI Guard")
            }
            if isDuplicateAllowed {
                return
            }
        }

        accessLog.insert(event, at: 0)
        if accessLog.count > 500 {
            accessLog.removeLast(accessLog.count - 500)
        }

        if event.verdict.isThreat {
            lastHighlightedVaultID = event.vaultID
            if event.isProcessCurrentlyHeld {
                pendingHeldEvents.removeAll { $0.actor.pid == event.actor.pid && $0.vaultID == event.vaultID }
                pendingHeldEvents.insert(event, at: 0)
            }
            onCriticalAlert?(event)
        }
    }

    // MARK: - Alert & Held Process Resolution

    public func allowEvent(
        _ event: AccessEvent,
        duration: RuleDuration,
        applyToAllVaults: Bool = false
    ) {
        let now = Date()
        let isResumingFrozenPID = event.isProcessCurrentlyHeld

        let pinnedPID: Int32? = (duration == .once && isResumingFrozenPID) ? event.actor.pid : nil
        let remainingUses: Int? = (duration == .once && !isResumingFrozenPID) ? 1 : nil
        let expiresAt: Date? = (duration == .once)
            ? now.addingTimeInterval(isResumingFrozenPID ? 15 : 30)
            : duration.expirationDate(from: now)

        let targetVaultScope: String? = applyToAllVaults ? nil : event.vaultID
        var approvedFlags = Set(event.actor.suspiciousFlags)

        if duration != .once {
            for existing in trustRules where existing.action == .allow
                && existing.allowedPID == nil
                && existing.executablePath == event.actor.executablePath
                && (applyToAllVaults || existing.vaultID == targetVaultScope) {
                approvedFlags.formUnion(existing.allowedSuspiciousFlags)
            }
            trustRules.removeAll { existing in
                existing.action == .allow
                    && existing.allowedPID == nil
                    && existing.executablePath == event.actor.executablePath
                    && (applyToAllVaults || existing.vaultID == targetVaultScope)
            }
        }

        let rule = TrustRule(
            executablePath: event.actor.executablePath,
            processName: event.actor.processName,
            bundleID: event.actor.codeSignature.bundleID,
            teamID: event.actor.codeSignature.teamID,
            requireValidSignature: event.actor.codeSignature.isValid && !event.actor.codeSignature.isAdHoc,
            vaultID: targetVaultScope,
            action: .allow,
            createdAt: now,
            expiresAt: expiresAt,
            remainingUses: remainingUses,
            allowedPID: pinnedPID,
            allowedSuspiciousFlags: approvedFlags,
            note: "Approved from alert (\(duration.rawValue))"
        )
        trustRules.insert(rule, at: 0)

        let resumed = applyAllow(rule, to: event)
        if let resumedPID = pinnedPID, resumed {
            let ephemeralRuleID = rule.id
            Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                guard let self else { return }
                if kill(resumedPID, 0) != 0 && errno == ESRCH {
                    self.trustRules.removeAll { $0.id == ephemeralRuleID }
                }
            }
        } else if pinnedPID != nil {
            trustRules.removeAll { $0.id == rule.id }
        }

        // When creating a timed or permanent trust rule, immediately resume and resolve any other already-queued
        // held processes matching this rule so the user is never re-prompted for already-queued sibling PIDs.
        if duration != .once {
            let matchingQueued = pendingHeldEvents.filter { pending in
                pending.id != event.id && rule.matches(actor: pending.actor, targetVaultID: pending.vaultID, now: now)
            }
            for pending in matchingQueued where pendingHeldEvents.contains(where: { $0.id == pending.id }) {
                _ = applyAllow(rule, to: pending)
            }
        }
    }

    private func applyAllow(_ rule: TrustRule, to event: AccessEvent) -> Bool {
        guard event.isProcessCurrentlyHeld else {
            updateEventState(event, newVerdict: event.verdict,
                             note: [event.resolutionNote, "Allow rule added for future access"].compactMap { $0 }.joined(separator: "; "))
            return false
        }
        let outcome = event.holdID.map { interceptor.resumeProcess(pid: event.actor.pid, holdID: $0) } ?? .notHeld
        if let failure = outcome.failureDescription {
            recordSignalFailure(event, note: (rule.allowedPID == nil ? "Allow rule added; " : "") + "Resume: " + failure)
            return false
        }
        monitor.recordAllowedPathAccess(event.touchedPath)
        if let testProc = selfTestProcesses.removeValue(forKey: event.actor.pid) {
            Task {
                try? await Task.sleep(nanoseconds: 250_000_000)
                if testProc.isRunning { testProc.terminate() }
            }
        }
        updateEventState(event, newVerdict: .allowed, note: "Allowed — process resumed (SIGCONT)")
        return true
    }

    public func denyAndKillEvent(
        _ event: AccessEvent,
        createPermanentBlockRule: Bool = false
    ) {
        var createdDenyRule: TrustRule?
        if createPermanentBlockRule {
            trustRules.removeAll { existing in
                existing.action == .deny
                    && existing.executablePath == event.actor.executablePath
                    && existing.vaultID == event.vaultID
            }
            let rule = TrustRule(
                executablePath: event.actor.executablePath,
                processName: event.actor.processName,
                bundleID: event.actor.codeSignature.bundleID,
                teamID: event.actor.codeSignature.teamID,
                vaultID: event.vaultID,
                action: .deny,
                note: "Blocked permanently by user"
            )
            trustRules.insert(rule, at: 0)
            createdDenyRule = rule
        }

        applyDeny(to: event, ruleAdded: createPermanentBlockRule)

        if let denyRule = createdDenyRule {
            let now = Date()
            let matchingQueued = pendingHeldEvents.filter { pending in
                pending.id != event.id && denyRule.matches(actor: pending.actor, targetVaultID: pending.vaultID, now: now)
            }
            for pending in matchingQueued where pendingHeldEvents.contains(where: { $0.id == pending.id }) {
                applyDeny(to: pending, ruleAdded: true)
            }
        }
    }

    private func applyDeny(to event: AccessEvent, ruleAdded: Bool) {
        let prefix = ruleAdded ? "Block rule added; " : ""
        guard event.isProcessCurrentlyHeld else {
            updateEventState(event, newVerdict: event.verdict,
                             note: [event.resolutionNote, prefix + "no process signal sent"].compactMap { $0 }.joined(separator: "; "))
            return
        }
        let outcome = event.holdID.map {
            interceptor.terminateProcess(pid: event.actor.pid, executablePath: event.actor.executablePath, holdID: $0)
        } ?? .notHeld
        if let failure = outcome.failureDescription {
            recordSignalFailure(event, note: prefix + "Terminate: " + failure)
        } else {
            selfTestProcesses.removeValue(forKey: event.actor.pid)
            updateEventState(event, newVerdict: .stopped, note: prefix + "SIGKILL sent")
        }
    }

    private func recordSignalFailure(_ event: AccessEvent, note: String) {
        let retained = event.holdID != nil && interceptor.holdID(for: event.actor.pid) == event.holdID
        updateEventState(event, newVerdict: retained ? .held : .notEnforced, note: note, stillHeld: retained)
    }

    public func dismissPendingAlert(_ event: AccessEvent) {
        pendingHeldEvents.removeAll { $0.id == event.id }
    }

    public func focusEventInAccessLog(_ eventID: UUID) {
        selectedTab = .accessLog
        focusedEventID = eventID
    }

    private func updateEventState(
        _ event: AccessEvent,
        newVerdict: AccessVerdict,
        note: String,
        stillHeld: Bool = false
    ) {
        func matches(_ candidate: AccessEvent) -> Bool {
            candidate.id == event.id || (event.holdID != nil && candidate.holdID == event.holdID && candidate.isProcessCurrentlyHeld)
        }
        if stillHeld {
            for idx in pendingHeldEvents.indices where matches(pendingHeldEvents[idx]) {
                pendingHeldEvents[idx].resolutionNote = note
            }
        } else {
            pendingHeldEvents.removeAll(where: matches)
        }
        for idx in accessLog.indices where matches(accessLog[idx]) {
            accessLog[idx].verdict = newVerdict
            accessLog[idx].isProcessCurrentlyHeld = stillHeld
            accessLog[idx].resolutionNote = note
        }
        if pendingHeldEvents.isEmpty, case .deferredPendingHeldAlerts = autoUpdateStatus {
            installStagedUpdateNow()
        }
    }

    // MARK: - Vault & Rule Management

    public func setVaultMode(vaultID: String, mode: VaultProtectionMode) {
        guard let idx = vaults.firstIndex(where: { $0.id == vaultID }) else { return }
        vaults[idx].mode = mode
        monitor.updateVaults(vaults, homeDirectory: homeDirectory, onDetection: makeDetectionCallback())
    }

    public func setGlobalProtectionMode(_ mode: VaultProtectionMode) {
        globalMode = mode
        if mode == .disabled {
            stopMonitoring()
        } else {
            startMonitoring()
        }
    }

    public func addCustomVault(name: String, path: String, allowedExecutables: [String]) {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPath = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty, !trimmedPath.isEmpty else { return }

        let custom = ProtectedVault(
            id: "custom.\(UUID().uuidString.prefix(8))",
            name: trimmedName,
            vendor: "Custom Secret Path",
            category: .custom,
            iconSymbol: "lock.doc.fill",
            accentHex: "#BF5AF2",
            monitoredPaths: [trimmedPath],
            ownerMatcher: OwnerMatcher(
                allowedExecutableNames: Set(allowedExecutables.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }),
                requireValidCodeSignatureForApps: false
            ),
            mode: .armedHold
        )
        vaults.append(custom)
        monitor.updateVaults(vaults, homeDirectory: homeDirectory, onDetection: makeDetectionCallback())
    }

    public func removeCustomVault(id: String) {
        vaults.removeAll { $0.id == id && ($0.category == .custom || $0.category == .canaryTrap) }
        monitor.updateVaults(vaults, homeDirectory: homeDirectory, onDetection: makeDetectionCallback())
    }

    public func removeTrustRule(id: UUID) {
        trustRules.removeAll { $0.id == id }
    }

    public func purgeExpiredRules() {
        let now = Date()
        trustRules.removeAll { $0.isExpired(at: now) }
    }

    public func clearAccessLog() {
        accessLog.removeAll { !$0.isProcessCurrentlyHeld }
    }

    // MARK: - Hardening, Canary & Persistence Controls

    public func refreshSecurityPosture() {
        let currentVaults = self.vaults
        let home = self.homeDirectory
        let baseline = self.persistenceBaselineHashes
        let hardenerRef = self.hardener
        let monitorRef = self.monitor

        Task.detached(priority: .utility) { [weak self] in
            let fda = monitorRef.refreshFullDiskAccessStatus()
            let reports = hardenerRef.verifyProtectedAppIdentities(vaults: currentVaults, homeDirectory: home)
            let audits = hardenerRef.auditShellCredentials(homeDirectory: home)
            let scanned = hardenerRef.scanPersistenceEntries(homeDirectory: home, baselineHashes: baseline)

            await MainActor.run { [weak self] in
                guard let self else { return }
                self.hasFullDiskAccess = fda
                self.identityReports = reports
                self.credentialAuditItems = audits
                if self.persistenceBaselineHashes.isEmpty {
                    var initial: [String: String] = [:]
                    for entry in scanned {
                        initial[entry.path] = entry.sha256
                    }
                    self.persistenceBaselineHashes = initial
                    self.persistConfiguration()
                }
                self.persistenceEntries = scanned
                self.syncCanaryState()
            }
        }
    }

    @discardableResult
    public func hardenAllShellCredentials() -> Int {
        let count = hardener.hardenPermissions(homeDirectory: homeDirectory)
        credentialAuditItems = hardener.auditShellCredentials(homeDirectory: homeDirectory)
        return count
    }

    public func toggleImmutableLock(for item: CredentialAuditItem) {
        _ = hardener.setImmutableLock(atPath: item.path, locked: !item.isImmutableLocked)
        credentialAuditItems = hardener.auditShellCredentials(homeDirectory: homeDirectory)
    }

    public func setCanaryTrapEnabled(_ enabled: Bool) {
        if enabled {
            if let canaryVault = try? hardener.deployCanaryTrap(homeDirectory: homeDirectory) {
                if !vaults.contains(where: { $0.id == canaryVault.id }) {
                    vaults.append(canaryVault)
                }
                isCanaryDeployed = true
                monitor.updateVaults(vaults, homeDirectory: homeDirectory, onDetection: makeDetectionCallback())
            }
        } else {
            hardener.removeCanaryTrap(homeDirectory: homeDirectory)
            vaults.removeAll { $0.id == "canary.honeypot" }
            isCanaryDeployed = false
            monitor.updateVaults(vaults, homeDirectory: homeDirectory, onDetection: makeDetectionCallback())
        }
    }

    public func acknowledgePersistenceChanges() {
        var updated: [String: String] = [:]
        for entry in persistenceEntries {
            updated[entry.path] = entry.sha256
        }
        persistenceBaselineHashes = updated
        persistConfiguration()
        persistenceEntries = hardener.scanPersistenceEntries(
            homeDirectory: homeDirectory,
            baselineHashes: persistenceBaselineHashes
        )
    }

    // MARK: - Live Benign Protection Self-Test

    /// Spawns a real, isolated benign `/usr/bin/tail -f` probe against the canary decoy file
    /// so the user can verify real-time detection, `SIGSTOP` process freezing, floating alert UI,
    /// and Allow (`SIGCONT`) / Deny (`SIGKILL`) handling end-to-end.
    public func runLiveProtectionSelfTest() {
        if !isCanaryDeployed {
            setCanaryTrapEnabled(true)
        }
        let canaryFile = CredentialHardener.canaryCredentialFilePath(homeDirectory: homeDirectory)
        guard FileManager.default.fileExists(atPath: canaryFile) else { return }

        let probe = Process()
        probe.executableURL = URL(fileURLWithPath: "/usr/bin/tail")
        probe.arguments = ["-f", canaryFile]
        probe.standardOutput = FileHandle.nullDevice
        probe.standardError = FileHandle.nullDevice

        do {
            try probe.run()
            selfTestProcesses[probe.processIdentifier] = probe
        } catch {
            return
        }
    }

    private func cleanupSelfTestProcesses() {
        for (_, proc) in selfTestProcesses where proc.isRunning {
            _ = kill(proc.processIdentifier, SIGKILL)
        }
        selfTestProcesses.removeAll()
    }

    public func exportAccessLogJSON() -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try? encoder.encode(accessLog)
    }

    // MARK: - Autostart at macOS Login & Quit Confirmation

    public func setLaunchAtLoginEnabled(_ enabled: Bool, executablePathOverride: String? = nil) {
        let plistURL = autoStartManager.launchAgentPlistURL(homeDirectory: homeDirectory)
        do {
            try autoStartManager.setEnabled(
                enabled,
                executablePath: executablePathOverride ?? Bundle.main.executablePath,
                homeDirectory: homeDirectory
            )
            if enabled, let hash = CodeSignatureInspector.sha256Hex(forFileAt: plistURL.path) {
                persistenceBaselineHashes[plistURL.path] = hash
                persistConfiguration()
            } else if !enabled {
                persistenceBaselineHashes.removeValue(forKey: plistURL.path)
                persistConfiguration()
            }
            syncLaunchAtLoginState()
            refreshSecurityPosture()
        } catch {
            launchAtLoginEnabled = autoStartManager.isEnabled(homeDirectory: homeDirectory)
            launchAtLoginStatusNote = "Failed to update LaunchAgent: \(error.localizedDescription)"
        }
    }

    private func syncLaunchAtLoginState() {
        let enabled = autoStartManager.isEnabled(homeDirectory: homeDirectory)
        launchAtLoginEnabled = enabled
        let plistPath = autoStartManager.launchAgentPlistURL(homeDirectory: homeDirectory).path
        if enabled {
            launchAtLoginStatusNote = "Active via macOS LaunchAgent (\(plistPath))"
        } else {
            launchAtLoginStatusNote = "Runs strictly from the macOS menu bar tray when enabled at login."
        }
    }

    public func quitConfirmationDetails() -> (title: String, message: String) {
        let title = "Quit ThieftBlock and Stop Protection?"
        var message = "Quitting ThieftBlock will disarm real-time secret monitoring across \(activeProtectedVaultCount) protected vaults (browsers, password managers, Keychain, and shell keys)."
        if !pendingHeldEvents.isEmpty {
            let count = pendingHeldEvents.count
            message += "\n\nWarning: \(count) currently frozen process\(count == 1 ? "" : "es") awaiting your verdict will be resumed on exit."
        }
        return (title, message)
    }

    // MARK: - Secure Periodic Auto-Update (`https://saturn.onefellow.com/d/thieftblock-latest.json`)

    public var updateManifestFeedURLString: String {
        autoUpdateManager.manifestURL.absoluteString
    }

    private func currentInstalledVersionAndBuild() -> (version: String, build: Int) {
        let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.0"
        let buildStr = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"
        return (ver, Int(buildStr) ?? 1)
    }

    private func configurePeriodicAutoUpdateTimer() {
        autoUpdateTimer?.cancel()
        autoUpdateTimer = nil

        guard allowBackgroundUpdateSchedule, autoUpdateEnabled else {
            if !autoUpdateEnabled {
                autoUpdateStatus = .idle
            }
            return
        }

        let timer = DispatchSource.makeTimerSource(queue: .main)
        let interval = Int(AutoUpdateSecurityPolicy.periodicCheckIntervalSeconds)
        // Initial non-blocking check 15s after startup, then every 6 hours with 5-minute macOS power-coalescing leeway
        timer.schedule(
            deadline: .now() + .seconds(15),
            repeating: .seconds(interval),
            leeway: .seconds(300)
        )
        timer.setEventHandler { [weak self] in
            guard let self, self.autoUpdateEnabled else { return }
            self.checkForUpdates(userInitiated: false)
        }
        autoUpdateTimer = timer
        timer.resume()
    }

    public func checkForUpdates(
        userInitiated: Bool = false,
        currentVersionOverride: String? = nil,
        currentBuildOverride: Int? = nil,
        targetAppURLOverride: URL? = nil
    ) {
        guard !isUpdateCheckInFlight else { return }
        isUpdateCheckInFlight = true
        autoUpdateStatus = .checking

        let installed = currentInstalledVersionAndBuild()
        let curVer = currentVersionOverride ?? installed.version
        let curBuild = currentBuildOverride ?? installed.build
        let updater = autoUpdateManager

        Task { @MainActor [weak self] in
            defer { self?.isUpdateCheckInFlight = false }
            guard let self else { return }

            do {
                let (manifest, isNewer) = try await updater.fetchLatestManifest(
                    currentVersion: curVer,
                    currentBuild: curBuild
                )
                guard isNewer else {
                    self.autoUpdateStatus = .upToDate(checkedAt: Date())
                    return
                }

                self.autoUpdateStatus = .updateAvailable(version: manifest.version)

                let (stagedAppURL, _) = try await updater.downloadAndStageVerifiedUpdate(
                    manifest: manifest,
                    currentVersion: curVer,
                    currentBuild: curBuild,
                    onPhaseChange: { [weak self] phase in
                        Task { @MainActor [weak self] in
                            self?.autoUpdateStatus = phase
                        }
                    }
                )

                self.stagedUpdateManifest = manifest
                self.stagedUpdateAppURL = stagedAppURL

                // Never interrupt an active held-process prompt automatically; defer swap until user resolves pending alerts
                if !self.pendingHeldEvents.isEmpty && !userInitiated {
                    self.autoUpdateStatus = .deferredPendingHeldAlerts(
                        version: manifest.version,
                        stagedAppPath: stagedAppURL.path
                    )
                    return
                }

                await self.performVerifiedInstallOrStageReady(
                    stagedAppURL: stagedAppURL,
                    manifest: manifest,
                    targetAppURL: targetAppURLOverride ?? Bundle.main.bundleURL
                )
            } catch {
                self.autoUpdateStatus = .error(message: error.localizedDescription)
            }
        }
    }

    public func installStagedUpdateNow(targetAppURLOverride: URL? = nil) {
        guard let stagedAppURL = stagedUpdateAppURL,
              let manifest = stagedUpdateManifest else {
            checkForUpdates(userInitiated: true)
            return
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.performVerifiedInstallOrStageReady(
                stagedAppURL: stagedAppURL,
                manifest: manifest,
                targetAppURL: targetAppURLOverride ?? Bundle.main.bundleURL
            )
        }
    }

    private func performVerifiedInstallOrStageReady(
        stagedAppURL: URL,
        manifest: UpdateManifest,
        targetAppURL: URL
    ) async {
        do {
            try AutoUpdateManager.validateTargetInstallBundleURL(targetAppURL)
        } catch {
            // Running from a read-only DMG or Xcode DerivedData: keep verified update staged and report clear guidance
            self.autoUpdateStatus = .readyToInstall(version: manifest.version, stagedAppPath: stagedAppURL.path)
            return
        }

        self.autoUpdateStatus = .installing(version: manifest.version)
        do {
            try await autoUpdateManager.installVerifiedStagedAppAndRelaunch(
                stagedAppURL: stagedAppURL,
                manifest: manifest,
                targetAppURL: targetAppURL,
                triggerCleanTermination: { [weak self] in
                    guard let self else { return }
                    self.isRestartingForVerifiedUpdate = true
                    self.stopMonitoring()
                    NSApplication.shared.terminate(nil)
                }
            )
        } catch {
            self.isRestartingForVerifiedUpdate = false
            self.autoUpdateStatus = .error(message: error.localizedDescription)
        }
    }

    // MARK: - Persistence Helpers

    private func syncCanaryState() {
        let canaryFile = CredentialHardener.canaryCredentialFilePath(homeDirectory: homeDirectory)
        isCanaryDeployed = FileManager.default.fileExists(atPath: canaryFile)
        if isCanaryDeployed && !vaults.contains(where: { $0.id == "canary.honeypot" }) {
            vaults.append(CredentialHardener.makeCanaryVault(homeDirectory: homeDirectory))
        }
    }

    private func syncSnapshot() {
        snapshotBox.write(
            PolicySnapshot(
                vaults: vaults,
                rules: trustRules,
                globalMode: globalMode,
                homeDirectory: homeDirectory
            )
        )
    }

    private var configFileURL: URL {
        storageDirectory.appendingPathComponent("config.json")
    }

    private func persistConfiguration() {
        let fm = FileManager.default
        if !fm.fileExists(atPath: storageDirectory.path) {
            try? fm.createDirectory(at: storageDirectory, withIntermediateDirectories: true)
        }
        let payload = PersistedConfig(
            globalMode: globalMode,
            vaults: vaults,
            trustRules: trustRules.filter { !$0.isExpired() && $0.allowedPID == nil },
            persistenceBaselineHashes: persistenceBaselineHashes,
            confirmBeforeQuit: confirmBeforeQuit,
            autoUpdateEnabled: autoUpdateEnabled
        )
        if let data = try? JSONEncoder().encode(payload) {
            try? data.write(to: configFileURL, options: .atomic)
        }
    }

    private func loadConfigurationIfPresent() {
        guard let data = try? Data(contentsOf: configFileURL),
              let decoded = try? JSONDecoder().decode(PersistedConfig.self, from: data) else {
            return
        }
        self.globalMode = decoded.globalMode
        // Merge catalog defaults with persisted modes/custom vaults so newly added built-in vaults are always present
        var merged = VaultCatalog.defaultVaults()
        for idx in merged.indices {
            if let saved = decoded.vaults.first(where: { $0.id == merged[idx].id }) {
                merged[idx].mode = saved.mode
            }
        }
        for custom in decoded.vaults where custom.category == .custom || custom.category == .canaryTrap {
            if !merged.contains(where: { $0.id == custom.id }) {
                merged.append(custom)
            }
        }
        self.vaults = merged
        self.trustRules = decoded.trustRules.filter { !$0.isExpired() }
        self.persistenceBaselineHashes = decoded.persistenceBaselineHashes
        self.confirmBeforeQuit = decoded.confirmBeforeQuit ?? true
        self.autoUpdateEnabled = decoded.autoUpdateEnabled ?? true
    }
}
