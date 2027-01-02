import AppKit
import Combine
import CryptoKit
import Foundation
import Security

private struct PolicySnapshot: Sendable {
    let vaults: [ProtectedVault]
    var rules: [TrustRule]
    let globalMode: VaultProtectionMode
    let homeDirectory: String
    var normalizedPrefixes: [[String]]
    let transferDestinations: TransferDestinationSnapshot

    init(
        vaults: [ProtectedVault],
        rules: [TrustRule],
        globalMode: VaultProtectionMode,
        homeDirectory: String,
        transferDestinations: TransferDestinationSnapshot,
        reusingPrefixesFrom previous: PolicySnapshot? = nil
    ) {
        self.vaults = vaults
        // Pre-freeze checks consult the snapshot directly, before full rule matching.
        self.rules = rules.filter { !$0.isBlockedInterpreterAllow }
        self.globalMode = globalMode
        self.homeDirectory = homeDirectory
        self.transferDestinations = transferDestinations
        if let prev = previous,
           Self.canReuseNormalizedPrefixes(vaults: vaults, homeDirectory: homeDirectory, previous: prev) {
            self.normalizedPrefixes = prev.normalizedPrefixes
        } else {
            // Avoid normalizing the entire catalog between exec notification and SIGSTOP.
            self.normalizedPrefixes = vaults.map { vault in
                PolicyEngine.effectiveVaultPrefixes(for: vault, homeDirectory: homeDirectory)
            }
        }
    }

    private static func canReuseNormalizedPrefixes(
        vaults: [ProtectedVault],
        homeDirectory: String,
        previous: PolicySnapshot
    ) -> Bool {
        guard previous.homeDirectory == homeDirectory,
              previous.normalizedPrefixes.count == vaults.count,
              previous.vaults.count == vaults.count else {
            return false
        }
        for idx in vaults.indices {
            if vaults[idx].id != previous.vaults[idx].id
                || vaults[idx].category != previous.vaults[idx].category
                || vaults[idx].monitoredPaths != previous.vaults[idx].monitoredPaths {
                return false
            }
        }
        return true
    }

    mutating func refreshNormalizedPrefixes() {
        normalizedPrefixes = vaults.map { vault in
            PolicyEngine.effectiveVaultPrefixes(for: vault, homeDirectory: homeDirectory)
        }
    }
}

private enum RuleConsumptionResult {
    case notFiniteRule
    case consumed
    case exhausted
}

private final class SynchronizedSnapshotBox: @unchecked Sendable {
    private let lock = NSLock()
    private var snapshot: PolicySnapshot
    private var exhaustedRuleIDs: Set<UUID> = []
    private var verifiedOwnerLogCooldown: [String: Date] = [:]
    private var seenWorkspaceSessions: [String: Date] = [:]
    private var sessionSlots: [String] = []
    private var nextSessionSlot = 0
    private var recentTransferCooldown: [String: Date] = [:]
    private var transferSlots: [String] = []
    private var nextTransferSlot = 0

    private func clearWorkspaceSessions() {
        seenWorkspaceSessions.removeAll()
        sessionSlots.removeAll()
        nextSessionSlot = 0
    }

    private func clearTransferCooldown() {
        recentTransferCooldown.removeAll()
        transferSlots.removeAll()
        nextTransferSlot = 0
    }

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
        if newValue.transferDestinations != snapshot.transferDestinations {
            clearTransferCooldown()
        }
        if newValue.globalMode != snapshot.globalMode || newValue.vaults != snapshot.vaults {
            verifiedOwnerLogCooldown.removeAll()
            clearWorkspaceSessions()
        }
        var adjusted = newValue
        if !exhaustedRuleIDs.isEmpty {
            let incomingIDs = Set(newValue.rules.map(\.id))
            exhaustedRuleIDs.formIntersection(incomingIDs)
            if !exhaustedRuleIDs.isEmpty {
                adjusted.rules.removeAll { exhaustedRuleIDs.contains($0.id) }
            }
        }
        snapshot = adjusted
        lock.unlock()
    }

    func clearOwnerLogCooldown() {
        lock.lock()
        verifiedOwnerLogCooldown.removeAll()
        clearWorkspaceSessions()
        clearTransferCooldown()
        lock.unlock()
    }

    func refreshNormalizedPrefixes() {
        lock.lock()
        snapshot.refreshNormalizedPrefixes()
        lock.unlock()
    }

    func shouldSuppressDuplicateTransferObservation(
        pid: Int32,
        sourcePath: String,
        destinationPath: String,
        deliveryState: TransferDeliveryState,
        now: Date = Date()
    ) -> Bool {
        let key = "\(pid)|\(deliveryState.rawValue)|\(sourcePath)|\(destinationPath)"
        lock.lock()
        defer { lock.unlock() }
        if let prev = recentTransferCooldown[key], now.timeIntervalSince(prev) < 8.0 {
            return true
        }
        if recentTransferCooldown[key] == nil {
            if transferSlots.count < 256 {
                transferSlots.append(key)
            } else {
                recentTransferCooldown.removeValue(forKey: transferSlots[nextTransferSlot])
                transferSlots[nextTransferSlot] = key
                nextTransferSlot = (nextTransferSlot + 1) % transferSlots.count
            }
        }
        recentTransferCooldown[key] = now
        return false
    }

    func recordWorkspaceSessionAccess(
        vaultID: String,
        sessionKey: String,
        now: Date = Date()
    ) -> (isFirstAccess: Bool, withinRepeatCooldown: Bool) {
        let key = "\(vaultID)|\(sessionKey)"
        lock.lock()
        defer { lock.unlock() }
        guard let previous = seenWorkspaceSessions[key] else {
            if sessionSlots.count < 512 {
                sessionSlots.append(key)
            } else {
                seenWorkspaceSessions.removeValue(forKey: sessionSlots[nextSessionSlot])
                sessionSlots[nextSessionSlot] = key
                nextSessionSlot = (nextSessionSlot + 1) % sessionSlots.count
            }
            seenWorkspaceSessions[key] = now
            return (isFirstAccess: true, withinRepeatCooldown: false)
        }
        if now.timeIntervalSince(previous) < 900.0 {
            return (isFirstAccess: false, withinRepeatCooldown: true)
        }
        seenWorkspaceSessions[key] = now
        return (isFirstAccess: false, withinRepeatCooldown: false)
    }

    func shouldSuppressVerifiedOwnerLog(executablePath: String, touchedPath: String, initialScan: Bool, now: Date = Date()) -> Bool {
        let cooldownPath = FileAccessMonitor.normalizedAllowedCooldownPath(touchedPath)
        let cooldownKey = "\(initialScan)|\(executablePath)|\(cooldownPath)"
        lock.lock()
        defer { lock.unlock() }
        if verifiedOwnerLogCooldown.count > 512 {
            verifiedOwnerLogCooldown = verifiedOwnerLogCooldown.filter {
                now.timeIntervalSince($0.value) < 900.0
            }
        }
        if let prev = verifiedOwnerLogCooldown[cooldownKey], now.timeIntervalSince(prev) < 900.0 {
            return true
        }
        verifiedOwnerLogCooldown[cooldownKey] = now
        return false
    }

    func consumeFiniteRuleUse(id: UUID) -> RuleConsumptionResult {
        lock.lock()
        defer { lock.unlock() }
        if exhaustedRuleIDs.contains(id) {
            return .exhausted
        }
        guard let idx = snapshot.rules.firstIndex(where: { $0.id == id }) else {
            return .exhausted
        }
        guard let remaining = snapshot.rules[idx].remainingUses else {
            return .notFiniteRule
        }
        guard remaining > 0 else {
            snapshot.rules.remove(at: idx)
            exhaustedRuleIDs.insert(id)
            return .exhausted
        }
        if remaining == 1 {
            snapshot.rules.remove(at: idx)
            exhaustedRuleIDs.insert(id)
        } else {
            snapshot.rules[idx].remainingUses = remaining - 1
        }
        return .consumed
    }
}

@MainActor
public final class ProtectionCoordinator: ObservableObject {
    @Published public var selectedTab: ControlCenterTab = .accessLog
    @Published public var focusedEventID: UUID?
    @Published public private(set) var globalMode: VaultProtectionMode {
        didSet {
            syncSnapshot()
            persistConfiguration()
            if activitySessionStarted, oldValue != globalMode {
                recordActivityMarker(ActivityMarker(.modeChanged, mode: globalMode, previousMode: oldValue))
            }
        }
    }
    @Published public var vaults: [ProtectedVault] {
        didSet {
            syncSnapshot()
            persistConfiguration()
        }
    }
    // A final use consumes permission for future opens, without revoking the current open.
    private var consumingRuleID: UUID?

    static func shouldInvalidateDescriptors(removing rule: TrustRule, consuming id: UUID?) -> Bool {
        rule.action == .allow && rule.allowedPID == nil && !(rule.id == id && rule.remainingUses == 1)
    }

    @Published public var trustRules: [TrustRule] {
        didSet {
            let policyChanged = oldValue.count != trustRules.count
                || !zip(oldValue, trustRules).allSatisfy { $0.hasSamePolicySemantics(as: $1) }
            if policyChanged {
                ruleTelemetrySaveTask?.cancel()
                ruleTelemetrySaveTask = nil
                for (id, source) in sessionExitSources where !trustRules.contains(where: { $0.id == id }) {
                    source.cancel()
                    sessionExitSources.removeValue(forKey: id)
                }
                let removedNonPIDAllowRule = oldValue.contains { prev in
                    Self.shouldInvalidateDescriptors(removing: prev, consuming: consumingRuleID)
                        && !trustRules.contains(where: { $0.id == prev.id })
                }
                syncSnapshot()
                if removedNonPIDAllowRule {
                    monitor.invalidateOpenDescriptorLatches()
                }
                scheduleNextRuleExpirationSweep()
                persistConfiguration()
            } else {
                scheduleRuleTelemetrySave()
            }
        }
    }
    @Published public var mutedAlerts: [MutedAlertRule] = [] {
        didSet {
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
    @Published public var appLanguage: AppLanguage {
        didSet {
            LocalizationManager.shared.setPreference(appLanguage)
            syncLaunchAtLoginState()
            if selfGuardEnabled {
                refreshSelfGuardStatus()
            }
            if let lastErr = lastAutoUpdateError, case .error = autoUpdateStatus {
                autoUpdateStatus = .error(message: lastErr.localizedMessage(lang: L10n.current))
            }
            persistConfiguration()
        }
    }
    @Published public var activityLogRetention: ActivityLogRetention {
        didSet {
            guard oldValue != activityLogRetention else { return }
            persistConfiguration()
            pruneAccessLog()
        }
    }
    @Published public var unattendedHoldTimeout: UnattendedHoldTimeout = .indefinite {
        didSet {
            guard oldValue != unattendedHoldTimeout else { return }
            persistConfiguration()
            if unattendedHoldTimeout.timeoutSeconds != nil && !pendingHeldEvents.isEmpty {
                checkHeldProcesses()
            }
        }
    }
    @Published public private(set) var autoUpdateStatus: AutoUpdateStatus = .idle
    @Published public private(set) var lastAutoUpdateError: AutoUpdateError?
    @Published public private(set) var stagedUpdateManifest: UpdateManifest?
    @Published public private(set) var stagedUpdateAppURL: URL?
    @Published public private(set) var isRestartingForVerifiedUpdate: Bool = false
    @Published public private(set) var isAuthorizedQuitApproved: Bool = false
    @Published public private(set) var isSystemLogoutOrShutdownApproved: Bool = false
    @Published public private(set) var selfGuardEnabled: Bool = false
    @Published public private(set) var selfGuardStatus: SelfGuardDaemonStatus = .disabled
    @Published public private(set) var lastSelfGuardError: SelfGuardError?
    @Published public private(set) var launchAtLoginEnabled: Bool = false
    @Published public private(set) var launchAtLoginStatusNote: String = ""
    private(set) var activityRevision: UInt64 = 0
    @Published public private(set) var accessLog: [AccessEvent] = [] {
        didSet {
            activityRevision &+= 1
            scheduleActivityHistorySave()
        }
    }
    @Published private(set) var activityMarkers: [ActivityMarker] = [] {
        didSet {
            activityRevision &+= 1
            scheduleActivityHistorySave()
        }
    }
    @Published private(set) var activityHistoryError: String?
    @Published public private(set) var pendingHeldEvents: [AccessEvent] = []
    // Keep partial one-time decisions out of the active policy until the final hold clears.
    private var deferredResumeRules: [Int32: [TrustRule]] = [:]
    @Published public private(set) var identityReports: [AppIdentityReport] = [] {
        didSet { hijackedAppsCount = identityReports.lazy.filter { $0.health == .tamperedOrHijacked }.count }
    }
    @Published public private(set) var credentialAuditItems: [CredentialAuditItem] = [] {
        didSet { insecureCredentialsCount = credentialAuditItems.lazy.filter { $0.exists && !$0.isSecure }.count }
    }
    @Published public private(set) var credentialActionError: String?
    @Published public private(set) var isHardeningCredentials = false
    @Published public private(set) var isScanningCredentials = false
    private var credentialScanGeneration: UInt64 = 0
    nonisolated(unsafe) private var credentialScan: Task<Void, Never>?
    @Published private(set) var isCheckingSignatures = false
    @Published private(set) var lastSignatureCheck: Date?
    nonisolated(unsafe) private var signatureScan: Task<Void, Never>?
    nonisolated(unsafe) private var persistenceScan: Task<Void, Never>?
    @Published public private(set) var persistenceEntries: [PersistenceWatchEntry] = [] {
        didSet { startupChangeCount = persistenceEntries.lazy.filter(\.isNewlyAddedOrChanged).count }
    }
    @Published public private(set) var endpointSecurityStatus: EndpointSecurityStatus = .disabled
    @Published public private(set) var hasFullDiskAccess: Bool = false
    @Published public private(set) var isCanaryDeployed: Bool = false
    @Published private var viewedVaultAlertID: UUID? {
        didSet { scheduleActivityHistorySave() }
    }
    @Published public private(set) var resolvedIncidentEvents: [UUID: Date] = [:] {
        didSet {
            resolutionRevision &+= 1
            scheduleActivityHistorySave()
        }
    }
    private(set) var resolutionRevision: UInt64 = 0
    @Published private(set) var recoveryChecks: [UUID: Set<String>] = [:] {
        didSet { scheduleActivityHistorySave() }
    }

    var latestVaultAlert: AccessEvent? {
        // Only the newest alert gets a badge. Never surface a backlog after viewing it.
        guard let latest = accessLog.first(where: \.wasAlerted), latest.id != viewedVaultAlertID else { return nil }
        return latest
    }
    @Published public private(set) var configurationError: String?
    @Published private(set) var hasUnsignedLegacySettings = false

    var configurationWarning: String? {
        if let configurationError { return configurationError }
        guard hasUnsignedLegacySettings else { return nil }
        return L10n.tr("Previous settings were skipped because ThieftBlock couldn’t verify them.",
                       "Pominięto poprzednie ustawienia, ponieważ ThieftBlock nie mógł ich zweryfikować.")
    }
    @Published public private(set) var canaryStatus: String?
    @Published public private(set) var workspaceActionError: String?
    @Published public var approvedTransferDrives: [ApprovedTransferDrive] = [] {
        didSet {
            transferDestinationSnapshot = transferDestinationSnapshot.withApprovedDriveIDs(Set(approvedTransferDrives.map(\.id)))
            syncSnapshot()
            persistConfiguration()
        }
    }
    @Published public private(set) var transferDestinationSnapshot: TransferDestinationSnapshot
    @Published public private(set) var learningSession: LearningSessionState = LearningSessionState()
    @Published public private(set) var lastLearningPromotionNotice: String?

    public var isLearningModeActive: Bool {
        learningSession.phase == .active
    }

    public var isLearningReviewPending: Bool {
        learningSession.phase == .pendingReview
    }

    public var learningSidebarBadgeCount: Int {
        guard learningSession.phase == .pendingReview else { return 0 }
        return learningSession.eligibleCandidates.count
    }

    public var onCriticalAlert: ((AccessEvent) -> Void)?
    public var onLearningReviewReady: (() -> Void)?

    public let homeDirectory: String
    private let storageDirectory: URL
    private let policyEngine: PolicyEngine
    private let interceptor: ProcessInterceptor
    private let hardener: CredentialHardener
    private let autoStartManager: AutoStartManager
    private let autoUpdateManager: AutoUpdateManager
    public let selfGuardManager: SelfGuardManager
    private let monitor: FileAccessMonitor
    private let snapshotBox: SynchronizedSnapshotBox
    private var persistenceBaselineHashes: [String: String] = [:]
    private var baselineInitialized = false
    private var selfTestProcesses: [Int32: Process] = [:]
    nonisolated(unsafe) private var autoUpdateTimer: DispatchSourceTimer?
    nonisolated(unsafe) private var logRetentionTimer: DispatchSourceTimer?
    nonisolated(unsafe) private var holdTimer: DispatchSourceTimer?
    nonisolated(unsafe) private var sessionExitSources: [UUID: DispatchSourceProcess] = [:]
    static let automaticPostureRefreshTTL: TimeInterval = 300

    private var configurationKey: SymmetricKey?
    private var wakeObserver: NSObjectProtocol?
    private var powerObservers: [NSObjectProtocol] = []
    private var appActiveObserver: NSObjectProtocol?
    private var lastAutomaticPostureRefreshAt: Date?
    private var mountObservers: [NSObjectProtocol] = []
    private var discoveringDestinations = false
    private var refreshDestinationsAgain = false
    private var hasCustomTransferSnapshotOverride = false
    private var isUpdateCheckInFlight: Bool = false
    private let autoStartMonitoringEnabled: Bool
    private let allowBackgroundUpdateSchedule: Bool
    private var activitySessionStarted = false
    private var historyStore: ActivityHistoryStore?
    private var historyNeedsClear = false
    nonisolated(unsafe) private var historySaveTask: Task<Void, Never>?
    private var ruleTelemetrySaveTask: Task<Void, Never>?
    private var learningCandidateSaveTask: Task<Void, Never>?
    nonisolated(unsafe) private var learningTimer: DispatchSourceTimer?
    nonisolated(unsafe) private var ruleExpirationTask: Task<Void, Never>?
    nonisolated(unsafe) private var selfGuardStatusRefreshTask: Task<Void, Never>?
    private var historySaveGeneration = 0
    private var historySaveInProgress = false
    private var historySaveNeeded = false
    private var restoredEventIDs: Set<UUID> = []

    private struct PersistedConfig: Codable {
        var globalMode: VaultProtectionMode
        var vaults: [ProtectedVault]
        var trustRules: [TrustRule]
        var mutedAlerts: [MutedAlertRule]?
        var persistenceBaselineHashes: [String: String]
        var baselineInitialized: Bool?
        var confirmBeforeQuit: Bool?
        var selfGuardEnabled: Bool?
        var autoUpdateEnabled: Bool?
        var appLanguage: AppLanguage?
        var activityLogRetention: ActivityLogRetention?
        var unattendedHoldTimeout: UnattendedHoldTimeout?
        var approvedTransferDrives: [ApprovedTransferDrive]?
        var learningSession: LearningSessionState?
    }

    public init(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        storageDirectory: URL? = nil,
        policyEngine: PolicyEngine = PolicyEngine(),
        interceptor: ProcessInterceptor = .shared,
        hardener: CredentialHardener = CredentialHardener(),
        autoStartManager: AutoStartManager = AutoStartManager(),
        autoUpdateManager: AutoUpdateManager = AutoUpdateManager(),
        selfGuardManager: SelfGuardManager = SelfGuardManager(),
        monitor: FileAccessMonitor = FileAccessMonitor(),
        autoStartMonitoring: Bool = true,
        enableInitialLearningOnFreshInstall: Bool = false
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
        self.selfGuardManager = selfGuardManager
        self.monitor = monitor
        self.autoStartMonitoringEnabled = autoStartMonitoring
        self.allowBackgroundUpdateSchedule = autoStartMonitoring
            && !AppRuntime.isXCTestHost

        let initialVaults = VaultCatalog.defaultVaults(configurationDirectory: self.storageDirectory.appendingPathComponent("Config").path)
        let initialTransferSnapshot = TransferDestinationSnapshot(destinations: [], homeDirectory: homeDirectory)
        self.globalMode = .armedHold
        self.vaults = initialVaults
        self.trustRules = []
        self.confirmBeforeQuit = true
        self.autoUpdateEnabled = true
        self.appLanguage = .system
        self.activityLogRetention = .threeDays
        self.transferDestinationSnapshot = initialTransferSnapshot
        self.snapshotBox = SynchronizedSnapshotBox(
            PolicySnapshot(
                vaults: initialVaults,
                rules: [],
                globalMode: .armedHold,
                homeDirectory: homeDirectory,
                transferDestinations: initialTransferSnapshot
            )
        )

        loadConfigurationIfPresent(enableInitialLearningOnFreshInstall: enableInitialLearningOnFreshInstall)
        reconcileLearningSession(now: Date(), notifyUI: false)
        configureLearningExpirationTimer()
        if !approvedTransferDrives.isEmpty {
            self.transferDestinationSnapshot = self.transferDestinationSnapshot.withApprovedDriveIDs(
                Set(approvedTransferDrives.map(\.id))
            )
        }
        LocalizationManager.shared.setPreference(self.appLanguage)
        restoreActivityHistory()
        if autoStartManager.refreshExecutablePathIfNeeded(homeDirectory: homeDirectory),
           !persistenceBaselineHashes.isEmpty {
            let plistPath = autoStartManager.launchAgentPlistURL(homeDirectory: homeDirectory).path
            if let hash = CodeSignatureInspector.sha256Hex(forFileAt: plistPath) {
                persistenceBaselineHashes[plistPath] = hash
                persistConfiguration()
            }
        }
        syncLaunchAtLoginState()
        configureSelfGuardCallbacksAndStartupState()
        syncCanaryState()
        syncSnapshot()
        if autoStartMonitoring {
            refreshSecurityPosture()
            startMonitoring()
        } else {
            refreshTransferDestinations()
            refreshCredentialAudit()
        }
        configurePeriodicAutoUpdateTimer()
        configureLogRetentionMaintenance()
    }

    deinit {
        signatureScan?.cancel()
        persistenceScan?.cancel()
        credentialScan?.cancel()
        ruleTelemetrySaveTask?.cancel()
        learningCandidateSaveTask?.cancel()
        learningTimer?.cancel()
        ruleExpirationTask?.cancel()
        selfGuardStatusRefreshTask?.cancel()
        historySaveTask?.cancel()
        holdTimer?.cancel()
        autoUpdateTimer?.cancel()
        logRetentionTimer?.cancel()
        for source in sessionExitSources.values {
            source.cancel()
        }
    }

    var activeSessionExitWatcherCount: Int {
        sessionExitSources.count
    }

    // MARK: - Computed Dashboard Metrics

    public var activeProtectedVaultCount: Int {
        vaults.filter { $0.mode != .disabled && $0.category != .agentWorkspace }.count
    }

    public var installedVaultCount: Int {
        vaults.filter { $0.mode != .disabled && $0.category != .agentWorkspace && $0.isInstalled(homeDirectory: homeDirectory) }.count
    }

    public var agentWorkspaces: [ProtectedVault] {
        vaults.filter { $0.category == .agentWorkspace }
    }

    public var alertsTodayCount: Int {
        let cal = Calendar.current
        return accessLog.filter {
            $0.wasAlerted && cal.isDateInToday($0.timestamp)
        }.count
    }

    // Update sidebar counts with scan results, not on every Activity notification.
    public private(set) var hijackedAppsCount = 0
    public private(set) var insecureCredentialsCount = 0
    private(set) var startupChangeCount = 0

    // MARK: - Monitoring Lifecycle

    func monitorSnapshot() -> MonitorSnapshot {
        monitor.snapshot()
    }

    public func startMonitoring() {
        // Ensure no Apple system daemons (e.g. AuthenticationServicesAgent) remain suspended from a prior run
        interceptor.resumeSuspendedSystemDaemons()

        guard globalMode != .disabled else {
            cancelAllSessionExitSources()
            monitor.stop()
            endpointSecurityStatus = .disabled
            return
        }

        reconcileSessionExitWatchers()
        let preFreeze = makePreExecFreezeCallback()
        let handler = makeTransferAwareDetectionCallback()
        let box = self.snapshotBox
        let engine = self.policyEngine
        if !hasCustomTransferSnapshotOverride {
            refreshTransferDestinations()
        }
        configureVolumeMountObservers()
        monitor.start(
            vaults: vaults,
            homeDirectory: homeDirectory,
            transferDestinationCPrefixes: transferDestinationSnapshot.cPrefixes,
            shouldPreemptivelyFreeze: preFreeze,
            isAuthorizedAtimeReader: { actor, touchedPath in
                let snap = box.read()
                let nonFiniteRules = snap.rules.filter { $0.remainingUses == nil }
                return engine.evaluateFileAccess(
                    actor: actor,
                    touchedPath: touchedPath,
                    operation: "reads",
                    detectionLayer: "APFS Atime Sentinel",
                    vaults: snap.vaults,
                    rules: nonFiniteRules,
                    globalMode: .armedHold,
                    homeDirectory: snap.homeDirectory,
                    normalizedPrefixes: snap.normalizedPrefixes
                )?.verdict == .allowed
            },
            allowUnidentifiedProtectedOpen: { path in
                let snap = box.read()
                return engine.allowsUnidentifiedOpen(
                    path: path,
                    vaults: snap.vaults,
                    globalMode: snap.globalMode,
                    homeDirectory: snap.homeDirectory,
                    normalizedPrefixes: snap.normalizedPrefixes
                )
            },
            onWatchedTopologyChanged: {
                box.refreshNormalizedPrefixes()
            },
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
        signatureScan?.cancel()
        persistenceScan?.cancel()
        credentialScan?.cancel()
        if ruleTelemetrySaveTask != nil {
            ruleTelemetrySaveTask?.cancel()
            ruleTelemetrySaveTask = nil
            persistConfiguration()
        }
        if learningCandidateSaveTask != nil {
            learningCandidateSaveTask?.cancel()
            learningCandidateSaveTask = nil
            persistConfiguration()
        }
        learningTimer?.cancel()
        learningTimer = nil
        ruleExpirationTask?.cancel()
        ruleExpirationTask = nil
        selfGuardStatusRefreshTask?.cancel()
        selfGuardStatusRefreshTask = nil
        autoUpdateTimer?.cancel()
        autoUpdateTimer = nil
        logRetentionTimer?.cancel()
        logRetentionTimer = nil
        if let obs = wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
            wakeObserver = nil
        }
        for obs in powerObservers {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
        }
        powerObservers.removeAll()
        if let activeObs = appActiveObserver {
            NotificationCenter.default.removeObserver(activeObs)
            appActiveObserver = nil
        }
        removeVolumeMountObservers()
        pauseProtection()
    }

    private func cancelAllSessionExitSources() {
        for source in sessionExitSources.values {
            source.cancel()
        }
        sessionExitSources.removeAll()
    }

    private func reconcileSessionExitWatchers() {
        for rule in trustRules where sessionExitSources[rule.id] == nil {
            if let lookup = rule.keychainLookup, rule.expiresAt == nil, rule.allowedPID == nil {
                watchSessionExit(ruleID: rule.id, caller: lookup.watchedSessionCaller)
            } else if let ws = rule.workspaceScope, ws.isSessionBound, let coord = ws.coordinator {
                watchSessionExit(ruleID: rule.id, caller: coord)
            } else if let pid = rule.allowedPID,
                      let startUs = rule.allowedPIDStartTimeMicroseconds,
                      startUs > 0 {
                watchResumedProcessExit(pid: pid, expectedStartMicroseconds: startUs, ruleIDs: [rule.id])
            }
        }
    }

    private func pauseProtection() {
        holdTimer?.cancel()
        holdTimer = nil
        cancelAllSessionExitSources()
        snapshotBox.clearOwnerLogCooldown()
        monitor.stop()
        let outcomes = interceptor.resumeAllHeldProcesses()
        let unresolved = interceptor.currentlyHeldPIDs()
        deferredResumeRules = deferredResumeRules.filter { unresolved.contains($0.key) }
        pendingHeldEvents.removeAll { !unresolved.contains($0.actor.pid) }
        for idx in pendingHeldEvents.indices {
            pendingHeldEvents[idx].intervention = .failed
        }
        for idx in accessLog.indices where accessLog[idx].isProcessCurrentlyHeld {
            let pid = accessLog[idx].actor.pid
            accessLog[idx].recordIntervention(outcomes[pid] ?? .processAlreadyExited)
            accessLog[idx].isProcessCurrentlyHeld = unresolved.contains(pid)
        }
        if !pendingHeldEvents.isEmpty { startHoldWatchdog() }
        cleanupSelfTestProcesses()
        endpointSecurityStatus = .disabled
    }

    func makePreExecFreezeCallback() -> ProcessLifecycleMonitor.PreExecFreezeCheck {
        let engine = self.policyEngine
        let procInterceptor = self.interceptor
        let box = self.snapshotBox

        return { pid, executablePath, processName, arguments, matchedVaultPaths in
            let snap = box.read()
            guard snap.globalMode == .armedHold || snap.globalMode == .strictStop else {
                return false
            }
            guard procInterceptor.isSafeToSignal(pid: pid, processName: processName, executablePath: executablePath) else {
                return false
            }
            guard !ProcessInterceptor.isTrustedInteractiveShell(
                pid: pid,
                executablePath: executablePath,
                arguments: arguments
            ) else {
                return false
            }
            // The writable Data volume is not part of the sealed system volume.
            // Framework CLI script runtimes under `/System/Library/Frameworks/` (e.g. `JavaScriptCore.framework/.../jsc`)
            // must still be pre-frozen whenever they target any protected vault (`CWE-693`).
            if executablePath.hasPrefix("/System/")
                && PolicyEngine.isAppleSystemBinaryPath(executablePath)
                && !ProcessInfoRecord.isScriptRunner(executablePath: executablePath, processName: processName) {
                // Only pre-freeze a system app for an enforcing custom target that has not designated it as an owner.
                guard executablePath.hasPrefix("/System/Applications/") else { return false }
                return matchedVaultPaths.contains { path in
                    guard let vault = engine.matchingVault(
                        forPath: path, in: snap.vaults, homeDirectory: snap.homeDirectory,
                        normalizedPrefixes: snap.normalizedPrefixes
                    ) else { return false }
                    let effective = PolicyEngine.resolveEffectiveMode(globalMode: snap.globalMode, vaultMode: vault.mode)
                    guard vault.category == .custom, (effective == .armedHold || effective == .strictStop) else {
                        return false
                    }
                    if vault.isOwnerlessCustomVault {
                        return true
                    }
                    let ownsViaBundle = vault.appBundlePaths.contains { bundle in
                        let expanded = bundle.hasPrefix("~/") ? snap.homeDirectory + String(bundle.dropFirst(1)) : bundle
                        return executablePath.hasPrefix(expanded + "/")
                    }
                    return !ownsViaBundle
                        && !vault.ownerMatcher.allowedAppleProcessNames.contains(processName)
                        && !vault.ownerMatcher.allowedExecutableNames.contains(processName)
                        && vault.ownerMatcher.pinnedExecutables[executablePath] == nil
                }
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

            // Check vault targets first to minimize the race between exec and SIGSTOP.
            for path in matchedVaultPaths {
                guard let vault = engine.matchingVault(
                    forPath: path,
                    in: snap.vaults,
                    homeDirectory: snap.homeDirectory,
                    normalizedPrefixes: snap.normalizedPrefixes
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

                // A path cannot validate an app's signer or an approval's code hash. Hold until
                // full policy evaluation, which resumes verified owners and matching approvals.
                guard PolicyEngine.isAppleSystemBinaryPath(executablePath),
                      !snap.rules.contains(where: {
                          $0.action == .deny && !$0.isExpired() && ($0.vaultID == nil || $0.vaultID == vault.id)
                              && $0.executablePath == executablePath
                      }) else { return true }
                let isShellOnHistoryVault = vault.id == "shell.history"
                    && PolicyEngine.shellHistoryInteractiveShellNames.contains(processName)
                let isCandidateCLI = (vault.ownerMatcher.allowedExecutableNames.contains(processName)
                    || vault.ownerMatcher.allowedAppleProcessNames.contains(processName))
                    && !isShellOnHistoryVault
                if isCandidateCLI && PolicyEngine.isTrustedCLIInstallLocation(executablePath, processName: processName) {
                    // Freeze owner tools that are about to ship the credential file itself to a remote destination
                    if PolicyEngine.ownerToolTransferReason(
                        processName: processName,
                        arguments: arguments,
                        matchedPath: path,
                        homeDirectory: snap.homeDirectory,
                        stdinRegularFilePath: ProcessInspector.regularFileDescriptorPath(pid: pid, fd: STDIN_FILENO)
                    ) != nil {
                        return true
                    }
                    continue
                }

                return true
            }

            // B. CLI credential-harvester & heuristic check (`security`, `osascript`, `gpg --export-secret*`, `op`, `git credential fill`, heuristics)
            let lowerName = processName.lowercased()
            if lowerName == "aws", PolicyEngine.requestsAWSCredentials(arguments),
               let aws = snap.vaults.first(where: { $0.id == "shell.aws" }) {
                let mode = PolicyEngine.resolveEffectiveMode(globalMode: snap.globalMode, vaultMode: aws.mode)
                return mode == .armedHold || mode == .strictStop
            }
            let joinedLower = arguments.joined(separator: " ").lowercased()
            let isInlineShell = ["sh", "bash", "zsh", "dash", "ksh", "fish"].contains(lowerName)
                && PolicyEngine.hasInlineShellCommandFlag(arguments)
            let isSecDump = PolicyEngine.detectSecurityCLIExtractionMode(
                processName: processName,
                arguments: arguments,
                isInlineShell: isInlineShell
            ) != nil
            let isFakeDialog = (lowerName == "osascript" || (isInlineShell && joinedLower.contains("osascript")))
                && PolicyEngine.containsOsascriptHiddenAnswerPrompt(joinedLower)
                || (lowerName == "osascript" && PolicyEngine.hasOsascriptFileHiddenAnswerPrompt(
                    arguments: arguments,
                    stdinRegularFilePath: ProcessInspector.regularFileDescriptorPath(pid: pid, fd: STDIN_FILENO),
                    homeDirectory: snap.homeDirectory
                ))
            let isGPGSecretExport = (lowerName == "gpg" || lowerName == "gpg2")
                && joinedLower.contains("--export-secret")
            let is1PasswordDump = PolicyEngine.is1PasswordSecretExtractionCommand(
                processName: processName,
                arguments: arguments,
                isInlineShell: isInlineShell
            )
            let canonName = PolicyEngine.canonicalVersionedCLIToolName(processName).lowercased()
            let cmdTokens = arguments.count > 1 ? Array(arguments.dropFirst()) : []
            let isGHTokenDump = canonName == "gh" && PolicyEngine.isGitHubCLITokenExportCommand(cmdTokens)
            let isGCloudTokenDump = canonName == "gcloud" && PolicyEngine.isGCloudTokenExportCommand(cmdTokens)
            let isAzTokenDump = canonName == "az" && PolicyEngine.isAzureTokenExportCommand(cmdTokens)
            let isGitCredentialDump = (lowerName == "git" && PolicyEngine.isGitCredentialFillInvocation(arguments: arguments))
            let isSFTPStdinBatch = (lowerName == "sftp" && PolicyEngine.isSFTPStdinBatchMode(arguments))
            let hasDirectCLIDump = isSecDump || isFakeDialog || isGPGSecretExport || is1PasswordDump
                || isGHTokenDump || isGCloudTokenDump || isAzTokenDump || isGitCredentialDump || isSFTPStdinBatch
            let heuristicHit = hasDirectCLIDump
                ? nil
                : ExfiltrationHeuristicEngine.evaluateCommandHeuristics(
                    processName: processName,
                    arguments: arguments,
                    displayChain: processName
                )

            if hasDirectCLIDump || heuristicHit != nil {
                let targetVaultID: String = {
                    if let h = heuristicHit { return h.preferredVaultID }
                    if isSFTPStdinBatch { return "shell.ssh" }
                    if isGPGSecretExport { return "shell.gnupg" }
                    if is1PasswordDump { return "pm.1password" }
                    if isGitCredentialDump || isGHTokenDump { return "shell.tokens" }
                    if isGCloudTokenDump { return "shell.cloudkube" }
                    if isAzTokenDump { return "shell.azure" }
                    if isSecDump,
                       lowerName == "security",
                       let query = PolicyEngine.parseSecurityPasswordQuery(arguments),
                       !query.hasExtraOperands,
                       let matched = snap.vaults.first(where: { v in
                           v.mode != .disabled && v.keychainServiceLabels.contains(query.service)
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
                return true
            }

            return false
        }
    }

    typealias LegacyDetectionCallback = @Sendable (
        _ actor: ProcessInfoRecord,
        _ touchedPath: String,
        _ operation: String,
        _ layer: String,
        _ isPreAuthorizedKernelCall: Bool,
        _ payloadMatch: PayloadTargetMatch?,
        _ initialScan: Bool
    ) -> Bool

    func makeDetectionCallback() -> LegacyDetectionCallback {
        let cb = makeTransferAwareDetectionCallback()
        return { actor, touchedPath, operation, layer, isKernelPreOpen, payloadMatch, initialScan in
            cb(actor, touchedPath, operation, layer, isKernelPreOpen, payloadMatch, initialScan, [])
        }
    }

    func makeTransferAwareDetectionCallback() -> FileAccessMonitor.DetectionCallback {
        let engine = self.policyEngine
        let procInterceptor = self.interceptor
        let box = self.snapshotBox

        return { [weak self] actor, touchedPath, operation, layer, isKernelPreOpen, payloadMatch, initialScan, writableTransferPaths in
            let isHeuristicAtimeOnly = (layer == "APFS Atime Sentinel")
            let destinationOnly = layer == FileAccessMonitor.transferOnlyLayer

            var snap = box.read()
            var candidateDecision: PolicyDecision?
            var matchedRuleID: UUID?
            var consumedUse = false
            var rejectedExhaustedIDs = Set<UUID>()

            for _ in 0..<8 {
                var effectiveRules = snap.rules
                if !rejectedExhaustedIDs.isEmpty {
                    effectiveRules.removeAll { rejectedExhaustedIDs.contains($0.id) }
                }

                if layer == "CLI Guard" {
                    candidateDecision = engine.evaluateCommandLineThreat(
                        actor: actor,
                        vaults: snap.vaults,
                        rules: effectiveRules,
                        globalMode: snap.globalMode,
                        homeDirectory: snap.homeDirectory
                    )
                } else if let match = payloadMatch {
                    candidateDecision = engine.evaluatePayloadMatch(
                        actor: actor,
                        match: match,
                        vaults: snap.vaults,
                        rules: effectiveRules,
                        globalMode: snap.globalMode,
                        homeDirectory: snap.homeDirectory,
                        normalizedPrefixes: snap.normalizedPrefixes
                    )
                } else {
                    candidateDecision = engine.evaluateFileAccess(
                        actor: actor,
                        touchedPath: touchedPath,
                        operation: operation,
                        detectionLayer: layer,
                        vaults: snap.vaults,
                        rules: effectiveRules,
                        globalMode: snap.globalMode,
                        homeDirectory: snap.homeDirectory,
                        normalizedPrefixes: snap.normalizedPrefixes
                    )
                }

                guard let evaluated = candidateDecision else {
                    return true
                }

                let ruleID = (isHeuristicAtimeOnly || destinationOnly) ? nil : evaluated.matchedRuleID
                guard let id = ruleID,
                      effectiveRules.first(where: { $0.id == id })?.remainingUses != nil else {
                    matchedRuleID = ruleID
                    break
                }

                switch box.consumeFiniteRuleUse(id: id) {
                case .consumed:
                    matchedRuleID = id
                    consumedUse = true
                    candidateDecision = evaluated
                case .notFiniteRule:
                    matchedRuleID = id
                    candidateDecision = evaluated
                case .exhausted:
                    // Another concurrent detection consumed the final token first: re-evaluate without this exhausted rule (CWE-362).
                    rejectedExhaustedIDs.insert(id)
                    snap = box.read()
                    candidateDecision = nil
                    continue
                }
                break
            }

            guard let resolvedDecision = candidateDecision else {
                return false
            }

            // Evaluate removable media, network share, and cloud-sync folder transfer evidence.
            // Query CWD lazily only for candidate copy/archive/redirect commands so non-transfer execs pay 0 extra syscalls.
            let observedTransfer: TransferObservation? = {
                guard !isHeuristicAtimeOnly else { return nil }
                if !writableTransferPaths.isEmpty {
                    return TransferAuditEngine.detectOpenDescriptorTransfer(
                        actor: actor,
                        sourcePath: resolvedDecision.touchedPath,
                        vault: resolvedDecision.vault,
                        sourceAccessAuthorized: resolvedDecision.verdict == .allowed,
                        writableDestinationPaths: writableTransferPaths,
                        snapshot: snap.transferDestinations,
                        homeDirectory: snap.homeDirectory
                    )
                }
                if payloadMatch != nil,
                   TransferAuditEngine.mayContainCommandTransferIntent(
                       processName: actor.processName,
                       arguments: actor.arguments
                   ) {
                    let cwd = actor.pid > 1 ? ProcessInspector.currentWorkingDirectory(for: actor.pid) : nil
                    return TransferAuditEngine.detectCommandTransfer(
                        actor: actor,
                        sourcePath: resolvedDecision.touchedPath,
                        vault: resolvedDecision.vault,
                        cwd: cwd,
                        snapshot: snap.transferDestinations,
                        homeDirectory: snap.homeDirectory
                    )
                }
                return nil
            }()

            // A destination opened after the source is evidence, not a second source access.
            if destinationOnly && observedTransfer == nil { return true }
            if let transfer = observedTransfer,
               destinationOnly || resolvedDecision.verdict == .allowed || resolvedDecision.verdict == .watched,
               !consumedUse,
               box.shouldSuppressDuplicateTransferObservation(
                   pid: actor.pid,
                   sourcePath: transfer.sourcePath,
                   destinationPath: transfer.destinationPath,
                   deliveryState: transfer.deliveryState
               ) {
                return true
            }

            // Post-policy log-flood cooldown: ONLY suppress redundant 15m re-open entries AFTER PolicyEngine verified
            // genuine built-in vault ownership (`.ownerAccess` with no user TrustRule involved) AND no unapproved transfer occurred.
            let eligibleForOwnerCooldown = layer == "VNode/libproc"
                || layer == "UNIX Socket/libproc"
                || (layer == "CLI Guard" && resolvedDecision.vault.id == "pm.keychain")
            let ownerCooldownActorPath = (resolvedDecision.vault.id == "pm.keychain" && actor.isKeychainPasswordLookup)
                ? (actor.keychainCaller?.executablePath ?? actor.executablePath)
                : actor.executablePath
            if eligibleForOwnerCooldown,
               resolvedDecision.verdict == .allowed,
               resolvedDecision.threatKind == .ownerAccess,
               resolvedDecision.matchedRuleID == nil,
               observedTransfer == nil,
               box.shouldSuppressVerifiedOwnerLog(
                   executablePath: ownerCooldownActorPath,
                   touchedPath: resolvedDecision.touchedPath,
                   initialScan: initialScan
               ) {
                return true
            }

            // Workspace first-access visibility notice & Watch-Only repeat-flood suppression:
            // Log a clear First-Access Notice the first time an agent/host session touches an opt-in workspace boundary,
            // and suppress redundant `.watched` file-read floods within the same session cooldown (never suppressing
            // symlink bypasses, injection flags, unapproved external/sync transfers, credential vaults, or Armed/Strict holds/stops).
            var firstWorkspaceAccess: Bool? = nil
            if resolvedDecision.vault.isAgentWorkspace && !isHeuristicAtimeOnly && !destinationOnly,
               resolvedDecision.threatKind == .unauthorizedVaultAccess,
               (observedTransfer == nil || observedTransfer?.isApprovedDestination == true),
               actor.suspiciousFlags.isEmpty, resolvedDecision.matchedRuleID == nil {
                let attribution = AgentAttribution.analyze(actor)
                let notice = box.recordWorkspaceSessionAccess(
                    vaultID: resolvedDecision.vault.id,
                    sessionKey: attribution.sessionNoticeKey
                )
                if notice.isFirstAccess {
                    firstWorkspaceAccess = true
                } else if notice.withinRepeatCooldown,
                          resolvedDecision.verdict == .watched,
                          resolvedDecision.threatKind == .unauthorizedVaultAccess,
                          observedTransfer == nil,
                          !initialScan {
                    return true
                }
            }

            // COPY non-blocking invariant:
            // Never add SIGSTOP or SIGKILL from destination correlation or transfer inference alone.
            // Only operations already unauthorized on the protected source (or verified OS pre-open authorization)
            // may hold/deny; authorized readers copying to unapproved drives/shares/sync folders record an
            // observation-only `.watched` audit event (`intervention == nil`).
            var finalVerdict = resolvedDecision.verdict
            var finalThreatKind = resolvedDecision.threatKind
            var finalReason = resolvedDecision.reason
            var finalOperation = isHeuristicAtimeOnly ? "access time changed" : resolvedDecision.operation

            if let transfer = observedTransfer {
                let deliveryNote = transfer.deliveryState.localizedExplanation(
                    destinationKind: transfer.destinationKind,
                    lang: .english
                )
                let transferOp = transfer.deliveryState == .commandIntentOnly
                    ? "copy intent"
                    : "writable destination observed"
                if destinationOnly {
                    finalVerdict = .watched
                    finalThreatKind = .removableOrCloudTransfer
                    finalOperation = transferOp
                    finalReason = "\(actor.displayChain): \(resolvedDecision.vault.name) → \(transfer.destinationLabel). \(deliveryNote)."
                } else if resolvedDecision.verdict == .allowed {
                    if !transfer.isApprovedDestination {
                        finalVerdict = .watched
                        finalThreatKind = .removableOrCloudTransfer
                        finalOperation = transferOp
                        finalReason = "\(actor.displayChain) accessed \(resolvedDecision.vault.name) with transfer to \(transfer.destinationLabel) (\(transfer.destinationKind.localizedTitle(lang: .english)), \(transfer.confidence.localizedBadge(lang: .english).lowercased())). \(deliveryNote)."
                    } else {
                        finalOperation = transferOp
                        finalReason = "\(actor.displayChain): \(resolvedDecision.vault.name) → approved drive \(transfer.destinationLabel). \(deliveryNote)."
                    }
                } else if resolvedDecision.verdict == .watched && finalThreatKind == .unauthorizedVaultAccess && !transfer.isApprovedDestination {
                    finalThreatKind = .removableOrCloudTransfer
                    finalOperation = transferOp
                    finalReason = "\(resolvedDecision.reason) Destination: \(transfer.destinationLabel) (\(transfer.confidence.localizedBadge(lang: .english).lowercased())). \(deliveryNote)."
                }
            }

            // Keep the observation in Activity. An atime change alone cannot identify a reader.
            if isHeuristicAtimeOnly, !isKernelPreOpen, payloadMatch == nil, writableTransferPaths.isEmpty,
               resolvedDecision.vault.id == "shell.gnupg", resolvedDecision.matchedRuleID == nil,
               finalThreatKind == .unauthorizedVaultAccess, finalVerdict.isThreat,
               !actor.hasInjectionOrDebugAbuse, actor.supplyChainManager == nil {
                let root = snap.homeDirectory + "/.gnupg/"
                if touchedPath.hasPrefix(root),
                   touchedPath.dropFirst(root.count).wholeMatch(of: #/reader_[0-9]+\.status/#) != nil {
                    finalVerdict = .watched
                }
            }

            var intervention: InterventionOutcome? = finalVerdict.isThreat ? .alertOnly : nil
            var holdEvidence: HoldEvidence?
            let isTrustedShell = finalVerdict.isThreat && !actor.hasInjectionOrDebugAbuse
                && actor.supplyChainManager == nil && ProcessInterceptor.isTrustedInteractiveShell(
                    pid: actor.pid,
                    executablePath: actor.executablePath,
                    arguments: actor.arguments,
                    codeSignature: actor.codeSignature
                )
            // Post-hoc APFS atime heuristics lack direct causal FD/argv proof, so alert without signaling a bystander PID

            if !isKernelPreOpen && !isTrustedShell && !isHeuristicAtimeOnly && !destinationOnly {
                switch resolvedDecision.verdict {
                case .held:
                    if procInterceptor.isConfirmedSuspendedGeneration(
                        pid: actor.pid,
                        expectedStartTimeMicroseconds: actor.startTimeMicroseconds
                    ) {
                        intervention = .suspended
                        holdEvidence = procInterceptor.holdEvidence(pid: actor.pid)
                    } else {
                        let outcome = procInterceptor.holdProcess(
                            pid: actor.pid,
                            processName: actor.processName,
                            executablePath: actor.executablePath,
                            expectedStartTimeMicroseconds: actor.startTimeMicroseconds
                        )
                        intervention = InterventionOutcome(outcome)
                        if intervention == .stopSent {
                            holdEvidence = procInterceptor.holdEvidence(pid: actor.pid)
                            if holdEvidence?.observedState == "SSTOP" { intervention = .suspended }
                        }
                    }
                case .stopped:
                    let outcome = procInterceptor.terminateProcess(
                        pid: actor.pid,
                        processName: actor.processName,
                        executablePath: actor.executablePath,
                        expectedStartTimeMicroseconds: actor.startTimeMicroseconds
                    )
                    intervention = InterventionOutcome(outcome)
                case .allowed, .watched, .alertOnly:
                    break
                }
            } else if isKernelPreOpen && !destinationOnly {
                // In EndpointSecurity pre-open kernel mode, denying open() stops the access cleanly without killing
                if resolvedDecision.verdict == .held || resolvedDecision.verdict == .stopped {
                    finalVerdict = .stopped
                    intervention = .openDenied
                }
            }

            var event = AccessEvent(
                actor: actor,
                vaultID: resolvedDecision.vault.id,
                vaultName: resolvedDecision.vault.name,
                vaultCategory: resolvedDecision.vault.category,
                touchedPath: resolvedDecision.touchedPath,
                operation: finalOperation,
                verdict: finalVerdict,
                threatKind: finalThreatKind,
                reason: isHeuristicAtimeOnly && actor.pid == 0
                    ? L10n.tr("Access time changed. Reader unknown.", "Zmienił się czas dostępu. Nieznany czytelnik.")
                    : isHeuristicAtimeOnly
                    ? L10n.tr("Access time changed. The displayed process is only a possible reader.",
                              "Zmienił się czas dostępu. Nie potwierdzono odczytu przez wskazany proces.")
                    : finalReason,
                detectionLayer: layer,
                isProcessCurrentlyHeld: intervention == .stopSent || intervention == .suspended,
                intervention: intervention,
                observedOnInitialScan: initialScan ? true : nil,
                isFirstWorkspaceAccess: firstWorkspaceAccess,
                transferObservation: observedTransfer,
                requiresVaultScopedApproval: (resolvedDecision.vault.isOwnerlessCustomVault
                    || resolvedDecision.vault.category == .canaryTrap) ? true : nil
            )
            event.holdEvidence = holdEvidence

            Task { @MainActor [weak self] in
                self?.ingestDetectedEvent(event, matchedRuleID: matchedRuleID)
            }

            return finalVerdict == .allowed || finalVerdict == .watched
        }
    }

    /// Direct entry point used by live callbacks and deterministic unit tests.
    public func ingestDetectedEvent(_ event: AccessEvent, matchedRuleID: UUID? = nil) {
        let effectiveRuleID = matchedRuleID ?? event.matchedRuleID
        var recordedFiniteHit = false
        if let ruleID = effectiveRuleID,
           let idx = trustRules.firstIndex(where: { $0.id == ruleID }),
           let remaining = trustRules[idx].remainingUses {
            if remaining <= 1 {
                consumingRuleID = ruleID
                defer { consumingRuleID = nil }
                trustRules.remove(at: idx)
                recordedFiniteHit = true
            } else {
                trustRules[idx].remainingUses = remaining - 1
                trustRules[idx].hitCount += 1
                trustRules[idx].lastMatchedAt = event.timestamp
                recordedFiniteHit = true
            }
        }

        if event.verdict.isThreat {
            // Avoid re-logging or re-alerting if this exact PID + vault is already awaiting user resolution
            if event.verdict == .held,
               pendingHeldEvents.contains(where: { $0.actor.pid == event.actor.pid && $0.vaultID == event.vaultID }) {
                return
            }
        } else if event.verdict == .allowed && event.resolutionNote == nil && event.transferObservation == nil {
            // Deduplicate overlapping multi-layer detections for the exact same allowed PID & vault within 3s
            // (e.g. `ssh` audited at CLI Guard exec and simultaneously connecting to `SSH_AUTH_SOCK`).
            let isDuplicateAllowed = accessLog.prefix(16).contains { existing in
                !restoredEventIDs.contains(existing.id)
                    && existing.verdict == .allowed
                    && existing.transferObservation == nil
                    && existing.resolutionNote == nil
                    && existing.observedOnInitialScan == event.observedOnInitialScan
                    && existing.actor.pid == event.actor.pid
                    && existing.vaultID == event.vaultID
                    && abs(event.timestamp.timeIntervalSince(existing.timestamp)) < 3.0
                    && (FileAccessMonitor.normalizedAllowedCooldownPath(existing.touchedPath) == FileAccessMonitor.normalizedAllowedCooldownPath(event.touchedPath)
                        || existing.detectionLayer == "CLI Guard"
                        || event.detectionLayer == "CLI Guard")
            }
            if isDuplicateAllowed {
                return
            }
        }

        if !recordedFiniteHit,
           let ruleID = effectiveRuleID,
           let idx = trustRules.firstIndex(where: { $0.id == ruleID }) {
            trustRules[idx].hitCount += 1
            trustRules[idx].lastMatchedAt = event.timestamp
        }

        var event = event
        if event.matchedRuleID == nil {
            event.matchedRuleID = effectiveRuleID
        }
        if event.requiresVaultScopedApproval == nil {
            if event.vaultCategory == .canaryTrap
                || vaults.first(where: { $0.id == event.vaultID })?.isOwnerlessCustomVault == true {
                event.requiresVaultScopedApproval = true
            }
        }
        let isMutedAlertOnly = isEventMuted(event)
        if isMutedAlertOnly {
            // Mute affects notification delivery. Activity groups repeated observations
            // for display without discarding distinct readers or incident evidence.
            event.isMuted = true
            if event.resolutionNote == nil {
                event.resolutionNote = "Muted by alert rule"
            }
        }

        // Detection callbacks can reach the main actor out of timestamp order.
        let insertionIndex = accessLog.firstIndex { $0.timestamp <= event.timestamp } ?? accessLog.endIndex
        accessLog.insert(event, at: insertionIndex)
        pruneAccessLog()

        if learningSession.phase == .active {
            reconcileLearningSession(now: Date(), notifyUI: true)
            if learningSession.phase == .active {
                recordLearningObservation(event)
            }
        }

        if event.verdict.isThreat && !isMutedAlertOnly {
            if event.isProcessCurrentlyHeld {
                pendingHeldEvents.removeAll { $0.actor.pid == event.actor.pid && $0.vaultID == event.vaultID }
                pendingHeldEvents.insert(event, at: 0)
                startHoldWatchdog()
            }
            onCriticalAlert?(event)
        }
    }

    private func startHoldWatchdog() {
        guard holdTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250))
        timer.setEventHandler { [weak self] in
            self?.checkHeldProcesses()
        }
        holdTimer = timer
        timer.resume()
    }

    static func timeoutResolution(_ outcome: InterceptOutcome, duration: String) -> (verdict: AccessVerdict, note: String) {
        let verdict: AccessVerdict
        switch outcome {
        case .stopped: verdict = .stopped
        case .processAlreadyExited, .targetProcessRecycled, .resumed: verdict = .watched
        case .held, .protectedSystemProcess, .permissionDenied, .activeInputEventTap: verdict = .alertOnly
        }
        let label = InterventionOutcome(outcome).label(.english)
        return (verdict, "Unattended hold timed out (\(duration)) — \(label)")
    }

    func checkHeldProcesses(now: Date = Date()) {
        if let timeoutSec = unattendedHoldTimeout.timeoutSeconds {
            let timedOutSnapshot = pendingHeldEvents.filter {
                $0.isProcessCurrentlyHeld
                    && now.timeIntervalSince($0.timestamp) >= timeoutSec
                    && !($0.resolutionNote?.hasPrefix("Unattended hold timed out (") == true
                        && ($0.intervention == .failed || $0.intervention == .protectedSystemProcess))
            }
            var timedOutPIDs = Set<Int32>()
            for expired in timedOutSnapshot where timedOutPIDs.insert(expired.actor.pid).inserted {
                let outcome = interceptor.terminateHeldProcess(
                    pid: expired.actor.pid, expectedStart: expired.actor.startTimeMicroseconds)
                let resolution = Self.timeoutResolution(outcome, duration: unattendedHoldTimeout.canonicalDurationTag)
                if outcome == .stopped || outcome == .processAlreadyExited {
                    selfTestProcesses.removeValue(forKey: expired.actor.pid)
                }
                updateEventState(
                    eventID: expired.id,
                    pid: expired.actor.pid,
                    expectedStart: expired.actor.startTimeMicroseconds,
                    newVerdict: resolution.verdict,
                    note: resolution.note,
                    outcome: outcome
                )
            }
        }

        var checked = Set<Int32>()
        let candidateHolds = pendingHeldEvents.isEmpty
            ? accessLog.filter(\.isProcessCurrentlyHeld)
            : pendingHeldEvents.filter(\.isProcessCurrentlyHeld)
        for event in candidateHolds {
            let pid = event.actor.pid
            guard checked.insert(pid).inserted else { continue }
            let (outcome, evidence) = interceptor.checkHold(pid: pid)
            // Do not republish and persist the entire log on every unchanged watchdog tick.
            if let evidence, outcome != .held || event.holdEvidence?.observedState != evidence.observedState || (evidence.observedState == "SSTOP" && event.intervention != .suspended) {
                for index in accessLog.indices where accessLog[index].actor.pid == pid && accessLog[index].isProcessCurrentlyHeld {
                    accessLog[index].recordHoldObservation(evidence, outcome: outcome)
                }
                for index in pendingHeldEvents.indices where pendingHeldEvents[index].actor.pid == pid {
                    pendingHeldEvents[index].recordHoldObservation(evidence, outcome: outcome)
                }
            }
            let note: String
            var updatedVerdict: AccessVerdict = .watched
            switch outcome {
            case .held:
                continue
            case .stopped:
                note = evidence?.watchdogKillNote ?? L10n.tr("Watchdog sent SIGKILL.", "Strażnik wysłał SIGKILL.")
                updatedVerdict = .stopped
            case .activeInputEventTap:
                note = "Resumed — active macOS input tap detected"
                updatedVerdict = .alertOnly
            case .protectedSystemProcess, .permissionDenied:
                if case .permissionDenied(let code) = outcome {
                    note = L10n.tr("Watchdog could not verify or enforce hold (\(code)).",
                                   "Strażnik nie mógł sprawdzić lub wymusić wstrzymania (\(code)).")
                } else {
                    note = InterventionOutcome.protectedSystemProcess.label(L10n.current)
                }
                guard event.resolutionNote != note,
                      let index = accessLog.firstIndex(where: { $0.id == event.id }) else { continue }
                accessLog[index].resolutionNote = note
                accessLog[index].intervention = InterventionOutcome(outcome)
                onCriticalAlert?(accessLog[index])
                continue
            case .processAlreadyExited, .targetProcessRecycled, .resumed:
                note = L10n.tr("Original process no longer held.", "Pierwotny proces nie jest już wstrzymany.")
            }
            updateEventState(
                eventID: event.id,
                pid: pid,
                expectedStart: event.actor.startTimeMicroseconds,
                newVerdict: updatedVerdict,
                note: note,
                outcome: outcome
            )
            if (outcome == .stopped || outcome == .activeInputEventTap),
               let updated = accessLog.first(where: { $0.id == event.id }) {
                onCriticalAlert?(updated)
            }
        }
        if pendingHeldEvents.isEmpty && !accessLog.contains(where: \.isProcessCurrentlyHeld) {
            holdTimer?.cancel()
            holdTimer = nil
        }
    }

    // MARK: - Alert & Held Process Resolution

    // A group links alerts for review only. It deliberately omits the account
    // and must never be used in place of KeychainLookupScope.matches.
    private struct GitHubAlertGroup {
        let agent: AncestorProcess
        let callerPath: String
        let service: String
        let vaultID: String

        init?(_ event: AccessEvent) {
            guard event.isLiveKeychainLookupObservation,
                  let query = KeychainLookupScope.gitHubQuery(event.actor),
                  let caller = event.actor.keychainCaller,
                  let candidate = KeychainLookupScope.gitHubSessionCandidate(event.actor) else { return nil }
            agent = candidate
            callerPath = caller.executablePath
            service = query.service
            vaultID = event.vaultID
        }

        // The reference caller path was already validated above. Compare
        // directly rather than running the Homebrew path regex for each row.
        func contains(_ entry: AccessEvent) -> Bool {
            let actor = entry.actor
            return entry.vaultID == vaultID && entry.isLiveKeychainLookupObservation
                && actor.ancestry.last?.executablePath == callerPath && actor.ancestry.last?.scriptPath == nil
                && actor.suspiciousFlags.isEmpty && actor.supplyChainManager == nil
                && actor.codeSignature.isValid && actor.codeSignature.isApplePlatformBinary
                && KeychainLookupScope.gitHubQuery(actor)?.service == service
                && KeychainLookupScope.gitHubAgent(actor) == agent
        }
    }

    func nextRelatedLookup(for event: AccessEvent) -> UUID? {
        nextRelatedLookup(for: event, in: pendingHeldEvents)
    }

    func nextRelatedLookup(for event: AccessEvent, in pendingHeldEvents: [AccessEvent]) -> UUID? {
        guard pendingHeldEvents.count > 1, event.requiresLiveDecision,
              let group = GitHubAlertGroup(event) else { return nil }
        var first: UUID?
        var found = false
        for pending in pendingHeldEvents {
            if pending.id == event.id { found = true; continue }
            guard pending.requiresLiveDecision, group.contains(pending) else { continue }
            if found { return pending.id }
            if first == nil { first = pending.id }
        }
        return found ? first : nil
    }

    // Display only. Never inspect a live process or use this group to authorize
    // a request. The log is newest first, so stop at the edge of the window.
    func recentLookupCount(for event: AccessEvent, now: Date = Date()) -> Int {
        let actor = event.actor
        guard event.isLiveKeychainLookupObservation, let caller = actor.keychainCaller else { return 0 }
        let group = GitHubAlertGroup(event)
        let cutoff = now.addingTimeInterval(group == nil ? -60 : -120)
        var count = 0
        for entry in accessLog {
            if entry.timestamp <= cutoff { break }
            guard entry.timestamp <= now, entry.vaultID == event.vaultID, entry.isLiveKeychainLookupObservation,
                  !restoredEventIDs.contains(entry.id) else { continue }
            if let group {
                guard group.contains(entry) else { continue }
            } else {
                guard entry.actor.keychainCaller == caller, entry.actor.arguments == actor.arguments else { continue }
            }
            count += 1
        }
        return count
    }

    public struct PendingSiblingBatch: Equatable, Sendable {
        public let coordinatorPID: Int32
        public let coordinatorStartTimeMicroseconds: UInt64
        public let coordinatorName: String
        public let vaultID: String
        public let denyEventIDs: [UUID]
        public let allowOnceEventIDs: [UUID]

        public var denyCount: Int { denyEventIDs.count }
        public var allowOnceCount: Int { allowOnceEventIDs.count }
    }

    private func siblingCoordinatorAnchor(for event: AccessEvent) -> AncestorProcess? {
        guard let parent = event.actor.ancestry.last,
              parent.pid == event.actor.ppid, parent.pid > 1,
              (parent.startTimeMicroseconds ?? 0) > 0,
              parent.isInteractiveShell != true,
              (event.actor.startTimeMicroseconds ?? 0) > 0 else { return nil }

        // A terminal or IDE session may contain many unrelated tasks. Only group direct
        // children of an identified agent or a short-lived build coordinator.
        switch event.agentAttribution.agentState {
        case .identified(_, _, let coordinator):
            return coordinator == parent ? parent : nil
        case .unknown:
            let tool = ProcessInspector.fastLastPathComponent(parent.executablePath)
            return ["cargo", "make", "gmake", "ninja", "xcodebuild", "swift-build"].contains(tool) ? parent : nil
        case .unknownSharedHost, .unknownAmbiguousAncestry:
            return nil
        }
    }

    public func pendingSiblingBatch(for event: AccessEvent) -> PendingSiblingBatch? {
        pendingSiblingBatch(for: event, in: pendingHeldEvents)
    }

    func pendingSiblingBatch(for event: AccessEvent, in pendingHeldEvents: [AccessEvent]) -> PendingSiblingBatch? {
        guard event.requiresLiveDecision,
              pendingHeldEvents.count > 1,
              let anchor = siblingCoordinatorAnchor(for: event),
              let anchorStart = anchor.startTimeMicroseconds else {
            return nil
        }

        let matchingSiblings = pendingHeldEvents.filter { pending in
            pending.requiresLiveDecision
                && pending.vaultID == event.vaultID
                && pending.threatKind == event.threatKind
                && pending.actor.uid == event.actor.uid
                && pending.actor.executablePath == event.actor.executablePath
                && pending.actor.codeSignature.cdHash == event.actor.codeSignature.cdHash
                && abs(pending.timestamp.timeIntervalSince(event.timestamp)) <= 5
                && siblingCoordinatorAnchor(for: pending) == anchor
        }
        guard matchingSiblings.count > 1, matchingSiblings.contains(where: { $0.id == event.id }) else { return nil }

        let denyIDs = matchingSiblings.map(\.id)
        let eventAttribution = event.agentAttribution
        let canBatchAllowEvent = !event.actor.isKeychainPasswordLookup
            && event.threatKind != .symlinkOrAliasBypass
            && !event.actor.hasInjectionOrDebugAbuse

        let allowIDs: [UUID]
        if !canBatchAllowEvent {
            allowIDs = []
        } else {
            allowIDs = matchingSiblings.compactMap { sibling in
                guard sibling.actor.codeSignature.isValid,
                      sibling.actor.codeSignature.cdHash?.isEmpty == false,
                      sibling.actor.suspiciousFlags == event.actor.suspiciousFlags,
                      !sibling.actor.isKeychainPasswordLookup,
                      sibling.threatKind != .symlinkOrAliasBypass,
                      !sibling.actor.hasInjectionOrDebugAbuse else {
                    return nil
                }
                if sibling.actor.isScriptRunner || sibling.actor.isGenericReaderOrExfiltrationLOLBin {
                    guard !event.actor.arguments.isEmpty, sibling.actor.arguments == event.actor.arguments else {
                        return nil
                    }
                }
                if event.vaultCategory == .agentWorkspace {
                    let sibAttr = sibling.agentAttribution
                    guard event.supportsWorkspaceTask(eventAttribution),
                          sibling.supportsWorkspaceTask(sibAttr) else {
                        return nil
                    }
                    return sibling.id
                }
                return sibling.id
            }
        }

        return PendingSiblingBatch(
            coordinatorPID: anchor.pid,
            coordinatorStartTimeMicroseconds: anchorStart,
            coordinatorName: anchor.name,
            vaultID: event.vaultID,
            denyEventIDs: denyIDs,
            allowOnceEventIDs: allowIDs.count > 1 && allowIDs.contains(event.id) ? allowIDs : []
        )
    }

    public func allowSiblingBatchOnce(for event: AccessEvent, displayed: PendingSiblingBatch, triggerEvent: NSEvent? = nil) {
        guard !event.isSelfGuardNotice, !event.readerUnconfirmed,
              let initialBatch = pendingSiblingBatch(for: event),
              initialBatch == displayed, initialBatch.allowOnceCount > 1 else {
            return
        }
        let executeBatch: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            guard let current = coordinator.pendingHeldEvents.first(where: { $0.id == event.id }),
                  let liveBatch = coordinator.pendingSiblingBatch(for: current),
                  liveBatch == displayed else {
                return
            }
            let targetIDs = Set(liveBatch.allowOnceEventIDs)
            let snapshot = coordinator.pendingHeldEvents.filter { targetIDs.contains($0.id) }
            for sibling in snapshot {
                guard coordinator.interceptor.canApproveHold(
                    pid: sibling.actor.pid, expectedStartTimeMicroseconds: sibling.actor.startTimeMicroseconds
                ) else { continue }
                coordinator.applyApproval(sibling, duration: .once, applyToAllVaults: false, expectedSession: nil)
            }
        }
        guard selfGuardEnabled else {
            executeBatch(self)
            return
        }
        let lang = L10n.current
        let reason = L10n.tr(
            "resume \(initialBatch.allowOnceCount) held processes from “\(initialBatch.coordinatorName)” once",
            "wznowić jednorazowo \(initialBatch.allowOnceCount) wstrzymane procesy z „\(initialBatch.coordinatorName)”",
            lang: lang
        )
        performGuardedAction("Approve access", triggerEvent: triggerEvent, reason: reason, requireOwner: false, perform: executeBatch)
    }

    public func denyAndKillSiblingBatch(for event: AccessEvent, displayed: PendingSiblingBatch) {
        guard !event.isSelfGuardNotice, !event.readerUnconfirmed,
              let batch = pendingSiblingBatch(for: event),
              batch == displayed, batch.denyCount > 1 else {
            return
        }
        let targetIDs = Set(batch.denyEventIDs)
        let snapshot = pendingHeldEvents.filter { targetIDs.contains($0.id) }
        for sibling in snapshot {
            denyAndKillEvent(sibling, createPermanentBlockRule: false)
        }
    }

    private func watchSessionExit(ruleID: UUID, caller: AncestorProcess) {
        sessionExitSources[ruleID]?.cancel()
        let source = DispatchSource.makeProcessSource(identifier: caller.pid, eventMask: .exit, queue: .main)
        source.setEventHandler { [weak self] in
            self?.removeTrustRule(id: ruleID)
        }
        // The caller may have exited while the prompt was open or before registration completed.
        source.setRegistrationHandler { [weak self] in
            guard let stamp = ProcessInspector.queryActivityStamp(for: caller.pid),
                  stamp.startSec * 1_000_000 + stamp.startUsec == caller.startTimeMicroseconds else {
                self?.removeTrustRule(id: ruleID)
                return
            }
        }
        sessionExitSources[ruleID] = source
        source.resume()
    }

    /// Returns the live process coordinator that bounds a `.session` workspace task approval, if unambiguous.
    private func workspaceSessionCoordinator(for event: AccessEvent, attribution: AgentAttribution) -> AncestorProcess? {
        switch attribution.agentState {
        case .identified(_, _, let coord):
            return (coord.pid > 1 && (coord.startTimeMicroseconds ?? 0) > 0) ? coord : nil
        case .unknownSharedHost(let host):
            guard host.pid > 1, let start = host.startTimeMicroseconds, start > 0 else { return nil }
            return AncestorProcess(
                pid: host.pid,
                name: host.name,
                executablePath: host.executablePath,
                scriptPath: host.scriptPath,
                startTimeMicroseconds: start
            )
        case .unknownAmbiguousAncestry:
            return nil
        case .unknown:
            if let anchor = attribution.terminal ?? attribution.application,
               anchor.pid > 1,
               let start = anchor.startTimeMicroseconds,
               start > 0 {
                return AncestorProcess(
                    pid: anchor.pid,
                    name: anchor.name,
                    executablePath: anchor.executablePath,
                    scriptPath: anchor.scriptPath,
                    startTimeMicroseconds: start
                )
            }
            guard event.actor.pid > 1,
                  let start = event.actor.startTimeMicroseconds,
                  start > 0 else {
                return nil
            }
            return AncestorProcess(
                pid: event.actor.pid,
                name: event.actor.processName,
                executablePath: event.actor.executablePath,
                scriptPath: AgentAttribution.extractActorScriptPath(event.actor),
                startTimeMicroseconds: start
            )
        }
    }

    /// Returns `true` when `event` is eligible for a multi-process timed/session workspace task approval (`5m`, `15m`, `1h`, `session`).
    /// Fails closed (`false`) on unconfirmed readers, ambiguous ancestry, escaping workspace links, or unattributed inline `-c`/`-e` scripts.
    public func canCreateTimedWorkspaceApproval(for event: AccessEvent) -> Bool {
        workspaceTaskTarget(for: event, attribution: event.agentAttribution) != nil
    }

    private func workspaceTaskTarget(for event: AccessEvent, attribution: AgentAttribution) -> AncestorProcess? {
        guard event.supportsWorkspaceTask(attribution),
              let target = AgentWorkspacePathPolicy.canonicalPath(for: event.touchedPath, homeDirectory: homeDirectory),
              let vault = PolicyEngine().matchingVault(forPath: target, in: vaults, homeDirectory: homeDirectory),
              vault.isAgentWorkspace, vault.id == event.vaultID else { return nil }
        return workspaceSessionCoordinator(for: event, attribution: attribution)
    }

    static func approvalReason(_ event: AccessEvent, duration: RuleDuration, allVaults: Bool,
                               session: AncestorProcess?, lang: ResolvedLanguage) -> String {
        // Process and service names are untrusted. Keep the system prompt on one
        // line and never include the command line, account name or query values.
        func label(_ value: String) -> String {
            let text = value.unicodeScalars.prefix(64).map { scalar -> String in
                switch scalar.properties.generalCategory {
                case .control, .format, .lineSeparator, .paragraphSeparator, .initialPunctuation, .finalPunctuation:
                    return "�"
                default: return String(scalar)
                }
            }.joined()
            return text + (value.unicodeScalars.dropFirst(64).isEmpty ? "" : "…")
        }
        let period = duration.localizedTitle(lang: lang).lowercased()
        if !allVaults, let caller = event.actor.keychainCaller {
            let name = label(ProcessInspector.fastLastPathComponent(caller.executablePath))
            let query = PolicyEngine.parseSecurityPasswordQuery(event.actor.arguments)
            let service = query.flatMap { $0.hasExtraOperands ? nil : $0.service }
            let target = service.map { " “\(label($0))”" } ?? ""
            let limit: String
            if duration == .session, let session {
                let owner = label(ProcessInspector.fastLastPathComponent(session.executablePath))
                limit = L10n.tr("until \(owner) exits", "do zakończenia procesu \(owner)", lang: lang)
            } else {
                limit = period
            }
            return L10n.tr("approve a Keychain lookup\(target) by “\(name)” (\(limit))",
                           "zatwierdzić zapytanie do Pęku kluczy\(target) z programu „\(name)” (\(limit))", lang: lang)
        }
        let scope = allVaults ? L10n.tr("all vaults", "wszystkich sejfów", lang: lang)
            : label(event.localizedVaultDisplayName(lang: lang))
        let name = label(event.actor.processName)
        return L10n.tr("allow “\(name)” to access \(scope) (\(period))",
                       "zezwolić aplikacji „\(name)” na dostęp do \(scope) (\(period))", lang: lang)
    }

    public func allowEvent(
        _ event: AccessEvent,
        duration: RuleDuration,
        applyToAllVaults: Bool = false,
        triggerEvent: NSEvent? = nil,
        expectedSession: AncestorProcess? = nil
    ) {
        guard !event.isSelfGuardNotice, !event.readerUnconfirmed else { return }
        guard selfGuardEnabled else {
            applyApproval(event, duration: duration, applyToAllVaults: applyToAllVaults, expectedSession: expectedSession)
            return
        }
        let reason = Self.approvalReason(event, duration: duration, allVaults: applyToAllVaults,
                                         session: expectedSession, lang: L10n.current)
        performGuardedAction("Approve access", triggerEvent: triggerEvent, reason: reason,
            requireOwner: duration != .once || applyToAllVaults) { coordinator in
            // The original hold may have expired or been resolved during authentication.
            guard let current = coordinator.accessLog.first(where: { $0.id == event.id }),
                  current.actor == event.actor, current.vaultID == event.vaultID,
                  current.verdict == event.verdict, current.requiresLiveDecision == event.requiresLiveDecision,
                  current.resolutionNote == event.resolutionNote else { return }
            if current.requiresLiveDecision {
                guard coordinator.pendingHeldEvents.contains(where: { $0.id == current.id }),
                      coordinator.interceptor.canApproveHold(pid: current.actor.pid,
                          expectedStartTimeMicroseconds: current.actor.startTimeMicroseconds) else { return }
            } else {
                guard current.canManageFutureAccess else { return }
            }
            coordinator.applyApproval(current, duration: duration, applyToAllVaults: applyToAllVaults, expectedSession: expectedSession)
        }
    }

    private func applyApproval(_ event: AccessEvent, duration: RuleDuration, applyToAllVaults: Bool,
                               expectedSession: AncestorProcess?) {
        guard !event.isSelfGuardNotice else { return }
        guard !event.readerUnconfirmed else {
            NSLog("Cannot grant trust based on an access timestamp")
            return
        }
        let targetVault = vaults.first(where: { $0.id == event.vaultID })
        let isCanaryEvent = (event.vaultCategory == .canaryTrap) || (targetVault?.category == .canaryTrap)
        if isCanaryEvent {
            guard duration != .forever, !applyToAllVaults else {
                NSLog("Rejected permanent or unscoped approval for canary tripwire %@", event.vaultID)
                return
            }
        }
        let requiresVaultScope = (event.requiresVaultScopedApproval == true) || (targetVault?.isOwnerlessCustomVault == true)
        if requiresVaultScope {
            guard !applyToAllVaults else {
                NSLog("Rejected unscoped all-vaults approval for vault-scoped custom vault %@", event.vaultID)
                return
            }
        }
        let isWorkspaceEvent = (event.vaultCategory == .agentWorkspace)
            || (targetVault?.category == .agentWorkspace)
        var resolvedScriptPin: (canonicalPath: String, sha256: String)? = nil
        if isWorkspaceEvent {
            guard duration != .forever, !applyToAllVaults else {
                NSLog("Rejected permanent or unscoped approval for agent workspace %@", event.vaultID)
                return
            }
        } else if event.actor.isGenericReaderOrExfiltrationLOLBin {
            guard duration != .forever, !applyToAllVaults else {
                NSLog("Rejected permanent or unscoped approval for generic system utility %@", event.actor.processName)
                return
            }
        } else if event.actor.isScriptRunner {
            guard !applyToAllVaults else {
                NSLog("Rejected unscoped all-vaults interpreter approval for PID %d", event.actor.pid)
                return
            }
            if duration == .forever {
                guard event.actor.approvalHash != nil,
                      let scriptPin = event.actor.resolveVerifiableScriptFile(homeDirectory: homeDirectory) else {
                    NSLog("Rejected permanent interpreter approval for PID %d", event.actor.pid)
                    return
                }
                resolvedScriptPin = scriptPin
            } else if let scriptPin = event.actor.resolveVerifiableScriptFile(homeDirectory: homeDirectory) {
                resolvedScriptPin = scriptPin
            }
        }
        let now = Date()
        // A historical PID can already belong to a different pending decision.
        let isResumingFrozenPID = event.requiresLiveDecision
        let isTimedMultiProcessApproval = (duration != .once || !isResumingFrozenPID)
        let isSingleNextRunApproval = (duration == .once && !isResumingFrozenPID)
        let lookup = KeychainLookupScope(
            event.actor,
            isSessionBound: duration == .session,
            allowsTimedCallerRespawn: duration != .session && isTimedMultiProcessApproval,
            allowsSingleNextRunRespawn: isSingleNextRunApproval,
            exitedCallerDiskInspector: isResumingFrozenPID ? nil : { path in
                CodeSignatureInspector.shared.inspect(executableOrBundlePath: path)
            }
        )
        if let expectedSession {
            guard duration == .session, lookup?.watchedSessionCaller == expectedSession,
                  let start = expectedSession.startTimeMicroseconds,
                  ProcessInspector.birthTimestampMicroseconds(for: expectedSession.pid) == start else { return }
        }

        var resolvedWorkspaceScope: AgentWorkspaceScope? = nil
        var workspaceSessionTarget: AncestorProcess? = nil

        if isWorkspaceEvent {
            guard let wsVault = vaults.first(where: { $0.id == event.vaultID && $0.category == .agentWorkspace }),
                  let wsPath = wsVault.resolvedPaths(homeDirectory: homeDirectory).first else {
                NSLog("Rejected workspace approval for unknown workspace %@", event.vaultID)
                return
            }
            let canonicalRoot = PolicyEngine.normalizePath(wsPath, homeDirectory: homeDirectory)
            let attribution = event.agentAttribution
            if duration != .once || !isResumingFrozenPID {
                guard let target = workspaceTaskTarget(for: event, attribution: attribution) else {
                    NSLog("Rejected workspace task approval for PID %d", event.actor.pid)
                    return
                }
                workspaceSessionTarget = target
            }

            switch attribution.agentState {
            case .identified(let category, let agentName, let coord):
                resolvedWorkspaceScope = AgentWorkspaceScope(
                    canonicalWorkspaceRoot: canonicalRoot,
                    coordinator: coord,
                    agentCategory: category,
                    attributedAgentName: agentName,
                    isSharedHostScope: false,
                    isSessionBound: duration == .session,
                    allowDescendantToolsOfIdentifiedAgent: duration != .once,
                    pinnedChildScriptPath: duration == .once ? attribution.child.scriptPath : nil
                )
            case .unknownSharedHost(let host):
                let hostAnc = AncestorProcess(
                    pid: host.pid,
                    name: host.name,
                    executablePath: host.executablePath,
                    scriptPath: host.scriptPath,
                    startTimeMicroseconds: host.startTimeMicroseconds
                )
                resolvedWorkspaceScope = AgentWorkspaceScope(
                    canonicalWorkspaceRoot: canonicalRoot,
                    coordinator: hostAnc,
                    agentCategory: nil,
                    attributedAgentName: nil,
                    isSharedHostScope: true,
                    isSessionBound: duration == .session,
                    allowDescendantToolsOfIdentifiedAgent: false,
                    pinnedChildScriptPath: AgentAttribution.extractActorScriptPath(event.actor)
                )
            case .unknownAmbiguousAncestry:
                if duration == .once && isResumingFrozenPID && event.threatKind != .symlinkOrAliasBypass
                    && AgentWorkspacePathPolicy.isStrictlyInsideWorkspace(
                        touchedPath: event.touchedPath,
                        canonicalWorkspaceRoot: canonicalRoot,
                        homeDirectory: homeDirectory
                    ) {
                    resolvedWorkspaceScope = AgentWorkspaceScope(
                        canonicalWorkspaceRoot: canonicalRoot,
                        isSharedHostScope: false,
                        isSessionBound: false,
                        allowDescendantToolsOfIdentifiedAgent: false
                    )
                }
            case .unknown:
                resolvedWorkspaceScope = AgentWorkspaceScope(
                    canonicalWorkspaceRoot: canonicalRoot,
                    coordinator: workspaceSessionTarget,
                    agentCategory: nil,
                    attributedAgentName: nil,
                    isSharedHostScope: false,
                    isSessionBound: duration == .session,
                    allowDescendantToolsOfIdentifiedAgent: false,
                    pinnedChildScriptPath: AgentAttribution.extractActorScriptPath(event.actor)
                )
            }

            // If this event was an escaping workspace symlink (`.symlinkOrAliasBypass`), even `Allow Once` only resumes
            // the single frozen PID via `allowedPID` without creating a reusable `workspaceScope`.
            if duration == .once && isResumingFrozenPID && resolvedWorkspaceScope == nil {
                guard event.isProcessCurrentlyHeld else { return }
            }
        } else {
            guard duration != .session || (lookup != nil && event.supportsKeychainSessionApproval) else {
                NSLog("Rejected session approval without an identified Keychain caller")
                return
            }
        }
        if event.actor.isKeychainPasswordLookup {
            guard duration != .forever, !applyToAllVaults,
                  lookup != nil || (duration == .once && event.isProcessCurrentlyHeld) else {
                NSLog("Rejected unscoped Keychain lookup approval for PID %d", event.actor.pid)
                return
            }
        }

        // Validate before replacing existing grants or suppressing notifications. A next-run
        // approval crosses process boundaries too, even though it has only one use.
        let requiresPin = isWorkspaceEvent || resolvedScriptPin != nil || !event.actor.hasBoundApprovalIdentity
        let codeIdentityPin = requiresPin ? event.actor.approvalHash : nil
        guard !requiresPin || codeIdentityPin != nil || (duration == .once && event.isProcessCurrentlyHeld) else {
            NSLog("Rejected approval without a code identity for PID %d", event.actor.pid)
            return
        }

        // Future approvals must not suppress observations of the historical path.
        if isResumingFrozenPID { monitor.recordAllowedPathAccess(event.touchedPath) }

        let pinnedPID: Int32? = (duration == .once && isResumingFrozenPID) ? event.actor.pid : nil
        let pinnedPIDStartUs: UInt64? = pinnedPID.flatMap { pid in
            if let recorded = event.actor.startTimeMicroseconds, recorded > 0 {
                return recorded
            }
            return ProcessInspector.birthTimestampMicroseconds(for: pid)
        }
        let remainingUses: Int? = (duration == .once && !isResumingFrozenPID) ? 1 : nil
        let expiresAt: Date? = (duration == .once)
            ? (isResumingFrozenPID ? nil : now.addingTimeInterval(30))
            : duration.expirationDate(from: now)

        let targetVaultScope: String? = (applyToAllVaults && !isWorkspaceEvent) ? nil : event.vaultID
        var approvedFlags = Set(event.actor.suspiciousFlags)

        if duration != .once {
            for existing in trustRules where existing.action == .allow
                && existing.allowedPID == nil
                && existing.keychainLookup == lookup
                && existing.workspaceScope == resolvedWorkspaceScope
                && existing.pinnedScriptPath == resolvedScriptPin?.canonicalPath
                && (resolvedWorkspaceScope?.allowDescendantToolsOfIdentifiedAgent == true || existing.executablePath == event.actor.executablePath)
                && (applyToAllVaults || existing.vaultID == targetVaultScope) {
                approvedFlags.formUnion(existing.allowedSuspiciousFlags)
            }
            trustRules.removeAll { existing in
                existing.action == .allow
                    && existing.allowedPID == nil
                    && existing.keychainLookup == lookup
                    && existing.workspaceScope == resolvedWorkspaceScope
                    && existing.pinnedScriptPath == resolvedScriptPin?.canonicalPath
                    && (resolvedWorkspaceScope?.allowDescendantToolsOfIdentifiedAgent == true || existing.executablePath == event.actor.executablePath)
                    && (applyToAllVaults || existing.vaultID == targetVaultScope)
            }
        }

        var rule = TrustRule(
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
            allowedPIDStartTimeMicroseconds: pinnedPIDStartUs,
            allowedSuspiciousFlags: approvedFlags,
            note: isWorkspaceEvent
                ? "Workspace task approved (\(duration.rawValue))"
                : "Approved from alert (\(duration.rawValue))",
            executableCDHash: codeIdentityPin,
            pinnedScriptPath: resolvedScriptPin?.canonicalPath,
            pinnedScriptSHA256: resolvedScriptPin?.sha256,
            workspaceScope: resolvedWorkspaceScope
        )
        rule.keychainLookup = lookup
        if let pinnedPID {
            deferredResumeRules[pinnedPID]?.removeAll { $0.vaultID == rule.vaultID }
            deferredResumeRules[pinnedPID, default: []].append(rule)
        } else {
            trustRules.insert(rule, at: 0)
        }
        if duration == .session {
            if let lookup {
                watchSessionExit(ruleID: rule.id, caller: lookup.watchedSessionCaller)
            } else if let wsSessionTarget = workspaceSessionTarget {
                watchSessionExit(ruleID: rule.id, caller: wsSessionTarget)
            }
        }

        guard isResumingFrozenPID else {
            if let index = accessLog.firstIndex(where: { $0.id == event.id }) {
                accessLog[index].resolutionNote = "Allow rule added for future access"
            }
            return
        }

        let coveredSamePIDEvents = pendingHeldEvents.filter { pending in
            guard pending.actor.pid == event.actor.pid else { return false }
            if pending.id == event.id || pending.vaultID == event.vaultID {
                return true
            }
            return pendingEventMatchesRule(pending, rule: rule, isWorkspaceRule: isWorkspaceEvent, now: now)
        }
        let coveredSamePIDVaultIDs = Set(coveredSamePIDEvents.map(\.vaultID)).union([event.vaultID])
        let hasRemainingHoldsOnSamePID = pendingHeldEvents.contains {
            $0.actor.pid == event.actor.pid && !coveredSamePIDVaultIDs.contains($0.vaultID)
        }

        let shouldResumeFrozenPIDNow = !hasRemainingHoldsOnSamePID
        let resumeOutcome = shouldResumeFrozenPIDNow ? resumeApprovedProcess(pid: event.actor.pid) : nil

        // If this PID was our benign self-test probe and has no other pending holds, terminate it cleanly after resuming
        if shouldResumeFrozenPIDNow, let testProc = selfTestProcesses.removeValue(forKey: event.actor.pid) {
            Task {
                try? await Task.sleep(nanoseconds: 250_000_000)
                if testProc.isRunning { testProc.terminate() }
            }
        }

        let resolutionMessage: String
        if pinnedPID != nil && hasRemainingHoldsOnSamePID {
            resolutionMessage = L10n.tr("Allowed once. Waiting for other vault decisions.",
                                        "Zezwolono raz. Oczekiwanie na decyzje dotyczące innych sejfów.")
        } else {
            resolutionMessage = isWorkspaceEvent
                ? "Workspace task allowed (\(duration.rawValue)) — rule added"
                : "Allowed (\(duration.rawValue)) — rule added"
        }

        updateEventState(
            eventID: event.id,
            pid: event.actor.pid,
            expectedStart: event.actor.startTimeMicroseconds,
            vaultID: event.vaultID,
            resolveAllVaultsForPID: false,
            newVerdict: .allowed,
            note: resolutionMessage,
            outcome: resumeOutcome
        )
        for extra in coveredSamePIDEvents where extra.id != event.id {
            monitor.recordAllowedPathAccess(extra.touchedPath)
            updateEventState(
                eventID: extra.id,
                pid: extra.actor.pid,
                expectedStart: extra.actor.startTimeMicroseconds,
                vaultID: extra.vaultID,
                resolveAllVaultsForPID: false,
                newVerdict: .allowed,
                note: resolutionMessage,
                outcome: resumeOutcome
            )
        }

        // When creating a timed or permanent trust rule, immediately resume and resolve any other already-queued
        // held processes matching this rule so the user is never re-prompted for already-queued sibling PIDs,
        // without releasing any PID that still has an unrelated pending vault hold.
        if duration != .once {
            let matchingQueued = pendingHeldEvents.filter { pending in
                pendingEventMatchesRule(pending, rule: rule, isWorkspaceRule: isWorkspaceEvent, now: now)
            }
            let matchingQueuedIDs = Set(matchingQueued.map(\.id))
            var resumedSiblingPIDs = Set<Int32>()

            for pending in matchingQueued {
                monitor.recordAllowedPathAccess(pending.touchedPath)
                let otherUnmatchedHoldsRemain = pendingHeldEvents.contains {
                    $0.actor.pid == pending.actor.pid
                        && $0.vaultID != pending.vaultID
                        && !matchingQueuedIDs.contains($0.id)
                }
                let siblingOutcome: InterceptOutcome?
                if !otherUnmatchedHoldsRemain && resumedSiblingPIDs.insert(pending.actor.pid).inserted {
                    siblingOutcome = resumeApprovedProcess(pid: pending.actor.pid)
                    if let testProc = selfTestProcesses.removeValue(forKey: pending.actor.pid) {
                        Task {
                            try? await Task.sleep(nanoseconds: 250_000_000)
                            if testProc.isRunning { testProc.terminate() }
                        }
                    }
                } else {
                    siblingOutcome = nil
                }
                updateEventState(
                    eventID: pending.id,
                    pid: pending.actor.pid,
                    expectedStart: pending.actor.startTimeMicroseconds,
                    vaultID: pending.vaultID,
                    resolveAllVaultsForPID: false,
                    newVerdict: .allowed,
                    note: resolutionMessage,
                    outcome: siblingOutcome
                )
            }
        }

        if let nextPendingOnSamePID = pendingHeldEvents.first(where: { $0.actor.pid == event.actor.pid }) {
            onCriticalAlert?(nextPendingOnSamePID)
        }
    }

    private func resumeApprovedProcess(pid: Int32) -> InterceptOutcome {
        guard var rules = deferredResumeRules.removeValue(forKey: pid) else {
            return interceptor.resumeProcess(pid: pid)
        }
        let liveStart = ProcessInspector.birthTimestampMicroseconds(for: pid)
        for index in rules.indices where rules[index].allowedPIDStartTimeMicroseconds == nil {
            rules[index].allowedPIDStartTimeMicroseconds = liveStart
        }
        // Publish together before SIGCONT so even the first open sees every approved vault.
        let deadline = Date().addingTimeInterval(15)
        for index in rules.indices { rules[index].expiresAt = deadline }
        trustRules.insert(contentsOf: rules, at: 0)
        let outcome = interceptor.resumeProcess(pid: pid)
        let ids = Set(rules.map(\.id))
        if outcome != .resumed {
            trustRules.removeAll { ids.contains($0.id) }
            if case .permissionDenied = outcome { deferredResumeRules[pid] = rules }
        } else {
            let expectedStart = rules.compactMap(\.allowedPIDStartTimeMicroseconds).first { $0 > 0 }
            watchResumedProcessExit(pid: pid, expectedStartMicroseconds: expectedStart, ruleIDs: ids)
        }
        return outcome
    }

    private func watchResumedProcessExit(pid: Int32, expectedStartMicroseconds: UInt64?, ruleIDs: Set<UUID>) {
        guard let anchorID = ruleIDs.first else { return }
        guard let expectedStart = expectedStartMicroseconds, expectedStart > 0 else {
            trustRules.removeAll { ruleIDs.contains($0.id) }
            return
        }
        let source = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: .main)
        source.setEventHandler { [weak self] in
            self?.trustRules.removeAll { ruleIDs.contains($0.id) }
        }
        source.setRegistrationHandler { [weak self] in
            guard ProcessInspector.birthTimestampMicroseconds(for: pid) == expectedStart else {
                self?.trustRules.removeAll { ruleIDs.contains($0.id) }
                return
            }
        }
        sessionExitSources[anchorID]?.cancel()
        sessionExitSources[anchorID] = source
        source.resume()

        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 15_250_000_000)
            self?.trustRules.removeAll { ruleIDs.contains($0.id) }
        }
    }

    private func pendingEventMatchesRule(
        _ pending: AccessEvent,
        rule: TrustRule,
        isWorkspaceRule: Bool,
        now: Date
    ) -> Bool {
        if pending.vaultCategory == .agentWorkspace {
            guard isWorkspaceRule else { return false }
            return policyEngine.evaluateFileAccess(
                actor: pending.actor,
                touchedPath: pending.touchedPath,
                vaults: vaults,
                rules: trustRules,
                homeDirectory: homeDirectory,
                now: now
            )?.matchedRuleID == rule.id
        }
        guard !isWorkspaceRule else { return false }
        return rule.matches(
            actor: pending.actor,
            targetVaultID: pending.vaultID,
            touchedPath: pending.touchedPath,
            homeDirectory: homeDirectory,
            now: now
        )
    }

    public func denyAndKillEvent(
        _ event: AccessEvent,
        createPermanentBlockRule: Bool = false
    ) {
        guard !event.isSelfGuardNotice else { return }
        guard !event.readerUnconfirmed else {
            NSLog("Cannot deny a process based on an access timestamp")
            return
        }
        var createdDenyRule: TrustRule?
        if createPermanentBlockRule {
            guard event.canManageFutureAccess else { return }
            trustRules.removeAll { existing in
                existing.action == .deny
                    && existing.executablePath == event.actor.executablePath
                    && existing.vaultID == event.vaultID
            }
            let verifiedDenyID = event.actor.codeSignature.verifiedDenyRuleIdentity
            let rule = TrustRule(
                executablePath: event.actor.executablePath,
                processName: event.actor.processName,
                bundleID: verifiedDenyID.bundleID,
                teamID: verifiedDenyID.teamID,
                vaultID: event.vaultID,
                action: .deny,
                note: "Blocked permanently by user"
            )
            trustRules.insert(rule, at: 0)
            createdDenyRule = rule
        }

        // Reviewing a past event must never signal a current process, including a reused PID.
        guard event.requiresLiveDecision else {
            if createdDenyRule != nil, let index = accessLog.firstIndex(where: { $0.id == event.id }) {
                accessLog[index].resolutionNote = "Block rule added for future access"
            }
            return
        }
        denyHeldProcess(event)
        if let denyRule = createdDenyRule {
            let now = Date()
            let matchingQueued = pendingHeldEvents.filter { pending in
                denyRule.matches(actor: pending.actor, targetVaultID: pending.vaultID, now: now)
            }
            for pending in matchingQueued {
                denyHeldProcess(pending)
            }
        }
    }

    private func denyHeldProcess(_ event: AccessEvent) {
        guard event.isProcessCurrentlyHeld else { return }
        let pid = event.actor.pid
        let outcome = interceptor.terminateHeldProcess(pid: pid, expectedStart: event.actor.startTimeMicroseconds)
        if outcome == .stopped || outcome == .processAlreadyExited {
            selfTestProcesses.removeValue(forKey: pid)
        }
        updateEventState(
            eventID: event.id,
            pid: pid,
            expectedStart: event.actor.startTimeMicroseconds,
            newVerdict: .stopped,
            note: InterventionOutcome(outcome).label(L10n.current),
            outcome: outcome
        )
    }

    func reopenPendingAlert(id: UUID) {
        guard let event = pendingHeldEvents.first(where: { $0.id == id }) else { return }
        onCriticalAlert?(event)
    }

    public func focusEventInAccessLog(_ eventID: UUID) {
        markVaultAlertViewed(eventID)
        selectedTab = .accessLog
        focusedEventID = eventID
    }

    func markVaultAlertViewed(_ eventID: UUID) {
        guard latestVaultAlert?.id == eventID else { return }
        viewedVaultAlertID = eventID
    }

    private func updateEventState(
        eventID: UUID,
        pid: Int32,
        expectedStart: UInt64? = nil,
        vaultID: String? = nil,
        resolveAllVaultsForPID: Bool = true,
        newVerdict: AccessVerdict,
        note: String,
        outcome: InterceptOutcome?
    ) {
        let matchesTarget: (AccessEvent) -> Bool = { entry in
            if entry.id == eventID { return true }
            guard entry.actor.pid == pid else { return false }
            if let expectedStart, expectedStart > 0,
               let entryStart = entry.actor.startTimeMicroseconds, entryStart > 0,
               entryStart != expectedStart {
                return false
            }
            if resolveAllVaultsForPID { return true }
            if let vaultID { return entry.vaultID == vaultID }
            return false
        }

        if let outcome, outcome == .protectedSystemProcess || InterventionOutcome(outcome) == .failed,
           interceptor.isCurrentlyHolding(pid: pid, expectedStart: expectedStart) {
            let intervention = InterventionOutcome(outcome)
            let pendingNote: String
            if note.hasPrefix("Unattended hold timed out (") {
                pendingNote = note
            } else if case .permissionDenied(let code) = outcome {
                pendingNote = L10n.tr("Signal failed (\(code)). Decision still pending.",
                                      "Błąd sygnału (\(code)). Sprawa nadal oczekuje na decyzję.")
            } else {
                pendingNote = intervention.label(L10n.current)
            }
            for idx in accessLog.indices where matchesTarget(accessLog[idx]) && accessLog[idx].isProcessCurrentlyHeld {
                if accessLog[idx].intervention != intervention || accessLog[idx].resolutionNote != pendingNote {
                    accessLog[idx].intervention = intervention
                    accessLog[idx].resolutionNote = pendingNote
                }
            }
            for idx in pendingHeldEvents.indices where matchesTarget(pendingHeldEvents[idx]) {
                if pendingHeldEvents[idx].intervention != intervention || pendingHeldEvents[idx].resolutionNote != pendingNote {
                    pendingHeldEvents[idx].intervention = intervention
                    pendingHeldEvents[idx].resolutionNote = pendingNote
                }
            }
            return
        }
        if resolveAllVaultsForPID && outcome != .targetProcessRecycled {
            deferredResumeRules.removeValue(forKey: pid)
        }
        pendingHeldEvents.removeAll { matchesTarget($0) }
        for idx in accessLog.indices where accessLog[idx].id == eventID || (matchesTarget(accessLog[idx]) && accessLog[idx].isProcessCurrentlyHeld) {
            accessLog[idx].verdict = newVerdict
            accessLog[idx].isProcessCurrentlyHeld = false
            accessLog[idx].resolutionNote = note
            if let outcome { accessLog[idx].recordIntervention(outcome) }
        }
        pruneAccessLog()
        if pendingHeldEvents.isEmpty, case .deferredPendingHeldAlerts(let ver, let stagedPath) = autoUpdateStatus {
            // Transition to readyToInstall and strictly wait for explicit user click (never auto-quit)
            autoUpdateStatus = .readyToInstall(version: ver, stagedAppPath: stagedPath)
        }
    }

    // MARK: - Vault & Rule Management

    static func reducesProtection(from old: VaultProtectionMode, to new: VaultProtectionMode) -> Bool {
        func rank(_ mode: VaultProtectionMode) -> Int {
            switch mode {
            case .disabled: return 0
            case .watchOnly: return 1
            case .armedHold: return 2
            case .strictStop: return 3
            }
        }
        return rank(new) < rank(old)
    }

    #if DEBUG
    var testPhysicalInputVerified = false
    #endif

    private var authorizingGuardedAction = false

    private func performGuardedAction(
        _ action: String, triggerEvent: NSEvent?, reason: String, requireOwner: Bool = true,
        allowVerifiedMenuSession: Bool = false,
        onRejected: (@MainActor () -> Void)? = nil,
        perform: @escaping @MainActor (ProtectionCoordinator) -> Void
    ) {
        guard selfGuardEnabled else { perform(self); return }
        let input = SelfGuardManager.verifyPhysicalUserEvent(triggerEvent, allowVerifiedMenuSession: allowVerifiedMenuSession)
        #if DEBUG
        let verified = input.authentic || (AppRuntime.isXCTestHost && testPhysicalInputVerified)
        #else
        let verified = input.authentic
        #endif
        guard verified else {
            recordSelfGuardTamperEvent(.syntheticUIInteraction(action: action, senderPID: input.syntheticSenderPID))
            onRejected?()
            return
        }
        guard requireOwner else { perform(self); return }
        guard !authorizingGuardedAction else { onRejected?(); return }
        authorizingGuardedAction = true
        lastSelfGuardError = nil
        Task { @MainActor [weak self] in
            guard let self else { onRejected?(); return }
            defer { self.authorizingGuardedAction = false }
            switch await self.selfGuardManager.authenticateDeviceOwner(reason: reason) {
            case .success:
                guard self.selfGuardEnabled else { onRejected?(); return }
                perform(self)
            case .failure(.userCancelled):
                onRejected?()
            case .failure(let err):
                self.lastSelfGuardError = err
                onRejected?()
            }
        }
    }

    /// Reconciles `pendingHeldEvents` whenever global mode, per-vault mode, or custom vault ownership/existence changes
    /// so processes are never left frozen in `SIGSTOP` on a vault that is now `Watch Only`, `Disabled`, deleted,
    /// or newly authorized — while preserving holds if the same PID still has an active hold on another armed vault.
    private func reconcilePendingHoldsWithActivePolicy() {
        guard !pendingHeldEvents.isEmpty else { return }

        struct ReleasedHold {
            let event: AccessEvent
            let newVerdict: AccessVerdict
            let note: String
        }

        var toRelease: [ReleasedHold] = []
        var remainingActive: [AccessEvent] = []

        for pending in pendingHeldEvents {
            guard let vault = vaults.first(where: { $0.id == pending.vaultID }) else {
                toRelease.append(ReleasedHold(event: pending, newVerdict: .watched, note: "Resumed — vault removed"))
                continue
            }
            let effective = PolicyEngine.resolveEffectiveMode(globalMode: globalMode, vaultMode: vault.mode)
            if effective == .disabled {
                toRelease.append(ReleasedHold(event: pending, newVerdict: .watched, note: "Resumed — protection disabled"))
                continue
            }
            if effective == .watchOnly {
                toRelease.append(ReleasedHold(event: pending, newVerdict: .watched, note: "Resumed — switched to Watch Only"))
                continue
            }
            if vault.category == .custom {
                let reEvaluated = policyEngine.evaluateFileAccess(
                    actor: pending.actor,
                    touchedPath: pending.touchedPath,
                    operation: pending.operation,
                    detectionLayer: pending.detectionLayer,
                    vaults: [vault],
                    rules: trustRules,
                    globalMode: globalMode,
                    homeDirectory: homeDirectory
                )
                if reEvaluated == nil || reEvaluated?.verdict == .allowed || reEvaluated?.verdict == .watched {
                    let verdict: AccessVerdict = (reEvaluated?.verdict == .allowed) ? .allowed : .watched
                    toRelease.append(
                        ReleasedHold(
                            event: pending,
                            newVerdict: verdict,
                            note: "Resumed — authorized by updated vault policy"
                        )
                    )
                    continue
                }
            }
            remainingActive.append(pending)
        }

        guard !toRelease.isEmpty else { return }
        let remainingPIDs = Set(remainingActive.map { $0.actor.pid })
        var resumedPIDs = Set<Int32>()

        for released in toRelease {
            let pid = released.event.actor.pid
            let vid = released.event.vaultID
            deferredResumeRules[pid]?.removeAll { $0.vaultID == vid }
            if deferredResumeRules[pid]?.isEmpty == true {
                deferredResumeRules.removeValue(forKey: pid)
            }

            let outcome: InterceptOutcome?
            if !remainingPIDs.contains(pid) && resumedPIDs.insert(pid).inserted {
                outcome = resumeApprovedProcess(pid: pid)
                if let testProc = selfTestProcesses.removeValue(forKey: pid) {
                    Task {
                        try? await Task.sleep(nanoseconds: 250_000_000)
                        if testProc.isRunning { testProc.terminate() }
                    }
                }
            } else {
                outcome = nil
            }

            updateEventState(
                eventID: released.event.id,
                pid: pid,
                expectedStart: released.event.actor.startTimeMicroseconds,
                vaultID: vid,
                resolveAllVaultsForPID: false,
                newVerdict: released.newVerdict,
                note: released.note,
                outcome: outcome
            )
        }

        if pendingHeldEvents.isEmpty && !accessLog.contains(where: \.isProcessCurrentlyHeld) {
            holdTimer?.cancel()
            holdTimer = nil
        }
    }

    public func setVaultMode(vaultID: String, mode: VaultProtectionMode, triggerEvent: NSEvent? = nil) {
        guard let vault = vaults.first(where: { $0.id == vaultID }), vault.mode != mode else { return }
        let apply: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            guard let idx = coordinator.vaults.firstIndex(of: vault) else { return }
            coordinator.vaults[idx].mode = mode
            coordinator.reconcilePendingHoldsWithActivePolicy()
            coordinator.monitor.updateVaults(coordinator.vaults, homeDirectory: coordinator.homeDirectory,
                                            onDetection: coordinator.makeTransferAwareDetectionCallback())
        }
        guard Self.reducesProtection(from: vault.mode, to: mode) else { apply(self); return }
        performGuardedAction("Reduce protection", triggerEvent: triggerEvent, reason: L10n.tr(
            "Reduce protection for \(vault.name) to \(mode.localizedTitle(lang: .english)).",
            "Ogranicz ochronę sejfu \(vault.name) do trybu \(mode.localizedTitle(lang: .polish))."), perform: apply)
    }

    #if DEBUG
    /// Seed coordinator fixtures without starting filesystem monitors.
    func seedTestMode(_ mode: VaultProtectionMode) {
        precondition(!selfGuardEnabled)
        globalMode = mode
    }
    #endif

    private func setGlobalProtectionMode(_ mode: VaultProtectionMode) {
        if learningSession.phase == .active && mode != .watchOnly {
            learningTimer?.cancel()
            learningTimer = nil
            learningCandidateSaveTask?.cancel()
            learningCandidateSaveTask = nil
            if mode == .armedHold || mode == .strictStop {
                learningSession.postLearningMode = mode
            }
            learningSession.phase = learningSession.candidates.isEmpty ? .inactive : .pendingReview
        }
        globalMode = mode
        if mode == .disabled {
            pauseProtection()
        } else {
            reconcilePendingHoldsWithActivePolicy()
            if autoStartMonitoringEnabled {
                startMonitoring()
            }
        }
    }

    /// Only the tray picker may reuse a recently verified menu interaction.
    public func requestGlobalProtectionModeChange(
        _ mode: VaultProtectionMode,
        triggerEvent: NSEvent? = nil,
        allowVerifiedMenuSession: Bool = false
    ) {
        let previous = globalMode
        guard mode != previous else { return }
        guard Self.reducesProtection(from: previous, to: mode) else {
            setGlobalProtectionMode(mode)
            return
        }
        performGuardedAction("Reduce protection", triggerEvent: triggerEvent, reason: L10n.tr(
            "Reduce global protection to \(mode.localizedTitle(lang: .english)).",
            "Ogranicz ochronę globalną do trybu \(mode.localizedTitle(lang: .polish))."),
            allowVerifiedMenuSession: allowVerifiedMenuSession) { coordinator in
            guard coordinator.globalMode == previous else { return }
            coordinator.setGlobalProtectionMode(mode)
        }
    }

    private func requestRemoval(of vault: ProtectedVault, triggerEvent: NSEvent?,
                                perform: @escaping @MainActor (ProtectionCoordinator) -> Void) {
        performGuardedAction("Remove vault", triggerEvent: triggerEvent, reason: L10n.tr(
            "Remove protection for \(vault.name).", "Usuń ochronę sejfu \(vault.name).")) { coordinator in
            guard coordinator.vaults.contains(vault) else { return }
            perform(coordinator)
        }
    }

    nonisolated static func isSupportedCustomVaultPath(
        _ path: String,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> Bool {
        guard !path.isEmpty, !path.utf8.contains(0) else { return false }
        // Directory separators must not hide a trailing space in the final component.
        var candidate = path[...]
        while candidate.count > 1 && candidate.last == "/" { candidate.removeLast() }
        guard candidate == candidate.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return false
        }
        let rawTrimmed = String(candidate)
        let normHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let expanded: String
        if rawTrimmed == "~" {
            expanded = normHome
        } else if rawTrimmed.hasPrefix("~/") {
            expanded = normHome + String(rawTrimmed.dropFirst(1))
        } else {
            expanded = rawTrimmed
        }
        guard expanded.hasPrefix("/") else { return false }
        let normalized = PolicyEngine.normalizePath(expanded, homeDirectory: normHome)
        let canonical: String = {
            if let ptr = Darwin.realpath(normalized, nil) {
                defer { free(ptr) }
                return PolicyEngine.normalizePath(String(cString: ptr), homeDirectory: normHome)
            }
            return normalized
        }()
        let forbiddenBroadRoots: Set<String> = [
            "/", "/Users", "/System", "/Library", "/Applications",
            "/usr", "/bin", "/sbin", "/var", "/private", "/private/var",
            "/tmp", "/private/tmp", "/Volumes",
            normHome,
            "\(normHome)/Library",
            "\(normHome)/Library/Application Support",
            "\(normHome)/Applications"
        ]
        let selfConfigRoot = "\(normHome)/Library/Application Support/ThieftBlock"
        for checkPath in [normalized, canonical] {
            if forbiddenBroadRoots.contains(checkPath) {
                return false
            }
            if checkPath == selfConfigRoot || checkPath.hasPrefix(selfConfigRoot + "/") {
                return false
            }
        }
        return true
    }

    public struct CustomOwnerInspection: Equatable, Sendable {
        public let rawPath: String
        public let displayName: String
        public let badge: String
        public let isAppBundle: Bool
    }

    public func inspectCustomOwnerCandidate(at rawPath: String, lang: ResolvedLanguage = L10n.current) -> CustomOwnerInspection {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let expanded = trimmed.hasPrefix("~/") ? homeDirectory + String(trimmed.dropFirst(1)) : trimmed
        let norm = PolicyEngine.normalizePath(expanded, homeDirectory: homeDirectory)
        let isBundle = norm.hasSuffix(".app")
        let baseName = ((norm as NSString).lastPathComponent as NSString).deletingPathExtension
        let displayName = baseName.isEmpty ? (norm as NSString).lastPathComponent : baseName
        let sig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: norm)

        let badge: String
        if sig.isValid && !sig.isAdHoc && sig.isApplePlatformBinary {
            badge = L10n.tr("Apple Platform", "Platforma Apple", lang: lang)
        } else if sig.hasVerifiedDeveloperTeam, let team = sig.teamID {
            badge = "Team \(team)"
        } else if let hash = sig.cdHash ?? CodeSignatureInspector.shared.inspect(
            executableOrBundlePath: CodeSignatureInspector.resolveMainExecutable(for: norm)
        ).cdHash {
            let shortHash = hash.hasPrefix("sha256:") ? String(hash.dropFirst(7).prefix(10)) : String(hash.prefix(10))
            badge = L10n.tr("Pinned (\(shortHash)…)", "Przypięty (\(shortHash)…)", lang: lang)
        } else {
            badge = L10n.tr("Unverified", "Niezweryfikowany", lang: lang)
        }

        let storedPath = (norm as NSString).abbreviatingWithTildeInPath
        return CustomOwnerInspection(
            rawPath: storedPath.hasPrefix("~") ? storedPath : norm,
            displayName: displayName,
            badge: badge,
            isAppBundle: isBundle
        )
    }

    private func buildCustomVaultComponents(
        allowedExecutables: [String],
        ownerApplications: [String]
    ) -> (appBundlePaths: [String], matcher: OwnerMatcher) {
        var bundlePaths: [String] = []
        var bundleIDPrefixes: [String] = []
        var teamIDs: Set<String> = []
        var appleProcessNames: Set<String> = []
        var executableNames: Set<String> = []
        var pinnedExecutables: [String: String] = [:]

        func recordPinnedExecutable(_ rawExecPath: String, hash: String) {
            let normExec = PolicyEngine.normalizePath(rawExecPath, homeDirectory: homeDirectory)
            guard !normExec.isEmpty, !hash.isEmpty else { return }
            pinnedExecutables[normExec] = hash
            if normExec.hasPrefix("/"), let resolvedPtr = Darwin.realpath(normExec, nil) {
                defer { free(resolvedPtr) }
                let canon = PolicyEngine.normalizePath(String(cString: resolvedPtr), homeDirectory: homeDirectory)
                if !canon.isEmpty {
                    pinnedExecutables[canon] = hash
                }
            }
        }

        func ingestPathOwner(_ rawCandidate: String) {
            let expanded = rawCandidate.hasPrefix("~/")
                ? homeDirectory + String(rawCandidate.dropFirst(1))
                : rawCandidate
            let norm = PolicyEngine.normalizePath(expanded, homeDirectory: homeDirectory)
            guard norm.hasPrefix("/") else { return }

            if norm.hasSuffix(".app") {
                let stored = (norm as NSString).abbreviatingWithTildeInPath
                let displayBundle = stored.hasPrefix("~") ? stored : norm
                if !bundlePaths.contains(displayBundle) {
                    bundlePaths.append(displayBundle)
                }
                let sig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: norm)
                if sig.isValid && !sig.isAdHoc && sig.isApplePlatformBinary,
                   let bid = sig.bundleID, !bid.isEmpty {
                    if !bundleIDPrefixes.contains(bid) {
                        bundleIDPrefixes.append(bid)
                    }
                } else if sig.hasVerifiedDeveloperTeam,
                          let bid = sig.bundleID, !bid.isEmpty,
                          let tid = sig.teamID, !tid.isEmpty {
                    if !bundleIDPrefixes.contains(bid) {
                        bundleIDPrefixes.append(bid)
                    }
                    teamIDs.insert(tid)
                } else {
                    let mainExec = CodeSignatureInspector.resolveMainExecutable(for: norm)
                    let execSig = (sig.cdHash != nil) ? sig : CodeSignatureInspector.shared.inspect(executableOrBundlePath: mainExec)
                    if let hash = execSig.cdHash {
                        recordPinnedExecutable(mainExec, hash: hash)
                    }
                }
                return
            }

            let base = ProcessInspector.fastLastPathComponent(norm)
            let sig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: norm)
            if ProcessInfoRecord.isGenericReaderOrExfiltrationLOLBin(
                executablePath: norm,
                processName: base,
                signingIdentifier: sig.bundleID
            ) {
                return
            }
            if PolicyEngine.isApplePlatformInstallLocation(norm, processName: base),
               sig.isValid && !sig.isAdHoc && sig.isApplePlatformBinary {
                appleProcessNames.insert(base)
            } else if sig.hasVerifiedDeveloperTeam,
                      let bid = sig.bundleID, !bid.isEmpty,
                      let tid = sig.teamID, !tid.isEmpty,
                      norm.contains(".app/Contents/") {
                if !bundleIDPrefixes.contains(bid) {
                    bundleIDPrefixes.append(bid)
                }
                teamIDs.insert(tid)
                if let range = norm.range(of: ".app/Contents/") {
                    let outerApp = String(norm[..<range.lowerBound]) + ".app"
                    let stored = (outerApp as NSString).abbreviatingWithTildeInPath
                    let displayBundle = stored.hasPrefix("~") ? stored : outerApp
                    if !bundlePaths.contains(displayBundle) {
                        bundlePaths.append(displayBundle)
                    }
                }
            } else if let hash = sig.cdHash {
                recordPinnedExecutable(norm, hash: hash)
            } else if !base.isEmpty {
                executableNames.insert(base)
            }
        }

        for appEntry in ownerApplications {
            let trimmed = appEntry.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            ingestPathOwner(trimmed)
        }

        for execEntry in allowedExecutables {
            let trimmed = execEntry.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if trimmed.hasPrefix("/") || trimmed.hasPrefix("~/") {
                ingestPathOwner(trimmed)
            } else if !ProcessInfoRecord.isGenericReaderOrExfiltrationLOLBin(executablePath: "", processName: trimmed) {
                executableNames.insert(trimmed)
            }
        }

        let matcher = OwnerMatcher(
            allowedBundleIDPrefixes: bundleIDPrefixes,
            allowedTeamIDs: teamIDs,
            allowedAppleProcessNames: appleProcessNames,
            allowedExecutableNames: executableNames,
            pinnedExecutables: pinnedExecutables,
            requireValidCodeSignatureForApps: !bundleIDPrefixes.isEmpty
        )
        return (bundlePaths, matcher)
    }

    @discardableResult
    public func addCustomVault(
        name: String,
        path: String,
        allowedExecutables: [String],
        ownerApplications: [String] = [],
        allowsSystemMetadataIndexing: Bool = false,
        triggerEvent: NSEvent? = nil,
        onCompletion: (@MainActor (Bool) -> Void)? = nil
    ) -> Bool {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty, Self.isSupportedCustomVaultPath(path, homeDirectory: homeDirectory) else {
            onCompletion?(false)
            return false
        }

        let built = buildCustomVaultComponents(
            allowedExecutables: allowedExecutables,
            ownerApplications: ownerApplications
        )
        let custom = ProtectedVault(
            id: "custom.\(UUID().uuidString.prefix(8))",
            name: trimmedName,
            vendor: "Custom Secret Path",
            category: .custom,
            iconSymbol: "lock.doc.fill",
            accentHex: "#BF5AF2",
            monitoredPaths: [path],
            appBundlePaths: built.appBundlePaths,
            ownerMatcher: built.matcher,
            mode: .armedHold,
            allowsSystemMetadataIndexing: allowsSystemMetadataIndexing ? true : nil
        )
        let commitAdd: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            coordinator.vaults.append(custom)
            coordinator.reconcilePendingHoldsWithActivePolicy()
            coordinator.refreshCredentialAudit()
            coordinator.monitor.updateVaults(
                coordinator.vaults,
                homeDirectory: coordinator.homeDirectory,
                onDetection: coordinator.makeTransferAwareDetectionCallback()
            )
        }
        let grantsAutomaticAccess = !custom.isOwnerlessCustomVault || allowsSystemMetadataIndexing
        if grantsAutomaticAccess && selfGuardEnabled {
            performGuardedAction(
                "Add vault",
                triggerEvent: triggerEvent,
                reason: L10n.tr(
                    "Add custom vault \(trimmedName) with designated authorized owners.",
                    "Dodaj własny sejf \(trimmedName) z wyznaczonymi właścicielami."
                ),
                onRejected: { onCompletion?(false) },
                perform: { coordinator in
                    commitAdd(coordinator)
                    onCompletion?(true)
                }
            )
            return vaults.contains(where: { $0.id == custom.id })
        }
        commitAdd(self)
        onCompletion?(true)
        return true
    }

    @discardableResult
    public func updateCustomVault(
        id: String,
        name: String,
        path: String,
        allowedExecutables: [String],
        ownerApplications: [String] = [],
        allowsSystemMetadataIndexing: Bool = false,
        triggerEvent: NSEvent? = nil,
        onCompletion: (@MainActor (Bool) -> Void)? = nil
    ) -> Bool {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty,
              Self.isSupportedCustomVaultPath(path, homeDirectory: homeDirectory),
              let existing = vaults.first(where: { $0.id == id && $0.category == .custom }) else {
            onCompletion?(false)
            return false
        }

        let built = buildCustomVaultComponents(
            allowedExecutables: allowedExecutables,
            ownerApplications: ownerApplications
        )
        let newIndexing: Bool? = allowsSystemMetadataIndexing ? true : nil

        let oldMatcher = existing.ownerMatcher
        let newMatcher = built.matcher
        let expandsOwners = !newMatcher.allowedExecutableNames.isSubset(of: oldMatcher.allowedExecutableNames)
            || !newMatcher.allowedAppleProcessNames.isSubset(of: oldMatcher.allowedAppleProcessNames)
            || !Set(newMatcher.allowedBundleIDPrefixes).isSubset(of: Set(oldMatcher.allowedBundleIDPrefixes))
            || !newMatcher.allowedTeamIDs.isSubset(of: oldMatcher.allowedTeamIDs)
            || newMatcher.pinnedExecutables.contains(where: { oldMatcher.pinnedExecutables[$0.key] != $0.value })
            || !Set(built.appBundlePaths).isSubset(of: Set(existing.appBundlePaths))
        let changesBoundary = existing.monitoredPaths != [path]
        let enablesIndexing = (existing.allowsSystemMetadataIndexing != true) && (newIndexing == true)
        let weakensProtection = expandsOwners || changesBoundary || enablesIndexing

        let applyUpdate: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            guard let idx = coordinator.vaults.firstIndex(where: { $0.id == id && $0.category == .custom }) else {
                return
            }
            coordinator.vaults[idx].name = trimmedName
            coordinator.vaults[idx].monitoredPaths = [path]
            coordinator.vaults[idx].appBundlePaths = built.appBundlePaths
            coordinator.vaults[idx].ownerMatcher = newMatcher
            coordinator.vaults[idx].allowsSystemMetadataIndexing = newIndexing
            coordinator.reconcilePendingHoldsWithActivePolicy()
            coordinator.refreshCredentialAudit()
            coordinator.monitor.updateVaults(
                coordinator.vaults,
                homeDirectory: coordinator.homeDirectory,
                onDetection: coordinator.makeTransferAwareDetectionCallback()
            )
        }

        if weakensProtection && selfGuardEnabled {
            performGuardedAction(
                "Update vault",
                triggerEvent: triggerEvent,
                reason: L10n.tr(
                    "Modify protected paths or authorized owners for \(existing.name).",
                    "Zmień chronioną ścieżkę lub dozwolonych właścicieli sejfu \(existing.name)."
                ),
                onRejected: { onCompletion?(false) },
                perform: { coordinator in
                    applyUpdate(coordinator)
                    onCompletion?(true)
                }
            )
            return false
        } else {
            applyUpdate(self)
            onCompletion?(true)
            return true
        }
    }

    public func removeCustomVault(id: String, triggerEvent: NSEvent? = nil) {
        guard let vault = vaults.first(where: { $0.id == id && ($0.category == .custom || $0.category == .canaryTrap) }) else { return }
        requestRemoval(of: vault, triggerEvent: triggerEvent) { $0.deleteCustomVault(id: id) }
    }

    private func deleteCustomVault(id: String) {
        vaults.removeAll { $0.id == id && ($0.category == .custom || $0.category == .canaryTrap) }
        trustRules.removeAll { $0.vaultID == id }
        mutedAlerts.removeAll { $0.vaultID == id }
        for pid in Array(deferredResumeRules.keys) {
            deferredResumeRules[pid]?.removeAll { $0.vaultID == id }
            if deferredResumeRules[pid]?.isEmpty == true {
                deferredResumeRules.removeValue(forKey: pid)
            }
        }
        reconcilePendingHoldsWithActivePolicy()
        refreshCredentialAudit()
        monitor.updateVaults(vaults, homeDirectory: homeDirectory, onDetection: makeTransferAwareDetectionCallback())
    }

    @discardableResult
    public func addAgentWorkspace(
        name: String,
        path: String,
        mode: VaultProtectionMode = .watchOnly
    ) -> ProtectedVault? {
        switch AgentWorkspacePathPolicy.validateCandidateWorkspacePath(
            name: name,
            rawPath: path,
            existingVaults: vaults,
            homeDirectory: homeDirectory
        ) {
        case .failure(let validationError):
            workspaceActionError = validationError.localizedMessage(lang: L10n.current)
            return nil
        case .success(let canonicalPath):
            let alreadyExists = vaults.contains { existing in
                guard existing.category == .agentWorkspace else { return false }
                return existing.resolvedPaths(homeDirectory: homeDirectory).contains {
                    AgentWorkspacePathPolicy.canonicalPath(for: $0, homeDirectory: homeDirectory) == canonicalPath
                }
            }
            if alreadyExists {
                workspaceActionError = L10n.tr(
                    "This folder is already registered as an agent workspace boundary.",
                    "Ten katalog jest już zarejestrowany jako obszar roboczy agenta."
                )
                return nil
            }

            workspaceActionError = nil
            let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
            let displayPath = (canonicalPath as NSString).abbreviatingWithTildeInPath
            let workspace = ProtectedVault(
                id: "workspace.\(UUID().uuidString.prefix(8))",
                name: trimmedName,
                vendor: "Agent Workspace Boundary",
                category: .agentWorkspace,
                iconSymbol: "folder.badge.gearshape",
                accentHex: "#0A84FF",
                monitoredPaths: [displayPath.hasPrefix("~") ? displayPath : canonicalPath],
                ownerMatcher: OwnerMatcher(requireValidCodeSignatureForApps: false),
                mode: mode
            )
            vaults.append(workspace)
            monitor.updateVaults(vaults, homeDirectory: homeDirectory, onDetection: makeTransferAwareDetectionCallback())
            return workspace
        }
    }

    public func removeAgentWorkspace(id: String, triggerEvent: NSEvent? = nil) {
        guard let vault = vaults.first(where: { $0.id == id && $0.isAgentWorkspace }) else { return }
        requestRemoval(of: vault, triggerEvent: triggerEvent) { $0.deleteAgentWorkspace(id: id) }
    }

    private func deleteAgentWorkspace(id: String) {
        guard vaults.contains(where: { $0.id == id && $0.isAgentWorkspace }) else {
            NSLog("Cannot remove unknown workspace %@", id)
            return
        }
        guard !pendingHeldEvents.contains(where: { $0.vaultID == id }) else {
            workspaceActionError = L10n.tr(
                "Decide the pending alert in Activity before removing this workspace.",
                "Podejmij decyzję w sekcji Aktywność przed usunięciem tego obszaru."
            )
            return
        }
        workspaceActionError = nil
        vaults.removeAll { $0.id == id && $0.category == .agentWorkspace }
        trustRules.removeAll { $0.vaultID == id }
        mutedAlerts.removeAll { $0.vaultID == id }
        monitor.updateVaults(vaults, homeDirectory: homeDirectory, onDetection: makeTransferAwareDetectionCallback())
    }

    // MARK: - Removable Media & Cloud Sync Transfer Destination Controls

    public func refreshTransferDestinations() {
        guard !hasCustomTransferSnapshotOverride else { return }
        guard !discoveringDestinations else {
            refreshDestinationsAgain = true
            return
        }
        discoveringDestinations = true
        // MNT_NOWAIT covers the mount table, not volume UUID lookups or cloud directory enumeration.
        DispatchQueue.global(qos: .utility).async { [weak self, homeDirectory] in
            let discovered = TransferDestinationSnapshot.discoverHost(homeDirectory: homeDirectory)
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.discoveringDestinations = false
                guard !self.hasCustomTransferSnapshotOverride else { return }
                if self.refreshDestinationsAgain {
                    self.refreshDestinationsAgain = false
                    self.refreshTransferDestinations()
                    return
                }
                let refreshed = discovered.withApprovedDriveIDs(Set(self.approvedTransferDrives.map(\.id)))
                if refreshed != self.transferDestinationSnapshot {
                    self.transferDestinationSnapshot = refreshed
                    self.syncSnapshot()
                    self.monitor.updateTransferDestinationPrefixes(refreshed.cPrefixes)
                }
            }
        }
    }

    public func setTransferDestinationSnapshotForTesting(_ destinations: [DetectedTransferDestination]) {
        hasCustomTransferSnapshotOverride = true
        let approvedIDs = Set(approvedTransferDrives.map(\.id))
        let updated = TransferDestinationSnapshot(
            destinations: destinations,
            approvedDriveIDs: approvedIDs,
            homeDirectory: homeDirectory
        )
        transferDestinationSnapshot = updated
        syncSnapshot()
        monitor.updateTransferDestinationPrefixes(updated.cPrefixes)
    }

    public func isTransferDriveApproved(id: String) -> Bool {
        approvedTransferDrives.contains { $0.id == id }
    }

    public func approveTransferDrive(_ destination: DetectedTransferDestination, triggerEvent: NSEvent? = nil) {
        guard destination.kind == .removableMedia,
              let driveID = destination.volumeIdentifier, !driveID.isEmpty else { return }
        let applyApprove: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            var updated = coordinator.approvedTransferDrives.filter { $0.id != driveID }
            updated.insert(
                ApprovedTransferDrive(
                    id: driveID,
                    displayName: destination.displayName,
                    lastMountPath: destination.rootPath,
                    filesystemType: destination.providerOrFilesystem
                ),
                at: 0
            )
            coordinator.approvedTransferDrives = updated
        }
        performGuardedAction(
            "Approve drive",
            triggerEvent: triggerEvent,
            reason: L10n.tr(
                "Approve removable drive \(destination.displayName) for transfer audits.",
                "Zatwierdź dysk wymienny \(destination.displayName) w audycie transferów."
            ),
            perform: applyApprove
        )
    }

    public func approveTransferDrive(from observation: TransferObservation, triggerEvent: NSEvent? = nil) {
        guard observation.destinationKind == .removableMedia,
              let driveID = observation.volumeIdentifier,
              !driveID.isEmpty else { return }
        let applyApprove: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            var updated = coordinator.approvedTransferDrives.filter { $0.id != driveID }
            updated.insert(
                ApprovedTransferDrive(
                    id: driveID,
                    displayName: observation.destinationLabel,
                    lastMountPath: observation.destinationRootPath,
                    filesystemType: observation.providerOrFilesystem
                ),
                at: 0
            )
            coordinator.approvedTransferDrives = updated
        }
        performGuardedAction(
            "Approve drive",
            triggerEvent: triggerEvent,
            reason: L10n.tr(
                "Approve removable drive \(observation.destinationLabel) for transfer audits.",
                "Zatwierdź dysk wymienny \(observation.destinationLabel) w audycie transferów."
            ),
            perform: applyApprove
        )
    }

    public func revokeApprovedTransferDrive(id: String) {
        approvedTransferDrives.removeAll { $0.id == id }
    }

    private func configureVolumeMountObservers() {
        removeVolumeMountObservers()
        guard allowBackgroundUpdateSchedule else { return }
        let wsCenter = NSWorkspace.shared.notificationCenter
        let names: [NSNotification.Name] = [
            NSWorkspace.didMountNotification,
            NSWorkspace.didUnmountNotification,
            NSWorkspace.didRenameVolumeNotification
        ]
        for name in names {
            let token = wsCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.refreshTransferDestinations()
                }
            }
            mountObservers.append(token)
        }
    }

    private func removeVolumeMountObservers() {
        guard !mountObservers.isEmpty else { return }
        let wsCenter = NSWorkspace.shared.notificationCenter
        for token in mountObservers {
            wsCenter.removeObserver(token)
        }
        mountObservers.removeAll()
    }

    public func removeTrustRule(id: UUID, triggerEvent: NSEvent? = nil) {
        guard let target = trustRules.first(where: { $0.id == id }) else { return }
        // Removing an `.allow` rule tightens protection (and is invoked automatically when a watched session exits).
        // Removing a `.deny` block rule weakens protection and must pass Self-Guard physical HID + owner verification (`CWE-863`).
        guard target.action == .deny, selfGuardEnabled else {
            trustRules.removeAll { $0.id == id }
            return
        }
        let subject: String = {
            if !target.processName.isEmpty { return target.processName }
            if !target.executablePath.isEmpty { return target.executablePath }
            return L10n.tr("blocked process", "zablokowanego procesu")
        }()
        performGuardedAction(
            "Remove block rule",
            triggerEvent: triggerEvent,
            reason: L10n.tr(
                "Remove permanent block rule for \(subject).",
                "Usuń stałą regułę blokowania dla \(subject)."
            ),
            requireOwner: true
        ) { coordinator in
            coordinator.trustRules.removeAll { $0.id == id }
        }
    }

    public struct ManualRuleCandidateInspection: Equatable, Sendable {
        public let resolvedExecutablePath: String
        public let processName: String
        public let signature: CodeSignatureSummary
        public let pinnedScriptPath: String?
        public let pinnedScriptSHA256: String?
        public let isBareInterpreter: Bool
        public let isGenericSystemUtility: Bool

        public var canCreatePermanentAllow: Bool {
            if isGenericSystemUtility {
                return false
            }
            if isBareInterpreter && pinnedScriptPath == nil {
                return false
            }
            if pinnedScriptPath != nil {
                return !(signature.cdHash ?? "").isEmpty && !(pinnedScriptSHA256 ?? "").isEmpty
            }
            let hasBoundIdentity = (signature.isApplePlatformBinary && signature.isValid && !signature.isAdHoc)
                || signature.hasVerifiedDeveloperTeam
            return hasBoundIdentity || !(signature.cdHash ?? "").isEmpty
        }

        public var canAllowAllVaults: Bool {
            canCreatePermanentAllow && pinnedScriptPath == nil && !isBareInterpreter && !isGenericSystemUtility
        }
    }

    public func inspectManualRuleCandidate(rawPath: String) -> ManualRuleCandidateInspection? {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.hasPrefix("/") || trimmed.hasPrefix("~/") else {
            return nil
        }
        let expanded = trimmed.hasPrefix("~/")
            ? homeDirectory + String(trimmed.dropFirst(1))
            : trimmed
        let normInput = PolicyEngine.normalizePath(expanded, homeDirectory: homeDirectory)
        guard normInput.hasPrefix("/") else { return nil }

        var st = stat()
        guard stat(normInput, &st) == 0 else { return nil }
        let fileMode = st.st_mode & S_IFMT

        // 1. `.app` bundle -> resolve main executable + bundle signature
        if normInput.hasSuffix(".app") && fileMode == S_IFDIR {
            let bundleSig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: normInput)
            let mainExec = PolicyEngine.normalizePath(
                CodeSignatureInspector.resolveMainExecutable(for: normInput),
                homeDirectory: homeDirectory
            )
            let execSig = (bundleSig.cdHash != nil)
                ? bundleSig
                : CodeSignatureInspector.shared.inspect(executableOrBundlePath: mainExec)
            var mergedSig = bundleSig.isSigned ? bundleSig : execSig
            if mergedSig.cdHash == nil {
                mergedSig.cdHash = execSig.cdHash
            }
            let procName = ProcessInspector.fastLastPathComponent(mainExec)
            let resolvedName = procName.isEmpty ? ProcessInspector.fastLastPathComponent(normInput) : procName
            return ManualRuleCandidateInspection(
                resolvedExecutablePath: mainExec,
                processName: resolvedName,
                signature: mergedSig,
                pinnedScriptPath: nil,
                pinnedScriptSHA256: nil,
                isBareInterpreter: ProcessInfoRecord.isScriptRunner(executablePath: mainExec, processName: procName),
                isGenericSystemUtility: ProcessInfoRecord.isGenericReaderOrExfiltrationLOLBin(
                    executablePath: mainExec,
                    processName: resolvedName,
                    signingIdentifier: mergedSig.bundleID
                )
            )
        }

        guard fileMode == S_IFREG else { return nil }
        guard let realPtr = Darwin.realpath(normInput, nil) else { return nil }
        defer { free(realPtr) }
        let canonTarget = PolicyEngine.normalizePath(String(cString: realPtr), homeDirectory: homeDirectory)

        // 2. Check if `canonTarget` is a `#!` script file; if so, resolve its interpreter + script SHA-256
        if let shebangInterp = Self.resolveShebangInterpreterPath(forFileAt: canonTarget, homeDirectory: homeDirectory),
           let scriptHash = CodeSignatureInspector.shared.cachedSHA256Hex(forRegularFileAt: canonTarget) {
            let interpSig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: shebangInterp)
            let interpName = ProcessInspector.fastLastPathComponent(shebangInterp)
            return ManualRuleCandidateInspection(
                resolvedExecutablePath: shebangInterp,
                processName: interpName,
                signature: interpSig,
                pinnedScriptPath: canonTarget,
                pinnedScriptSHA256: scriptHash,
                isBareInterpreter: false,
                isGenericSystemUtility: false
            )
        }

        // 3. Native Mach-O binary
        let sig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: canonTarget)
        let procName = ProcessInspector.fastLastPathComponent(canonTarget)
        return ManualRuleCandidateInspection(
            resolvedExecutablePath: canonTarget,
            processName: procName,
            signature: sig,
            pinnedScriptPath: nil,
            pinnedScriptSHA256: nil,
            isBareInterpreter: ProcessInfoRecord.isScriptRunner(executablePath: canonTarget, processName: procName),
            isGenericSystemUtility: ProcessInfoRecord.isGenericReaderOrExfiltrationLOLBin(
                executablePath: canonTarget,
                processName: procName,
                signingIdentifier: sig.bundleID
            )
        )
    }

    private static func resolveShebangInterpreterPath(forFileAt path: String, homeDirectory: String) -> String? {
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size >= 4 else { return nil }
        var head = [UInt8](repeating: 0, count: 256)
        let n = Darwin.read(fd, &head, head.count)
        guard n >= 4, head[0] == 0x23, head[1] == 0x21 else { return nil } // `#!`
        let lineBytes = head.prefix(n).prefix { $0 != 0x0A && $0 != 0x0D && $0 != 0x00 }
        guard let line = String(bytes: lineBytes.dropFirst(2), encoding: .utf8)?
            .trimmingCharacters(in: .whitespaces) else {
            return nil
        }
        let parts = line.split(whereSeparator: \.isWhitespace).map(String.init)
        guard let first = parts.first, first.hasPrefix("/") else { return nil }

        let candidateInterp: String
        if first == "/usr/bin/env" {
            guard let tool = parts.dropFirst().first(where: { !$0.hasPrefix("-") && !$0.contains("/") && !$0.isEmpty }) else {
                return nil
            }
            let searchPaths = [
                "/opt/homebrew/bin/\(tool)",
                "/usr/local/bin/\(tool)",
                "/usr/bin/\(tool)",
                "/bin/\(tool)"
            ]
            guard let found = searchPaths.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
                return nil
            }
            candidateInterp = found
        } else {
            candidateInterp = first
        }

        let dynamicLaunchers: Set<String> = ["npx", "npx-cli.js", "pnpx", "bunx", "uvx"]
        if dynamicLaunchers.contains(ProcessInspector.fastLastPathComponent(path).lowercased()) {
            return nil
        }
        guard let realPtr = Darwin.realpath(candidateInterp, nil) else { return nil }
        defer { free(realPtr) }
        let normalizedInterp = PolicyEngine.normalizePath(String(cString: realPtr), homeDirectory: homeDirectory)
        return resolveMacOSFrameworkPythonRuntimeExecutable(normalizedInterp, homeDirectory: homeDirectory)
    }

    /// On macOS framework builds of CPython (Homebrew, python.org, Apple CommandLineTools/Xcode), `bin/python3.x`
    /// is a `pythonw` trampoline stub that immediately `posix_spawn(..., POSIX_SPAWN_SETEXEC)`s into the actual
    /// `Python.app/Contents/MacOS/Python` Mach-O before opening files. Resolve that post-exec runtime binary when present
    /// on disk so manually added `#!` Python rules match the live executing process image and CDHash.
    nonisolated static func resolveMacOSFrameworkPythonRuntimeExecutable(
        _ canonicalInterp: String,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> String {
        let base = ProcessInspector.fastLastPathComponent(canonicalInterp).lowercased()
        let isPythonName = base == "python"
            || base == "python3"
            || (base.hasPrefix("python3.") && base.dropFirst("python3.".count).allSatisfy({ $0.isNumber || $0 == "t" }))
        guard isPythonName else { return canonicalInterp }

        func verifiedRegularExec(_ candidate: String) -> String? {
            var st = stat()
            guard stat(candidate, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, (st.st_mode & 0o111) != 0 else {
                return nil
            }
            if let ptr = Darwin.realpath(candidate, nil) {
                defer { free(ptr) }
                return PolicyEngine.normalizePath(String(cString: ptr), homeDirectory: homeDirectory)
            }
            return PolicyEngine.normalizePath(candidate, homeDirectory: homeDirectory)
        }

        if canonicalInterp == "/usr/bin/python3" {
            for cltCandidate in [
                "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/Current/Resources/Python.app/Contents/MacOS/Python3",
                "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/Current/Resources/Python.app/Contents/MacOS/Python3"
            ] {
                if let hit = verifiedRegularExec(cltCandidate) {
                    return hit
                }
            }
            return canonicalInterp
        }

        let binDir = (canonicalInterp as NSString).deletingLastPathComponent
        guard (binDir as NSString).lastPathComponent == "bin" else { return canonicalInterp }
        let prefixDir = (binDir as NSString).deletingLastPathComponent

        // Layout A: `<framework>/Versions/<ver>/bin/python3.x` -> `<framework>/Versions/<ver>/Resources/Python.app/Contents/MacOS/Python`
        for appExec in ["Python", "Python3"] {
            let directApp = (prefixDir as NSString).appendingPathComponent("Resources/Python.app/Contents/MacOS/\(appExec)")
            if let hit = verifiedRegularExec(directApp) {
                return hit
            }
        }

        // Layout B: `<cellar_prefix>/bin/python3.x` -> `<cellar_prefix>/Frameworks/Python.framework/Versions/<ver>/Resources/Python.app/Contents/MacOS/Python`
        let versionsDir = (prefixDir as NSString).appendingPathComponent("Frameworks/Python.framework/Versions")
        let versionHint = base.hasPrefix("python3.") ? String(base.dropFirst("python".count)) : ""
        var versionCandidates: [String] = []
        if !versionHint.isEmpty { versionCandidates.append(versionHint) }
        versionCandidates.append("Current")
        if let entries = try? FileManager.default.contentsOfDirectory(atPath: versionsDir) {
            for entry in entries.sorted() where entry != "Current" && !versionCandidates.contains(entry) {
                versionCandidates.append(entry)
            }
        }
        for ver in versionCandidates {
            for appExec in ["Python", "Python3"] {
                let candidate = ((versionsDir as NSString).appendingPathComponent(ver) as NSString)
                    .appendingPathComponent("Resources/Python.app/Contents/MacOS/\(appExec)")
                if let hit = verifiedRegularExec(candidate) {
                    return hit
                }
            }
        }
        return canonicalInterp
    }

    @discardableResult
    public func addManualTrustRule(
        rawPath: String,
        action: RuleAction,
        vaultID: String?,
        duration: RuleDuration = .forever,
        triggerEvent: NSEvent? = nil,
        onCompletion: (@MainActor (Bool) -> Void)? = nil
    ) -> Bool {
        guard let candidate = inspectManualRuleCandidate(rawPath: rawPath) else {
            onCompletion?(false)
            return false
        }
        if let vid = vaultID {
            guard let targetVault = vaults.first(where: { $0.id == vid }) else {
                onCompletion?(false)
                return false
            }
            if targetVault.category == .agentWorkspace {
                onCompletion?(false)
                return false
            }
            if action == .allow && targetVault.category == .canaryTrap && duration == .forever {
                onCompletion?(false)
                return false
            }
        }
        if action == .allow {
            if duration == .session || duration == .once {
                onCompletion?(false)
                return false
            }
            if duration == .forever && !candidate.canCreatePermanentAllow {
                onCompletion?(false)
                return false
            }
            if vaultID == nil && !candidate.canAllowAllVaults {
                onCompletion?(false)
                return false
            }
            let hasBoundIdentity = (candidate.signature.isApplePlatformBinary
                && candidate.signature.isValid
                && !candidate.signature.isAdHoc)
                || candidate.signature.hasVerifiedDeveloperTeam
            let requiresHashPin = candidate.pinnedScriptPath != nil || candidate.isBareInterpreter || !hasBoundIdentity
            if requiresHashPin && (candidate.signature.cdHash ?? "").isEmpty {
                onCompletion?(false)
                return false
            }
        }

        let commitRule: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            let now = Date()
            let sig = candidate.signature
            let hasBoundIdentity = (sig.isApplePlatformBinary && sig.isValid && !sig.isAdHoc)
                || sig.hasVerifiedDeveloperTeam
            let codePin: String? = (action == .allow && (candidate.pinnedScriptPath != nil || candidate.isBareInterpreter || !hasBoundIdentity))
                ? sig.cdHash
                : nil
            let expiresAt: Date? = (action == .allow) ? duration.expirationDate(from: now) : nil

            coordinator.trustRules.removeAll { existing in
                existing.action == action
                    && existing.allowedPID == nil
                    && existing.keychainLookup == nil
                    && existing.workspaceScope == nil
                    && existing.executablePath == candidate.resolvedExecutablePath
                    && existing.pinnedScriptPath == candidate.pinnedScriptPath
                    && existing.vaultID == vaultID
            }

            let denyIdentity = sig.verifiedDenyRuleIdentity
            let ruleBundleID: String? = (action == .deny) ? denyIdentity.bundleID : sig.bundleID
            let ruleTeamID: String? = (action == .deny) ? denyIdentity.teamID : sig.teamID
            let rule = TrustRule(
                executablePath: candidate.resolvedExecutablePath,
                processName: candidate.processName,
                bundleID: ruleBundleID,
                teamID: ruleTeamID,
                requireValidSignature: action == .allow && sig.isValid && !sig.isAdHoc,
                vaultID: vaultID,
                action: action,
                createdAt: now,
                expiresAt: expiresAt,
                note: action == .allow
                    ? "Added manually in Rules (\(duration.rawValue))"
                    : "Blocked permanently in Rules",
                executableCDHash: codePin,
                pinnedScriptPath: action == .allow ? candidate.pinnedScriptPath : nil,
                pinnedScriptSHA256: action == .allow ? candidate.pinnedScriptSHA256 : nil
            )
            coordinator.trustRules.insert(rule, at: 0)
        }

        if action == .allow && selfGuardEnabled {
            let lang = L10n.current
            let scopeLabel: String = {
                guard let vid = vaultID else {
                    return L10n.tr("all vaults", "wszystkich sejfów", lang: lang)
                }
                let raw = vaults.first(where: { $0.id == vid })?.name ?? vid
                return L10n.localizedVaultName(id: vid, fallbackName: raw, lang: lang)
            }()
            let subject = candidate.pinnedScriptPath.map {
                "\(candidate.processName) (\(ProcessInspector.fastLastPathComponent($0)))"
            } ?? candidate.processName
            let reason = L10n.tr(
                "allow “\(subject)” to access \(scopeLabel) (\(duration.localizedTitle(lang: lang).lowercased()))",
                "zezwolić „\(subject)” na dostęp do \(scopeLabel) (\(duration.localizedTitle(lang: lang).lowercased()))",
                lang: lang
            )
            performGuardedAction(
                "Approve access",
                triggerEvent: triggerEvent,
                reason: reason,
                requireOwner: true,
                onRejected: { onCompletion?(false) }
            ) { coordinator in
                commitRule(coordinator)
                onCompletion?(true)
            }
            return false
        }

        commitRule(self)
        onCompletion?(true)
        return true
    }

    public func isEventMuted(_ event: AccessEvent) -> Bool {
        guard event.canMuteAlert else { return false }
        return mutedAlerts.contains { $0.matchesAlertOnlyEvent(event, homeDirectory: homeDirectory) }
    }

    @discardableResult
    public func muteAlert(
        for event: AccessEvent,
        scope: MutedAlertScope,
        triggerEvent: NSEvent? = nil
    ) -> MutedAlertRule? {
        guard event.canMuteAlert else { return nil }
        let normalizedPath = scope == .targetPath
            ? MutedAlertRule.normalizedTargetPath(event.touchedPath, homeDirectory: homeDirectory)
            : nil
        let effectiveScope: MutedAlertScope = (scope == .targetPath && (normalizedPath?.isEmpty ?? true)) ? .vault : scope

        let commitMute: @MainActor (ProtectionCoordinator) -> MutedAlertRule = { coordinator in
            coordinator.mutedAlerts.removeAll { existing in
                guard existing.vaultID == event.vaultID else { return false }
                if effectiveScope == .vault {
                    // Vault-wide mute supersedes narrower per-file mutes in the same vault
                    return true
                }
                return existing.scope == .targetPath && existing.targetPath == normalizedPath
            }

            if effectiveScope == .targetPath,
               let existingVaultWide = coordinator.mutedAlerts.first(where: { $0.vaultID == event.vaultID && $0.scope == .vault }) {
                coordinator.reconcileAccessLogMuteStates()
                return existingVaultWide
            }

            let rule = MutedAlertRule(
                vaultID: event.vaultID,
                vaultName: event.vaultName,
                scope: effectiveScope,
                targetPath: effectiveScope == .targetPath ? normalizedPath : nil,
                note: event.evidenceLabel(.english)
            )
            coordinator.mutedAlerts.insert(rule, at: 0)
            coordinator.reconcileAccessLogMuteStates()
            return rule
        }

        if selfGuardEnabled {
            performGuardedAction(
                "Mute alert",
                triggerEvent: triggerEvent,
                reason: L10n.tr(
                    "Mute alert-only notifications for \(event.vaultName).",
                    "Wycisz powiadomienia 'tylko alert' dla sejfu \(event.vaultName)."
                ),
                requireOwner: false
            ) { coordinator in
                _ = commitMute(coordinator)
            }
            return mutedAlerts.first(where: { $0.vaultID == event.vaultID })
        }
        return commitMute(self)
    }

    public func removeMutedAlert(id: UUID) {
        mutedAlerts.removeAll { $0.id == id }
        reconcileAccessLogMuteStates()
    }

    private func reconcileAccessLogMuteStates() {
        var updated = accessLog
        var didChange = false
        for idx in updated.indices where updated[idx].canMuteAlert {
            let currentlyMuted = mutedAlerts.contains {
                $0.matchesAlertOnlyEvent(updated[idx], homeDirectory: homeDirectory)
            }
            if currentlyMuted {
                if updated[idx].isMuted != true {
                    updated[idx].isMuted = true
                    didChange = true
                }
                if updated[idx].resolutionNote == nil {
                    updated[idx].resolutionNote = "Muted by alert rule"
                    didChange = true
                }
            } else if updated[idx].isMuted == true {
                updated[idx].isMuted = nil
                if updated[idx].resolutionNote == "Muted by alert rule" {
                    updated[idx].resolutionNote = nil
                }
                didChange = true
            }
        }
        if didChange {
            accessLog = updated
        }
    }

    private func scheduleRuleTelemetrySave() {
        guard ruleTelemetrySaveTask == nil else { return }
        ruleTelemetrySaveTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 15_000_000_000)
            guard !Task.isCancelled, let self else { return }
            self.ruleTelemetrySaveTask = nil
            self.persistConfiguration()
        }
    }

    public struct RuleNearMissDiagnostic: Identifiable, Equatable, Sendable {
        public let id: UUID
        public let ruleSubject: String
        public let explanation: String
    }

    /// Diagnoses why one or more existing `Allow` rules for the same process, executable, bundle ID, or workspace/Keychain caller
    /// failed to authorize `event` (e.g. updated binary `cdHash`, changed Cellar path, modified script SHA-256, expired rule, or vault mismatch).
    public func diagnoseNearMissRules(
        for event: AccessEvent,
        lang: ResolvedLanguage = L10n.current,
        now: Date = Date()
    ) -> [RuleNearMissDiagnostic] {
        guard event.verdict != .allowed,
              event.matchedRuleID == nil,
              !event.isSelfGuardNotice,
              !event.readerUnconfirmed else {
            return []
        }

        let actor = event.actor
        let eventVaultName = event.localizedVaultDisplayName(lang: lang)
        var results: [RuleNearMissDiagnostic] = []

        for rule in trustRules where rule.action == .allow && rule.allowedPID == nil {
            let sameExec = !actor.executablePath.isEmpty && rule.executablePath == actor.executablePath
            let sameName = !actor.processName.isEmpty
                && rule.processName.caseInsensitiveCompare(actor.processName) == .orderedSame
            let sameBundle = (rule.bundleID?.isEmpty == false)
                && rule.bundleID == actor.codeSignature.bundleID
            let sameKeychainCaller = actor.isKeychainPasswordLookup
                && rule.keychainLookup != nil
                && rule.keychainLookup?.caller.name == actor.keychainCaller?.name
            let sameWorkspace = event.vaultCategory == .agentWorkspace
                && rule.workspaceScope != nil
                && rule.vaultID == event.vaultID

            guard sameExec || sameName || sameBundle || sameKeychainCaller || sameWorkspace else {
                continue
            }
            if rule.matches(actor: actor, targetVaultID: event.vaultID, touchedPath: event.touchedPath, homeDirectory: homeDirectory, now: now),
               !(event.requiresVaultScopedApproval == true && rule.vaultID == nil) {
                continue
            }

            let subject: String = {
                if let script = rule.pinnedScriptPath, !script.isEmpty {
                    return "\(rule.processName) (\(ProcessInspector.fastLastPathComponent(script)))"
                }
                if let lookup = rule.keychainLookup {
                    return "\(lookup.caller.name) → security"
                }
                return rule.processName
            }()

            let reason: String? = {
                if rule.isExpired(at: now) {
                    return L10n.tr(
                        "Rule for \(subject) has expired.",
                        "Reguła dla \(subject) wygasła.",
                        lang: lang
                    )
                }
                if rule.isBlockedInterpreterAllow {
                    return L10n.tr(
                        "Permanent rule for interpreter \(rule.processName) is inactive without a pinned script file.",
                        "Stała reguła dla interpretera \(rule.processName) jest nieaktywna bez przypiętego skryptu.",
                        lang: lang
                    )
                }
                if let scopedVault = rule.vaultID, scopedVault != event.vaultID {
                    guard sameExec || sameBundle else { return nil }
                    let otherRaw = vaults.first(where: { $0.id == scopedVault })?.name ?? scopedVault
                    let otherVault = L10n.localizedVaultName(id: scopedVault, fallbackName: otherRaw, lang: lang)
                    return L10n.tr(
                        "Rule for \(subject) covers \(otherVault), not \(eventVaultName).",
                        "Reguła dla \(subject) obejmuje sejf \(otherVault), a nie \(eventVaultName).",
                        lang: lang
                    )
                }
                if rule.vaultID == nil && event.requiresVaultScopedApproval == true {
                    return L10n.tr(
                        "All-Vaults rule for \(subject) does not apply to ownerless custom vault \(eventVaultName).",
                        "Reguła dla wszystkich sejfów (\(subject)) nie obejmuje własnego sejfu bez właściciela (\(eventVaultName)).",
                        lang: lang
                    )
                }
                if !rule.permitsSuspiciousFlags(actor.suspiciousFlags) {
                    let flags = actor.suspiciousFlags.joined(separator: ", ")
                    return L10n.tr(
                        "Process carries unapproved runtime flag(s): \(flags).",
                        "Proces posiada niezatwierdzone flagi uruchomieniowe: \(flags).",
                        lang: lang
                    )
                }
                if let lookup = rule.keychainLookup {
                    if !lookup.matches(actor) {
                        return L10n.tr(
                            "Keychain rule for \(lookup.caller.name) is bound to another parent session, caller hash, or account/service.",
                            "Reguła Pęku kluczy dla \(lookup.caller.name) dotyczy innej sesji nadrzędnej, skrótu programu lub konta/usługi.",
                            lang: lang
                        )
                    }
                }
                if rule.workspaceScope != nil {
                    return L10n.tr(
                        "Workspace task grant belongs to another agent session or tool binary.",
                        "Zgoda obszaru roboczego dotyczy innej sesji agenta lub innego pliku wykonywalnego.",
                        lang: lang
                    )
                }
                if let expectedScript = rule.pinnedScriptPath, !expectedScript.isEmpty {
                    guard let liveScript = actor.resolveVerifiableScriptFile(homeDirectory: homeDirectory) else {
                        return L10n.tr(
                            "Rule for \(subject) requires pinned script \((expectedScript as NSString).abbreviatingWithTildeInPath).",
                            "Reguła dla \(subject) wymaga przypiętego skryptu \((expectedScript as NSString).abbreviatingWithTildeInPath).",
                            lang: lang
                        )
                    }
                    if liveScript.canonicalPath != expectedScript {
                        return L10n.tr(
                            "Executed script differs from pinned script \((expectedScript as NSString).abbreviatingWithTildeInPath).",
                            "Uruchomiony skrypt różni się od przypiętego skryptu \((expectedScript as NSString).abbreviatingWithTildeInPath).",
                            lang: lang
                        )
                    }
                    if liveScript.sha256 != rule.pinnedScriptSHA256 {
                        return L10n.tr(
                            "Pinned script \(ProcessInspector.fastLastPathComponent(expectedScript)) was modified on disk (SHA-256 changed).",
                            "Przypięty skrypt \(ProcessInspector.fastLastPathComponent(expectedScript)) został zmodyfikowany na dysku (zmiana SHA-256).",
                            lang: lang
                        )
                    }
                }
                let bundlePinned = rule.pinnedScriptPath == nil
                    && rule.bundleID?.isEmpty == false
                    && rule.teamID?.isEmpty == false
                if !bundlePinned && rule.executablePath != actor.executablePath {
                    return L10n.tr(
                        "Executable path changed from \((rule.executablePath as NSString).abbreviatingWithTildeInPath).",
                        "Ścieżka programu zmieniła się z \((rule.executablePath as NSString).abbreviatingWithTildeInPath).",
                        lang: lang
                    )
                }
                if let pinnedHash = rule.executableCDHash, !pinnedHash.isEmpty,
                   actor.codeSignature.cdHash != pinnedHash {
                    return L10n.tr(
                        "Code hash (CDHash) of \(subject) changed (binary was updated or modified).",
                        "Skrót kodu (CDHash) programu \(subject) uległ zmianie (aktualizacja lub modyfikacja pliku).",
                        lang: lang
                    )
                }
                if rule.requireValidSignature && (!actor.codeSignature.isValid || actor.codeSignature.isAdHoc) {
                    return L10n.tr(
                        "Rule for \(subject) requires a valid Developer ID / Apple signature.",
                        "Reguła dla \(subject) wymaga ważnego podpisu Developer ID / Apple.",
                        lang: lang
                    )
                }
                if let expectedTeam = rule.teamID, !expectedTeam.isEmpty,
                   actor.codeSignature.teamID != expectedTeam {
                    return L10n.tr(
                        "Signing Team ID changed from \(expectedTeam) to \(actor.codeSignature.teamID ?? "none").",
                        "Identyfikator Team ID podpisu zmienił się z \(expectedTeam) na \(actor.codeSignature.teamID ?? "brak").",
                        lang: lang
                    )
                }
                if let expectedBundle = rule.bundleID, !expectedBundle.isEmpty,
                   actor.codeSignature.bundleID != expectedBundle {
                    return L10n.tr(
                        "Signing Bundle ID changed from \(expectedBundle) to \(actor.codeSignature.bundleID ?? "none").",
                        "Identyfikator Bundle ID podpisu zmienił się z \(expectedBundle) na \(actor.codeSignature.bundleID ?? "brak").",
                        lang: lang
                    )
                }
                return nil
            }()

            if let reason {
                results.append(RuleNearMissDiagnostic(id: rule.id, ruleSubject: subject, explanation: reason))
            }
            if results.count >= 3 { break }
        }
        return results
    }

    private func scheduleNextRuleExpirationSweep() {
        ruleExpirationTask?.cancel()
        ruleExpirationTask = nil
        let now = Date()
        guard let earliestExpiry = trustRules.compactMap(\.expiresAt).min() else {
            return
        }
        let delaySec = max(0.05, earliestExpiry.timeIntervalSince(now) + 0.05)
        let nanos = UInt64(min(delaySec, 86_400) * 1_000_000_000)
        ruleExpirationTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: nanos)
            guard !Task.isCancelled, let self else { return }
            self.purgeExpiredRules()
        }
    }

    public func purgeExpiredRules() {
        let now = Date()
        trustRules.removeAll { $0.isExpired(at: now) }
    }

    public func requestActivityLogRetentionChange(_ newRetention: ActivityLogRetention, triggerEvent: NSEvent? = nil) {
        let current = activityLogRetention
        guard newRetention != current else { return }
        let shortensRetention: Bool = {
            switch (current.maxAge, newRetention.maxAge) {
            case (nil, .some): return true
            case (.some(let oldAge), .some(let newAge)): return newAge < oldAge
            default: return false
            }
        }()
        if shortensRetention && selfGuardEnabled {
            performGuardedAction(
                "Shorten log retention",
                triggerEvent: triggerEvent,
                reason: L10n.tr(
                    "Shorten activity log retention to \(newRetention.title(lang: .english)).",
                    "Skróć okres przechowywania dziennika aktywności do \(newRetention.title(lang: .polish))."
                )
            ) { coordinator in
                coordinator.activityLogRetention = newRetention
            }
            return
        }
        activityLogRetention = newRetention
    }

    public func requestUnattendedHoldTimeoutChange(_ newTimeout: UnattendedHoldTimeout, triggerEvent: NSEvent? = nil) {
        guard newTimeout != unattendedHoldTimeout else { return }
        if selfGuardEnabled {
            performGuardedAction(
                "Change hold timeout",
                triggerEvent: triggerEvent,
                reason: L10n.tr(
                    "Change unattended held-process timeout to \(newTimeout.localizedTitle(lang: .english)).",
                    "Zmień limit czasu nierozstrzygniętego wstrzymania na \(newTimeout.localizedTitle(lang: .polish))."
                ),
                requireOwner: false
            ) { coordinator in
                coordinator.unattendedHoldTimeout = newTimeout
            }
            return
        }
        unattendedHoldTimeout = newTimeout
    }

    public func purgeActivityLog(triggerEvent: NSEvent? = nil) {
        let performPurge: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            coordinator.snapshotBox.clearOwnerLogCooldown()
            coordinator.accessLog.removeAll { !$0.isProcessCurrentlyHeld }
            coordinator.activityMarkers.removeAll()
            if !coordinator.resolvedIncidentEvents.isEmpty {
                coordinator.resolvedIncidentEvents.removeAll()
            }
            coordinator.recoveryChecks.removeAll()
            coordinator.historyNeedsClear = false
            coordinator.flushActivityHistory()
        }
        if selfGuardEnabled {
            performGuardedAction(
                "Purge activity log",
                triggerEvent: triggerEvent,
                reason: L10n.tr(
                    "Permanently purge the forensic activity log.",
                    "Trwale wyczyść dziennik aktywności."
                )
            ) { coordinator in
                performPurge(coordinator)
            }
            return
        }
        performPurge(self)
    }

    public func pruneAccessLog(now: Date = Date()) {
        guard let maxAge = activityLogRetention.maxAge else { return }
        let cutoff = now.addingTimeInterval(-maxAge)
        if activityMarkers.last.map({ $0.timestamp < cutoff }) == true {
            let firstExpired = activityMarkers.lastIndex { $0.timestamp >= cutoff }.map { $0 + 1 } ?? 0
            activityMarkers.removeSubrange(firstExpired...)
        }

        guard accessLog.last.map({ $0.timestamp < cutoff }) == true else { return }
        let firstExpired = accessLog.lastIndex { $0.timestamp >= cutoff }.map { $0 + 1 } ?? 0
        let expired = accessLog[firstExpired...]
        let held = expired.filter(\.isProcessCurrentlyHeld)
        if held.count != expired.count {
            let droppedIDs = Set(expired.lazy.filter { !$0.isProcessCurrentlyHeld }.map(\.id))
            accessLog.replaceSubrange(firstExpired..., with: held)
            if !recoveryChecks.isEmpty,
               recoveryChecks.keys.contains(where: { droppedIDs.contains($0) }) {
                let survivingIncidents = IncidentCorrelator.correlate(events: accessLog)
                var migrated = recoveryChecks
                for inc in survivingIncidents {
                    let targetKey = inc.stableChecklistKey
                    if migrated[targetKey] == nil {
                        for ev in inc.events {
                            if let saved = recoveryChecks[ev.id] {
                                migrated[targetKey] = saved
                                break
                            }
                        }
                    }
                }
                let validIncidentKeys = Set(survivingIncidents.map(\.stableChecklistKey))
                recoveryChecks = migrated.filter { key, _ in
                    !droppedIDs.contains(key) || validIncidentKeys.contains(key)
                }
            }
            if !resolvedIncidentEvents.isEmpty, resolvedIncidentEvents.keys.contains(where: { droppedIDs.contains($0) }) {
                resolvedIncidentEvents = resolvedIncidentEvents.filter { !droppedIDs.contains($0.key) }
            }
        }
    }

    func retains(_ incident: BehavioralIncident) -> Bool {
        guard !incident.events.isEmpty else { return false }
        var missing = Set(incident.events.map(\.id))
        for event in accessLog {
            if missing.remove(event.id) != nil && missing.isEmpty { return true }
        }
        return false
    }

    public func checkedRecoverySteps(for incident: BehavioralIncident) -> Set<String> {
        incident.checkedRecoverySteps(in: recoveryChecks)
    }

    func setRecoveryCheck(_ step: String, completed: Bool, for incident: BehavioralIncident) {
        guard retains(incident) else { return }
        let key = incident.stableChecklistKey
        var checks = incident.checkedRecoverySteps(in: recoveryChecks)
        if completed { checks.insert(step) } else { checks.remove(step) }
        var updated = recoveryChecks
        for ev in incident.events where ev.id != key {
            updated.removeValue(forKey: ev.id)
        }
        updated[key] = checks.isEmpty ? nil : checks
        recoveryChecks = updated
    }

    /// Marks the supporting observations in `incident` as reviewed/resolved for investigation tracking
    /// WITHOUT creating any trust rules, sending process signals, or altering active holds.
    public func markIncidentResolved(_ incident: BehavioralIncident, at resolvedAt: Date = Date()) {
        guard retains(incident) else { return }
        var updated = resolvedIncidentEvents
        for event in incident.events {
            updated[event.id] = resolvedAt
        }
        if updated != resolvedIncidentEvents {
            resolvedIncidentEvents = updated
        }
    }

    /// Reopens a previously resolved incident without altering rules, verdicts, or active holds.
    public func reopenIncident(_ incident: BehavioralIncident) {
        guard !resolvedIncidentEvents.isEmpty, retains(incident) else { return }
        var updated = resolvedIncidentEvents
        var changed = false
        for event in incident.events where updated.removeValue(forKey: event.id) != nil {
            changed = true
        }
        if changed {
            resolvedIncidentEvents = updated
        }
    }

    private func restoreActivityHistory() {
        var launchKind = ActivityMarker.Kind.started
        if let configurationKey {
            let url = configFileURL.deletingLastPathComponent().appendingPathComponent("activity-history.enc")
            let store = ActivityHistoryStore(url: url, configurationKey: configurationKey)
            historyStore = store
            do {
                if let history = try store.load() {
                    launchKind = .restarted
                    accessLog = history.events.map { event in
                        var historical = event
                        if historical.isProcessCurrentlyHeld {
                            historical.isProcessCurrentlyHeld = false
                            historical.intervention = .previousSession
                        }
                        if historical.isAlertOnlyEvent,
                           (historical.resolutionNote == "Muted by alert rule"
                            || historical.resolutionNote == "Wyciszono regułą alertów"
                            || isEventMuted(historical)) {
                            historical.isMuted = true
                        }
                        return historical
                    }
                    activityMarkers = history.markers
                    viewedVaultAlertID = history.viewedVaultAlertID
                    pruneAccessLog()
                    let survivingIDs = Set(accessLog.map(\.id))
                    let correlatedSurvivingKeys = Set(IncidentCorrelator.correlate(events: accessLog).map(\.stableChecklistKey))
                    resolvedIncidentEvents = (history.resolvedIncidentEvents ?? [:])
                        .filter { survivingIDs.contains($0.key) }
                    recoveryChecks = (history.recoveryChecks ?? [:]).filter {
                        survivingIDs.contains($0.key) || correlatedSurvivingKeys.contains($0.key)
                    }
                    restoredEventIDs = survivingIDs
                }
            } catch {
                historyNeedsClear = true
                reportActivityHistoryError(L10n.tr(
                    "Cannot read Activity history. Purge the Activity log to start a new history: ",
                    "Nie można odczytać historii aktywności. Wyczyść dziennik, aby rozpocząć nową historię: "
                ) + error.localizedDescription)
            }
        } else {
            reportActivityHistoryError(L10n.tr(
                "Activity history cannot be saved because its encryption key is unavailable.",
                "Nie można zapisać historii aktywności, ponieważ klucz szyfrowania jest niedostępny."
            ))
        }
        activitySessionStarted = true
        recordActivityMarker(ActivityMarker(launchKind, mode: globalMode))
    }

    private func recordActivityMarker(_ marker: ActivityMarker) {
        let index = activityMarkers.firstIndex { $0.timestamp <= marker.timestamp } ?? activityMarkers.endIndex
        activityMarkers.insert(marker, at: index)
        pruneAccessLog()
    }

    private var activityHistorySnapshot: ActivityHistory {
        ActivityHistory(
            events: accessLog,
            markers: activityMarkers,
            viewedVaultAlertID: viewedVaultAlertID,
            resolvedIncidentEvents: resolvedIncidentEvents.isEmpty ? nil : resolvedIncidentEvents,
            recoveryChecks: recoveryChecks.isEmpty ? nil : recoveryChecks
        )
    }

    private func scheduleActivityHistorySave() {
        guard activitySessionStarted, let historyStore, !historyNeedsClear, !isRestartingForVerifiedUpdate else { return }
        historySaveNeeded = true
        // Keep only one snapshot in flight, even if a large archive takes longer than the save interval.
        guard historySaveTask == nil, !historySaveInProgress else { return }
        historySaveTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            guard !Task.isCancelled, let self else { return }
            self.historySaveTask = nil
            self.historySaveInProgress = true
            self.historySaveNeeded = false
            self.historySaveGeneration += 1
            let generation = self.historySaveGeneration
            historyStore.save(self.activityHistorySnapshot) { [weak self] result in
                Task { @MainActor in
                    guard let self, self.historySaveGeneration == generation else { return }
                    self.historySaveInProgress = false
                    switch result {
                    case .success: self.activityHistoryError = nil
                    case .failure(let error): self.reportActivityHistoryWriteError(error)
                    }
                    if self.historySaveNeeded { self.scheduleActivityHistorySave() }
                }
            }
        }
    }

    func flushActivityHistory() {
        if learningCandidateSaveTask != nil {
            learningCandidateSaveTask?.cancel()
            learningCandidateSaveTask = nil
            persistConfiguration()
        }
        guard let historyStore, !historyNeedsClear else { return }
        historySaveTask?.cancel()
        historySaveTask = nil
        historySaveGeneration += 1
        historySaveInProgress = false
        historySaveNeeded = false
        do {
            try historyStore.flush(activityHistorySnapshot)
            activityHistoryError = nil
        } catch {
            reportActivityHistoryWriteError(error)
        }
    }

    private func reportActivityHistoryWriteError(_ error: Error) {
        reportActivityHistoryError(L10n.tr("Cannot save Activity history: ", "Nie można zapisać historii aktywności: ")
                                   + error.localizedDescription)
    }

    private func reportActivityHistoryError(_ message: String) {
        activityHistoryError = message
        NSLog("%@", message)
    }

    private func configureLogRetentionMaintenance() {
        logRetentionTimer?.cancel()
        logRetentionTimer = nil
        if let obs = wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
            wakeObserver = nil
        }
        for obs in powerObservers {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
        }
        powerObservers.removeAll()
        if let activeObs = appActiveObserver {
            NotificationCenter.default.removeObserver(activeObs)
            appActiveObserver = nil
        }

        guard allowBackgroundUpdateSchedule else { return }

        // Delayed post-launch TCC Full Disk Access re-probe (handles `tccd` / `syspolicyd` evaluation delay right after an update)
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            guard let self else { return }
            let fda = self.monitor.refreshFullDiskAccessStatus()
            if fda != self.hasFullDiskAccess {
                self.hasFullDiskAccess = fda
                if fda && self.globalMode != .disabled {
                    self.monitor.updateVaults(self.vaults, homeDirectory: self.homeDirectory, onDetection: self.makeTransferAwareDetectionCallback())
                }
            }
        }

        // Live Full Disk Access sync whenever user switches back from System Settings -> Privacy & Security,
        // with a 5-minute TTL debounce on heavy `SecStaticCode` / SHA-256 posture scans across routine `Cmd-Tab` switches.
        self.appActiveObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.reconcileLearningSession(now: Date(), notifyUI: true)
                let fda = self.monitor.refreshFullDiskAccessStatus()
                let fdaChanged = (fda != self.hasFullDiskAccess)
                if fdaChanged {
                    self.hasFullDiskAccess = fda
                    if fda && self.globalMode != .disabled {
                        self.monitor.updateVaults(self.vaults, homeDirectory: self.homeDirectory, onDetection: self.makeTransferAwareDetectionCallback())
                    }
                }
                if fdaChanged || self.shouldRunAutomaticPostureRefresh() {
                    self.lastAutomaticPostureRefreshAt = Date()
                    self.refreshSelectedCheck()
                }
            }
        }

        // Coalesced 30-minute housekeeping sweep + wake-from-sleep sweep (zero idle CPU overhead)
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + .seconds(1800), repeating: .seconds(1800), leeway: .seconds(120))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.reconcileLearningSession(now: Date(), notifyUI: true)
            self.pruneAccessLog()
            self.purgeExpiredRules()
            self.refreshSecurityPosture()
        }
        self.logRetentionTimer = timer
        timer.resume()

        let wsCenter = NSWorkspace.shared.notificationCenter
        self.wakeObserver = wsCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.monitor.setPowerSaveThrottled(false)
                self.reconcileLearningSession(now: Date(), notifyUI: true)
                self.pruneAccessLog()
                self.purgeExpiredRules()
                self.refreshSecurityPosture()
            }
        }

        let sleepNames: [Notification.Name] = [
            NSWorkspace.screensDidSleepNotification,
            NSWorkspace.willSleepNotification
        ]
        for name in sleepNames {
            let obs = wsCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.monitor.setPowerSaveThrottled(true)
                }
            }
            powerObservers.append(obs)
        }
        let screenWakeObs = wsCenter.addObserver(
            forName: NSWorkspace.screensDidWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.monitor.setPowerSaveThrottled(false)
            }
        }
        powerObservers.append(screenWakeObs)
    }

    // MARK: - Hardening, Canary & Persistence Controls

    func shouldRunAutomaticPostureRefresh(now: Date = Date()) -> Bool {
        guard let last = lastAutomaticPostureRefreshAt else { return true }
        return now.timeIntervalSince(last) >= Self.automaticPostureRefreshTTL
    }

    func recordAutomaticPostureRefreshForTesting(at date: Date?) {
        lastAutomaticPostureRefreshAt = date
    }

    func refreshSelectedCheck() {
        switch selectedTab {
        case .hardening: refreshSecurityPosture()
        case .permissions: refreshCredentialAudit()
        case .signatures: refreshSignatures()
        case .startup: refreshPersistence()
        case .transfers: refreshTransferDestinations()
        case .accessLog, .vaults, .rules, .learning, .workspaces, .settings: break
        }
    }

    public func refreshSecurityPosture() {
        lastAutomaticPostureRefreshAt = Date()
        refreshTransferDestinations()
        refreshCredentialAudit()
        refreshPersistence()
        refreshSignatures()
    }

    private func refreshSignatures() {
        guard !isCheckingSignatures else { return }
        isCheckingSignatures = true
        signatureScan = Task.detached(priority: .utility) { [weak self, hardener, homeDirectory, vaults] in
            let reports = hardener.verifyProtectedAppIdentities(vaults: vaults, homeDirectory: homeDirectory)
            await MainActor.run { [weak self] in
                guard let self else { return }
                if !Task.isCancelled {
                    self.identityReports = reports
                    self.lastSignatureCheck = Date()
                }
                self.isCheckingSignatures = false
            }
        }
    }

    private func refreshPersistence() {
        persistenceScan?.cancel()
        let baseline = baselineInitialized ? persistenceBaselineHashes : nil
        persistenceScan = Task.detached(priority: .utility) { [weak self, hardener, homeDirectory, monitor] in
            let fda = monitor.refreshFullDiskAccessStatus()
            let scanned = hardener.scanPersistenceEntries(homeDirectory: homeDirectory, baselineHashes: baseline)

            await MainActor.run { [weak self] in
                guard let self, !Task.isCancelled else { return }
                self.hasFullDiskAccess = fda
                guard baseline == (self.baselineInitialized ? self.persistenceBaselineHashes : nil) else { return }
                if !self.baselineInitialized {
                    var initial: [String: String] = [:]
                    for entry in scanned where entry.availability == nil {
                        initial[entry.path] = entry.sha256
                    }
                    self.persistenceBaselineHashes = initial
                    self.baselineInitialized = true
                    self.persistConfiguration()
                }
                self.persistenceEntries = scanned
                self.syncCanaryState()
            }
        }
    }

    private func refreshCredentialAudit() {
        credentialScan?.cancel()
        credentialScanGeneration &+= 1
        let generation = credentialScanGeneration
        isScanningCredentials = true
        credentialScan = Task.detached(priority: .userInitiated) { [weak self, hardener, homeDirectory, vaults] in
            let items = hardener.auditShellCredentials(homeDirectory: homeDirectory, vaults: vaults)
            await MainActor.run { [weak self] in
                guard let self, !Task.isCancelled, self.credentialScanGeneration == generation else { return }
                self.credentialAuditItems = items
                self.isScanningCredentials = false
            }
        }
    }

    func hardenCredential(_ item: CredentialAuditItem) async {
        guard !isHardeningCredentials, !isScanningCredentials, credentialAuditItems.contains(item) else {
            credentialActionError = L10n.tr("Wait for the scan to finish and select the item again.",
                                             "Poczekaj na zakończenie skanowania i ponownie wybierz element.")
            return
        }
        isHardeningCredentials = true
        defer { isHardeningCredentials = false }
        let changed = await Task.detached(priority: .userInitiated) { [hardener] in
            hardener.hardenCredential(item)
        }.value
        credentialActionError = changed ? nil : L10n.tr(
            "Could not change permissions. Check ownership, links and locks: \(item.path)",
            "Nie udało się zmienić uprawnień. Sprawdź właściciela, dowiązania i blokady: \(item.path)"
        )
        refreshCredentialAudit()
    }

    public func hardenAllShellCredentials() async -> Int {
        isHardeningCredentials = true
        defer { isHardeningCredentials = false }
        let result = await Task.detached(priority: .userInitiated) { [hardener, homeDirectory, vaults] in
            let items = hardener.auditShellCredentials(homeDirectory: homeDirectory, vaults: vaults, includeCustomDescendants: true)
            let custom = hardener.hardenCustomCredentials(items)
            let builtIns = hardener.hardenBuiltIns(homeDirectory: homeDirectory)
            return (count: custom.hardened + builtIns.hardened, failed: custom.failed + builtIns.failed)
        }.value
        credentialActionError = result.failed == 0 ? nil : L10n.tr(
            "Could not harden \(result.failed) items. Check ownership, links and immutable locks.",
            "Nie udało się zabezpieczyć elementów sejfu: \(result.failed). Sprawdź właściciela, dowiązania i blokady."
        )
        refreshCredentialAudit()
        return result.count
    }

    public func toggleImmutableLock(for item: CredentialAuditItem, triggerEvent: NSEvent? = nil) {
        let applyToggle: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            let changed = coordinator.hardener.setImmutableLock(atPath: item.path, locked: !item.isImmutableLocked)
            coordinator.credentialActionError = changed ? nil : L10n.tr(
                "Could not change the immutable lock: \(item.path)",
                "Nie udało się zmienić blokady niezmienności: \(item.path)"
            )
            coordinator.refreshCredentialAudit()
        }
        if item.isImmutableLocked && selfGuardEnabled {
            performGuardedAction(
                "Unlock immutable credential",
                triggerEvent: triggerEvent,
                reason: L10n.tr(
                    "Remove immutable (uchg) lock from \(item.path).",
                    "Zdejmij blokadę niezmienności (uchg) z pliku \(item.path)."
                ),
                perform: applyToggle
            )
            return
        }
        applyToggle(self)
    }

    public func setCanaryTrapEnabled(_ enabled: Bool, triggerEvent: NSEvent? = nil) {
        guard !enabled else { applyCanaryChange(true); return }
        performGuardedAction("Remove canary", triggerEvent: triggerEvent, reason: L10n.tr(
            "Disable the canary trap.", "Wyłącz pułapkę.")) { $0.applyCanaryChange(false) }
    }

    private func applyCanaryChange(_ enabled: Bool) {
        canaryStatus = nil
        do {
            if enabled {
                let canaryVault = try hardener.deployCanaryTrap(homeDirectory: homeDirectory)
                if !vaults.contains(where: { $0.id == canaryVault.id }) {
                    vaults.append(canaryVault)
                }
            } else {
                try hardener.removeCanaryTrap(homeDirectory: homeDirectory)
                vaults.removeAll { $0.id == "canary.honeypot" }
            }
        } catch {
            canaryStatus = L10n.tr("Canary error: ", "Błąd przynęty: ") + error.localizedDescription
            NSLog("%@", canaryStatus ?? error.localizedDescription)
        }
        syncCanaryState()
        monitor.updateVaults(vaults, homeDirectory: homeDirectory, onDetection: makeTransferAwareDetectionCallback())
    }

    public func acknowledgePersistenceChanges(triggerEvent: NSEvent? = nil) {
        let applyAck: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            var updated: [String: String] = [:]
            for entry in coordinator.persistenceEntries where entry.availability != .missing && !entry.sha256.isEmpty {
                updated[entry.path] = entry.sha256
            }
            coordinator.baselineInitialized = true
            coordinator.persistenceBaselineHashes = updated
            coordinator.persistConfiguration()
            coordinator.persistenceEntries = coordinator.hardener.scanPersistenceEntries(
                homeDirectory: coordinator.homeDirectory,
                baselineHashes: coordinator.persistenceBaselineHashes
            )
        }
        if selfGuardEnabled {
            performGuardedAction(
                "Approve startup baseline",
                triggerEvent: triggerEvent,
                reason: L10n.tr(
                    "Accept modified LaunchAgent or shell startup files into the verified baseline.",
                    "Zatwierdź zmienione agenty uruchamiania lub profile powłoki w bazie odniesienia."
                ),
                perform: applyAck
            )
            return
        }
        applyAck(self)
    }

    // MARK: - Live Benign Protection Self-Test

    /// Spawns a real, isolated benign `/usr/bin/tail -f` probe against the canary decoy file
    /// so the user can verify real-time detection, `SIGSTOP` process freezing, floating alert UI,
    /// and Allow (`SIGCONT`) / Deny (`SIGKILL`) handling end-to-end.
    public func runLiveProtectionSelfTest() {
        let vaultMode = vaults.first { $0.id == "canary.honeypot" }?.mode ?? .armedHold
        let mode = PolicyEngine.resolveEffectiveMode(globalMode: globalMode, vaultMode: vaultMode)
        guard mode == .armedHold || mode == .strictStop else {
            canaryStatus = L10n.tr("Self-test requires active Armed or Strict protection.",
                                  "Autotest wymaga aktywnego trybu uzbrojonego lub ścisłego.")
            return
        }
        guard selfTestProcesses.isEmpty else {
            canaryStatus = L10n.tr("Self-test already running.", "Autotest już trwa.")
            return
        }
        canaryStatus = nil
        if !isCanaryDeployed {
            setCanaryTrapEnabled(true)
        }
        guard canaryStatus == nil, isCanaryDeployed else { return }
        let canaryFile = CredentialHardener.canaryCredentialFilePath(homeDirectory: homeDirectory)
        guard CredentialHardener.isManagedCanary(homeDirectory: homeDirectory) else {
            canaryStatus = L10n.tr("Self-test: missing or unexpected decoy file.", "Autotest: brak lub nieprawidłowy plik przynęty.")
            return
        }

        let probe = Process()
        probe.executableURL = URL(fileURLWithPath: "/usr/bin/tail")
        probe.arguments = ["-f", canaryFile]
        probe.standardOutput = FileHandle.nullDevice
        probe.standardError = FileHandle.nullDevice

        do {
            try probe.run()
            let pid = probe.processIdentifier
            selfTestProcesses[pid] = probe
            Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                guard let self, self.selfTestProcesses[pid] === probe else { return }
                if probe.isRunning && self.pendingHeldEvents.contains(where: { $0.actor.pid == pid }) {
                    self.canaryStatus = nil
                    return
                }
                self.selfTestProcesses.removeValue(forKey: pid)
                if probe.isRunning && kill(pid, SIGKILL) != 0 && errno != ESRCH {
                    self.selfTestProcesses[pid] = probe
                    self.canaryStatus = L10n.tr("Cannot stop the self-test process.", "Nie można zakończyć procesu autotestu.")
                } else if !self.accessLog.contains(where: {
                    !self.restoredEventIDs.contains($0.id) && $0.actor.pid == pid && $0.intervention == .killSent
                }) {
                    self.canaryStatus = L10n.tr("Self-test: no intervention observed within 5 seconds.",
                                                "Autotest: nie wykryto interwencji w ciągu 5 sekund.")
                } else {
                    self.canaryStatus = nil
                }
            }
        } catch {
            canaryStatus = L10n.tr("Self-test failed: ", "Błąd autotestu: ") + error.localizedDescription
        }
    }

    private func cleanupSelfTestProcesses() {
        for (_, proc) in selfTestProcesses where proc.isRunning {
            _ = kill(proc.processIdentifier, SIGKILL)
        }
        selfTestProcesses.removeAll()
    }

    public func exportAccessLogJSON() -> Data? {
        let sanitizedLog = accessLog.map { Self.redactExportedEventSecrets($0) }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try? encoder.encode(sanitizedLog)
    }

    /// Redacts accidental inline passwords, bearer/API tokens, or PEM key blocks from exported `actor.arguments`
    /// while preserving full executable paths, command flags, and vault filenames for forensic debugging.
    public nonisolated static func redactExportedEventSecrets(_ event: AccessEvent) -> AccessEvent {
        guard !event.actor.arguments.isEmpty else { return event }
        var copy = event
        var redactedArgs = event.actor.arguments
        let secretValueFlags: Set<String> = ["-p", "-w", "--password", "--passphrase", "--passwd", "--token", "--secret", "--api-key", "--apikey"]
        let secretOptionSubstrings = ["password", "passphrase", "passwd", "token", "secret", "api-key", "api_key", "apikey"]

        let nonPasswordShortPBinaries: Set<String> = [
            "mkdir", "cp", "mv", "rm", "ln", "chmod", "chown",
            "ssh", "scp", "sftp", "lsof", "ps", "kill", "nice", "renice", "pgrep", "pkill"
        ]
        let lowerProcName = copy.actor.processName.lowercased()

        var idx = 0
        while idx < redactedArgs.count {
            let arg = redactedArgs[idx]
            let lower = arg.lowercased()

            // Space-separated `-u user:pass` / `--user user:pass` basic-auth credentials (`curl`, `git`, etc.)
            if (lower == "-u" || lower == "--user"), (idx + 1) < redactedArgs.count {
                let creds = redactedArgs[idx + 1]
                if !creds.hasPrefix("-"), let colonIdx = creds.firstIndex(of: ":") {
                    redactedArgs[idx + 1] = String(creds[...colonIdx]) + "<REDACTED>"
                    idx += 2
                    continue
                }
            }

            let isSpaceSeparatedSecretLongFlag = lower.hasPrefix("--")
                && !lower.contains("=")
                && secretOptionSubstrings.contains(where: { lower.contains($0) })
            if (secretValueFlags.contains(lower) || isSpaceSeparatedSecretLongFlag), (idx + 1) < redactedArgs.count {
                if lower == "-p" && nonPasswordShortPBinaries.contains(lowerProcName) {
                    idx += 1
                    continue
                }
                // Note: in `/usr/bin/security find-generic-password -w`, `-w` is a boolean flag when last or followed by `-s`
                let next = redactedArgs[idx + 1]
                if lower != "-w" || !next.hasPrefix("-") {
                    redactedArgs[idx + 1] = "<REDACTED>"
                    idx += 2
                    continue
                }
            }

            var updated = arg

            // 1. URL userinfo credentials (`https://oauth2:glpat-secret@gitlab.com/...`, `postgres://user:pass@host/db`)
            if updated.contains("://") && updated.contains("@") {
                updated = updated.replacingOccurrences(
                    of: #"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)"#,
                    with: "$1<REDACTED>$3",
                    options: .regularExpression
                )
            }

            // 2. Direct `--flag=value` secret options (`--api-key=...`, `--client-secret=...`, `-p=...`)
            if let eqIdx = updated.firstIndex(of: "=") {
                let headKey = String(updated[..<eqIdx]).lowercased()
                if (headKey.hasPrefix("-") && !headKey.contains(" ") && !headKey.contains("?"))
                    && (secretValueFlags.contains(headKey) || secretOptionSubstrings.contains(where: { headKey.contains($0) })) {
                    redactedArgs[idx] = String(updated[...eqIdx]) + "<REDACTED>"
                    idx += 1
                    continue
                }
            }

            // 3. Multi-parameter URL query strings (`?format=json&access_token=Secret`) and inline assignments (`ENV=prod API_TOKEN=Secret`)
            if updated.contains("=") {
                updated = updated.replacingOccurrences(
                    of: #"(?i)((?:^|[?&;\s"']|--)[a-z0-9_.-]*(?:password|passphrase|passwd|token|secret|api[_-]?key)\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s&;'"\])}]+)"#,
                    with: "$1<REDACTED>",
                    options: .regularExpression
                )
            }

            // 4. HTTP Authorization & API-key headers (`Authorization: Bearer/Basic/Token/Digest ...`, `X-API-Key: ...`, `Private-Token: ...`)
            if updated.range(of: #"(?i)\b(?:authorization|proxy-authorization|x-api-key|api-key|private-token|x-auth-token)\s*:"#, options: .regularExpression) != nil {
                updated = updated.replacingOccurrences(
                    of: #"(?i)(\b(?:authorization|proxy-authorization)\s*:\s*(?:bearer|basic|token|digest)\s+)(?:"[^"]*"|'[^']*'|[^\s'"&;,\]})]+)"#,
                    with: "$1<REDACTED_TOKEN>",
                    options: .regularExpression
                )
                updated = updated.replacingOccurrences(
                    of: #"(?i)(\b(?:x-api-key|api-key|private-token|x-auth-token)\s*:\s*)(?:"[^"]*"|'[^']*'|[^\s'"&;,\]})]+)"#,
                    with: "$1<REDACTED_TOKEN>",
                    options: .regularExpression
                )
            }
            if updated.range(of: #"(?i)\bbearer\s+"#, options: .regularExpression) != nil {
                // Redact standalone bearer token values (including tab whitespace) while preserving header names, URLs, and touched paths
                updated = updated.replacingOccurrences(
                    of: #"(?i)(\bbearer\s+)(?!<REDACTED_TOKEN>)(?:"[^"]*"|'[^']*'|[^\s'"&;,\]})]+)"#,
                    with: "$1<REDACTED_TOKEN>",
                    options: .regularExpression
                )
            }
            if updated.contains("-----BEGIN ") && updated.contains("PRIVATE KEY-----") {
                updated = "<REDACTED_PRIVATE_KEY>"
            }
            if updated.range(
                of: #"(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})"#,
                options: .regularExpression
            ) != nil {
                updated = updated.replacingOccurrences(
                    of: #"(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})"#,
                    with: "<REDACTED_TOKEN>",
                    options: .regularExpression
                )
            }
            redactedArgs[idx] = updated
            idx += 1
        }
        copy.actor.arguments = redactedArgs
        return copy
    }

    // MARK: - Autostart at macOS Login & Quit Confirmation

    public func setLaunchAtLoginEnabled(
        _ enabled: Bool,
        executablePathOverride: String? = nil,
        triggerEvent: NSEvent? = nil
    ) {
        let applyChange: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            let plistURL = coordinator.autoStartManager.launchAgentPlistURL(homeDirectory: coordinator.homeDirectory)
            do {
                try coordinator.autoStartManager.setEnabled(
                    enabled,
                    executablePath: executablePathOverride ?? Bundle.main.executablePath,
                    homeDirectory: coordinator.homeDirectory
                )
                if enabled, let hash = CodeSignatureInspector.sha256Hex(forFileAt: plistURL.path) {
                    coordinator.persistenceBaselineHashes[plistURL.path] = hash
                    coordinator.persistConfiguration()
                } else if !enabled {
                    coordinator.persistenceBaselineHashes.removeValue(forKey: plistURL.path)
                    coordinator.persistConfiguration()
                }
                coordinator.syncLaunchAtLoginState()
                coordinator.refreshSecurityPosture()
            } catch {
                coordinator.launchAtLoginEnabled = coordinator.autoStartManager.isEnabled(homeDirectory: coordinator.homeDirectory)
                coordinator.launchAtLoginStatusNote = L10n.tr(
                    "Failed to update LaunchAgent: \(error.localizedDescription)",
                    "Nie udało się zaktualizować LaunchAgent: \(error.localizedDescription)"
                )
            }
        }
        if !enabled && launchAtLoginEnabled && selfGuardEnabled {
            performGuardedAction(
                "Disable Launch at Login",
                triggerEvent: triggerEvent,
                reason: L10n.tr(
                    "Disable ThieftBlock automatic launch at macOS login.",
                    "Wyłącz automatyczne uruchamianie ThieftBlock przy logowaniu."
                ),
                perform: applyChange
            )
            return
        }
        applyChange(self)
    }

    private func syncLaunchAtLoginState() {
        let enabled = autoStartManager.isEnabled(homeDirectory: homeDirectory)
        launchAtLoginEnabled = enabled
        let plistPath = (autoStartManager.launchAgentPlistURL(homeDirectory: homeDirectory).path as NSString)
            .abbreviatingWithTildeInPath
        if enabled {
            launchAtLoginStatusNote = L10n.tr(
                "Active via macOS LaunchAgent (\(plistPath))",
                "Aktywne przez macOS LaunchAgent (\(plistPath))"
            )
        } else {
            launchAtLoginStatusNote = L10n.tr(
                "Runs strictly from the macOS menu bar tray when enabled at login.",
                "Uruchamia się wyłącznie w pasku menu macOS po zalogowaniu."
            )
        }
    }

    public func quitConfirmationDetails(lang: ResolvedLanguage = L10n.current) -> (title: String, message: String) {
        if lang == .polish {
            let count = activeProtectedVaultCount
            let vaultWord = L10n.polishPlural(count, one: "chronionego sejfu", few: "chronionych sejfów", many: "chronionych sejfów")
            let title = "Zakończyć ThieftBlock i wyłączyć ochronę?"
            var message = "Zamknięcie ThieftBlock wyłączy ochronę sekretów w czasie rzeczywistym dla \(count) \(vaultWord) (przeglądarki, menedżery haseł, Pęk kluczy oraz klucze powłoki)."
            if !pendingHeldEvents.isEmpty {
                let heldCount = pendingHeldEvents.count
                let heldPhrase = L10n.polishPlural(
                    heldCount,
                    one: "wstrzymany proces oczekujący na Twoją decyzję zostanie wznowiony",
                    few: "wstrzymane procesy oczekujące na Twoją decyzję zostaną wznowione",
                    many: "wstrzymanych procesów oczekujących na Twoją decyzję zostanie wznowionych"
                )
                message += "\n\nOstrzeżenie: \(heldCount) aktualnie \(heldPhrase) przy wyjściu."
            }
            if selfGuardEnabled {
                message += "\n\nSelf-Guard: wyjście wymaga potwierdzenia Touch ID lub hasła macOS. Strażnik root wstrzyma wznawianie do czasu ponownego otwarcia aplikacji lub kolejnego logowania."
            }
            return (title, message)
        }

        let title = "Quit ThieftBlock and Stop Protection?"
        var message = "Quitting ThieftBlock will disarm real-time secret monitoring across \(activeProtectedVaultCount) protected vaults (browsers, password managers, Keychain, and shell keys)."
        if !pendingHeldEvents.isEmpty {
            let count = pendingHeldEvents.count
            message += "\n\nWarning: \(count) currently frozen process\(count == 1 ? "" : "es") awaiting your verdict will be resumed on exit."
        }
        if selfGuardEnabled {
            message += "\n\nSelf-Guard: quitting requires Touch ID or your macOS password. The root watchdog will pause until you reopen ThieftBlock or log in again."
        }
        return (title, message)
    }

    // MARK: - Self-Guard Anti-Termination Lifecycle & Tamper Auditing

    private func configureSelfGuardCallbacksAndStartupState() {
        selfGuardManager.onTamperDetected = { [weak self] kind in
            Task { @MainActor [weak self] in
                self?.recordSelfGuardTamperEvent(kind)
            }
        }
        guard selfGuardEnabled else {
            selfGuardStatus = .disabled
            return
        }
        selfGuardManager.activateInProcessShields()
        syncSelfGuardPersistenceBaselineHash()

        guard allowBackgroundUpdateSchedule else {
            refreshSelfGuardStatus()
            return
        }

        selfGuardStatus = .transitioning
        Task.detached(priority: .utility) { [weak self, selfGuardManager] in
            var response = selfGuardManager.registerActiveInstance()
            for _ in 0..<10 where response == nil {
                try? await Task.sleep(nanoseconds: 300_000_000)
                response = selfGuardManager.registerActiveInstance()
            }
            let unexpected = response?.lastUnexpectedExit
            let unfrozenStops = response?.unfrozenStopAttempts ?? 0
            let status = selfGuardManager.queryDaemonStatus(selfGuardEnabled: true)
            if unexpected != nil {
                // Allow startup scans to finish without blocking the UI or ordinary launches.
                for _ in 0..<20 {
                    guard await self?.recoveryMonitoring == .unconfirmed else { break }
                    try? await Task.sleep(nanoseconds: 100_000_000)
                }
            }
            let recorded = await MainActor.run { [weak self] in
                guard let self, self.selfGuardEnabled else { return false }
                self.selfGuardStatus = status
                if let unexpected {
                    self.recordSelfGuardTamperEvent(
                        .unexpectedTerminationRecovery(
                            previousPID: unexpected.pid,
                            summary: unexpected.exitSummary,
                            restoredFromBackup: unexpected.restoredFromBackup
                        ),
                        exitObservedAt: unexpected.exitObservedAt
                    )
                }
                if unfrozenStops > 0 {
                    self.recordSelfGuardTamperEvent(.externalSigstopUnfrozen(count: unfrozenStops))
                }
                return unexpected != nil || unfrozenStops > 0
            }
            if recorded {
                _ = selfGuardManager.acknowledgeUnexpectedExit()
            }
        }
    }

    private var recoveryMonitoring: SelfGuardRecovery.Monitoring {
        .init(monitorSnapshot(), mode: globalMode)
    }

    private func syncSelfGuardPersistenceBaselineHash() {
        let plistPath = SelfGuardProtocol.daemonPlistPath
        if selfGuardEnabled, let hash = CodeSignatureInspector.sha256Hex(forFileAt: plistPath) {
            if persistenceBaselineHashes[plistPath] != hash {
                persistenceBaselineHashes[plistPath] = hash
                persistConfiguration()
            }
        } else if !selfGuardEnabled, persistenceBaselineHashes[plistPath] != nil {
            persistenceBaselineHashes.removeValue(forKey: plistPath)
            persistConfiguration()
        }
    }

    public func refreshSelfGuardStatus() {
        selfGuardStatusRefreshTask?.cancel()
        selfGuardStatusRefreshTask = nil
        guard selfGuardEnabled else {
            selfGuardStatus = .disabled
            return
        }
        let manager = selfGuardManager
        let lang = L10n.current
        selfGuardStatusRefreshTask = Task { @MainActor [weak self] in
            let polled = await manager.pollDaemonStatusAndTamperCountersAsync(selfGuardEnabled: true, lang: lang)
            guard !Task.isCancelled, let self, self.selfGuardEnabled else { return }
            if polled.unfrozenStopAttempts > 0 {
                self.recordSelfGuardTamperEvent(.externalSigstopUnfrozen(count: polled.unfrozenStopAttempts))
            }
            self.selfGuardStatus = polled.status
        }
    }

    public func approveSystemLogoutOrShutdown() {
        isSystemLogoutOrShutdownApproved = true
    }

    public func setSelfGuardEnabled(
        _ enabled: Bool,
        triggerEvent: NSEvent? = nil,
        requirePhysicalHID: Bool = true,
        appBundleURL: URL = Bundle.main.bundleURL,
        helperExecutableURL: URL? = nil
    ) async {
        guard enabled != selfGuardEnabled || (!enabled && selfGuardStatus != .disabled) else {
            return
        }
        lastSelfGuardError = nil

        if !enabled {
            if requirePhysicalHID {
                let hid = SelfGuardManager.verifyPhysicalUserEvent(triggerEvent)
                if !hid.authentic {
                    recordSelfGuardTamperEvent(
                        .syntheticUIInteraction(action: "Disable Self-Guard", senderPID: hid.syntheticSenderPID)
                    )
                    return
                }
            }
            let reason = L10n.tr(
                "Verify your identity to disable ThieftBlock Self-Guard protection.",
                "Potwierdź tożsamość, aby wyłączyć ochronę Self-Guard w ThieftBlock."
            )
            switch await selfGuardManager.authenticateDeviceOwner(reason: reason) {
            case .success:
                break
            case .failure(.userCancelled):
                return
            case .failure(let err):
                lastSelfGuardError = err
                return
            }

            selfGuardStatus = .transitioning
            let manager = selfGuardManager
            let uninstallResult = await Task.detached(priority: .userInitiated) {
                manager.uninstallPrivilegedDaemon(appBundleURL: appBundleURL, helperExecutableURL: helperExecutableURL)
            }.value

            switch uninstallResult {
            case .success:
                selfGuardManager.deactivateInProcessShields()
                selfGuardEnabled = false
                selfGuardStatus = .disabled
                confirmBeforeQuit = true
                syncSelfGuardPersistenceBaselineHash()
                persistConfiguration()
                refreshSecurityPosture()
            case .failure(.userCancelled):
                selfGuardStatus = await selfGuardManager.queryDaemonStatusAsync(selfGuardEnabled: selfGuardEnabled)
            case .failure(let err):
                lastSelfGuardError = err
                selfGuardStatus = await selfGuardManager.queryDaemonStatusAsync(selfGuardEnabled: selfGuardEnabled)
            }
            return
        }

        // Enabling Self-Guard
        selfGuardStatus = .transitioning
        let manager = selfGuardManager
        let uid = getuid()
        let installResult = await Task.detached(priority: .userInitiated) {
            manager.installPrivilegedDaemon(
                appBundleURL: appBundleURL,
                helperExecutableURL: helperExecutableURL,
                consoleUID: uid
            )
        }.value

        switch installResult {
        case .success:
            selfGuardEnabled = true
            confirmBeforeQuit = true
            selfGuardManager.activateInProcessShields()
            syncSelfGuardPersistenceBaselineHash()
            persistConfiguration()
            refreshSecurityPosture()

            let bundlePath = AutoUpdateManager.resolveUntranslocatedBundleURL(appBundleURL).standardizedFileURL.path
            let finalStatus = await Task.detached(priority: .userInitiated) { () -> SelfGuardDaemonStatus in
                await manager.registerAndCheckHealth(appBundlePath: bundlePath)
            }.value
            selfGuardStatus = finalStatus

        case .failure(.userCancelled):
            selfGuardStatus = selfGuardEnabled
                ? await selfGuardManager.queryDaemonStatusAsync(selfGuardEnabled: true)
                : .disabled
        case .failure(let err):
            lastSelfGuardError = err
            selfGuardStatus = selfGuardEnabled
                ? await selfGuardManager.queryDaemonStatusAsync(selfGuardEnabled: true)
                : .disabled
        }
    }

    public func repairSelfGuardDaemon(
        appBundleURL: URL = Bundle.main.bundleURL,
        helperExecutableURL: URL? = nil
    ) async {
        lastSelfGuardError = nil
        selfGuardStatus = .transitioning
        let manager = selfGuardManager
        let uid = getuid()
        let result = await Task.detached(priority: .userInitiated) {
            manager.installPrivilegedDaemon(
                appBundleURL: appBundleURL,
                helperExecutableURL: helperExecutableURL,
                consoleUID: uid
            )
        }.value

        switch result {
        case .success:
            selfGuardEnabled = true
            selfGuardManager.activateInProcessShields()
            syncSelfGuardPersistenceBaselineHash()
            persistConfiguration()
            refreshSecurityPosture()
            let bundlePath = AutoUpdateManager.resolveUntranslocatedBundleURL(appBundleURL).standardizedFileURL.path
            let status = await Task.detached(priority: .userInitiated) { () -> SelfGuardDaemonStatus in
                await manager.registerAndCheckHealth(appBundlePath: bundlePath)
            }.value
            selfGuardStatus = status
        case .failure(.userCancelled):
            selfGuardStatus = await selfGuardManager.queryDaemonStatusAsync(selfGuardEnabled: selfGuardEnabled)
        case .failure(let err):
            lastSelfGuardError = err
            selfGuardStatus = await selfGuardManager.queryDaemonStatusAsync(selfGuardEnabled: selfGuardEnabled)
        }
    }

    /// Executes the full Self-Guard Quit ceremony:
    /// 1) Verifies physical HID event provenance (blocking `AXPress` & `CGEventPost`),
    /// 2) Displays confirmation dialog explaining that the root watchdog will pause until reopen or next login,
    /// 3) Requires SIP-protected macOS Touch ID / password (`LocalAuthentication`),
    /// 4) Obtains an authenticated `prepare_quit` lease over `LOCAL_PEERTOKEN` from `thieftblock-guardd`,
    /// 5) Sets `isAuthorizedQuitApproved = true` and terminates cleanly.
    public func beginInteractiveQuitFlow(
        triggerEvent: NSEvent?,
        requirePhysicalHID: Bool = true,
        allowVerifiedMenuSession: Bool = false,
        closePopover: (() -> Void)? = nil,
        confirmationPrompt: (() -> Bool)? = nil,
        terminateHandler: (() -> Void)? = nil
    ) {
        if requirePhysicalHID {
            let hid = SelfGuardManager.verifyPhysicalUserEvent(
                triggerEvent,
                allowVerifiedMenuSession: allowVerifiedMenuSession
            )
            if !hid.authentic {
                recordSelfGuardTamperEvent(
                    .syntheticUIInteraction(action: "Quit ThieftBlock", senderPID: hid.syntheticSenderPID)
                )
                return
            }
        }

        closePopover?()
        let confirmed: Bool = {
            if let confirmationPrompt {
                return confirmationPrompt()
            }
            NSApp.activate(ignoringOtherApps: true)
            let details = quitConfirmationDetails()
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = details.title
            alert.informativeText = details.message
            alert.icon = NSApp.applicationIconImage
                ?? NSImage(systemSymbolName: "exclamationmark.shield.fill", accessibilityDescription: "Quit ThieftBlock")
            let keepButton = alert.addButton(withTitle: L10n.tr("Keep Protecting", "Kontynuuj ochronę"))
            keepButton.keyEquivalent = "\r"
            let quitButton = alert.addButton(withTitle: L10n.tr("Verify & Quit…", "Potwierdź i zakończ…"))
            quitButton.hasDestructiveAction = true
            return alert.runModal() == .alertSecondButtonReturn
        }()
        guard confirmed else { return }

        Task { @MainActor [weak self] in
            guard let self else { return }
            let authReason = L10n.tr(
                "Verify your identity to quit ThieftBlock and pause Self-Guard until next launch.",
                "Potwierdź tożsamość, aby zakończyć ThieftBlock i wstrzymać Self-Guard do kolejnego uruchomienia."
            )
            switch await self.selfGuardManager.authenticateDeviceOwner(reason: authReason) {
            case .success:
                _ = self.selfGuardManager.prepareAuthorizedQuit()
                self.isAuthorizedQuitApproved = true
                if let terminateHandler {
                    terminateHandler()
                } else {
                    NSApplication.shared.terminate(nil)
                }
            case .failure(.userCancelled):
                break
            case .failure(let err):
                self.lastSelfGuardError = err
            }
        }
    }

    // The sender PID is a hint. It can inform the message but never authorizes input.
    nonisolated static func blockedInputMessage(action: String, actor: ProcessInfoRecord, lang: ResolvedLanguage) -> String {
        let sig = actor.codeSignature
        if actor.executablePath == "/System/Library/CoreServices/RemoteManagement/ScreensharingAgent.bundle/Contents/MacOS/ScreensharingAgent",
           actor.ppid == 1, sig.isSigned, sig.isValid, sig.isApplePlatformBinary, !sig.isAdHoc,
           sig.bundleID == "com.apple.screensharing.agent", !actor.hasInjectionOrDebugAbuse,
           actor.supplyChainManager == nil {
            if action == "Approve access" {
                return L10n.tr("Self-Guard blocked approval over Screen Sharing. Approve directly on this Mac.",
                               "Self-Guard zablokował zgodę przez Udostępnianie ekranu. Zatwierdź dostęp bezpośrednio na Macu.", lang: lang)
            }
            let localizedAction: String
            switch action {
            case "Reduce protection": localizedAction = L10n.tr(action, "Zmniejsz ochronę", lang: lang)
            case "Remove vault": localizedAction = L10n.tr(action, "Usuń sejf", lang: lang)
            case "Remove block rule": localizedAction = L10n.tr(action, "Usuń regułę blokowania", lang: lang)
            case "Disable Self-Guard": localizedAction = L10n.tr(action, "Wyłącz Self-Guard", lang: lang)
            case "Quit ThieftBlock": localizedAction = L10n.tr(action, "Zakończ ThieftBlock", lang: lang)
            default: localizedAction = action
            }
            return L10n.tr(
                "Self-Guard blocked “\(localizedAction)”. The input appears to have come through macOS Screen Sharing. To continue, use the Mac’s local controls and authenticate.",
                "Self-Guard zablokował akcję „\(localizedAction)”. Prawdopodobnym źródłem jest funkcja Udostępnianie ekranu w macOS. Wykonaj tę czynność lokalnie na Macu i potwierdź swoją tożsamość.",
                lang: lang)
        }
        if action == "Approve access" {
            return L10n.tr("Self-Guard couldn’t verify local input. Approve using this Mac’s keyboard or mouse.",
                           "Self-Guard nie potwierdził lokalnego działania. Użyj klawiatury lub myszy tego Maca.", lang: lang)
        }
        return L10n.tr(
            "Self-Guard blocked non-hardware Accessibility or synthetic input attempting '\(action)'.",
            "Self-Guard zablokował próbę wykonania akcji '\(action)' przez API Dostępności lub sztuczne zdarzenie wejścia.",
            lang: lang)
    }

    public func recordSelfGuardTamperEvent(_ kind: SelfGuardTamperKind, exitObservedAt: Date? = nil) {
        let appPath = Bundle.main.bundleURL.path
        let actor: ProcessInfoRecord
        let operation: String
        let verdict: AccessVerdict
        let intervention: InterventionOutcome
        let reason: String
        var recovery: SelfGuardRecovery?

        switch kind {
        case .posixSignal(let sigName):
            actor = ProcessInfoRecord(
                pid: 0,
                executablePath: "",
                processName: "External signal sender"
            )
            operation = "signals (\(sigName))"
            verdict = .stopped
            intervention = .terminationBlocked
            reason = "Self-Guard intercepted and ignored external termination signal \(sigName)."

        case .externalAppleEventQuit(let senderPID):
            if let pid = senderPID, pid > 0, let inspected = ProcessInspector.shared.inspectProcess(pid: pid) {
                actor = inspected
            } else {
                actor = ProcessInfoRecord(
                    pid: senderPID ?? 0,
                    executablePath: "",
                    processName: "AppleEvent caller"
                )
            }
            operation = "quit AppleEvent"
            verdict = .stopped
            intervention = .terminationBlocked
            reason = "\(actor.displayChain) attempted to terminate ThieftBlock via AppleEvent (kAEQuitApplication) — blocked by Self-Guard."

        case .syntheticUIInteraction(let action, let senderPID):
            if let pid = senderPID, pid > 0, let inspected = ProcessInspector.shared.inspectProcess(pid: pid) {
                actor = inspected
            } else {
                actor = ProcessInfoRecord(
                    pid: senderPID ?? 0,
                    executablePath: "",
                    processName: "Synthetic UI / Accessibility client"
                )
            }
            operation = "synthetic UI (\(action))"
            verdict = .stopped
            intervention = .terminationBlocked
            reason = Self.blockedInputMessage(action: action, actor: actor, lang: .english)

        case .unexpectedTerminationRecovery(let previousPID, _, let restoredFromBackup):
            actor = ProcessInfoRecord(
                pid: 0,
                executablePath: "",
                processName: "Unknown cause"
            )
            operation = restoredFromBackup ? "restarted using verified backup" : "restarted after unexpected exit"
            verdict = .alertOnly
            intervention = .alertOnly
            let report = SelfGuardRecovery(
                previousPID: previousPID, restoredFromBackup: restoredFromBackup,
                exitObservedAt: exitObservedAt, checkedAt: Date(), monitoring: recoveryMonitoring
            )
            recovery = report
            reason = report.description(.english)

        case .externalSigstopUnfrozen(let count):
            actor = ProcessInfoRecord(
                pid: 0,
                executablePath: "",
                processName: "External SIGSTOP sender"
            )
            operation = "unfrozen via SIGCONT"
            verdict = .stopped
            intervention = .terminationBlocked
            reason = "Self-Guard root daemon detected \(count) external SIGSTOP suspension attempt(s) against ThieftBlock and immediately resumed protection via SIGCONT."
        }

        var event = AccessEvent(
            actor: actor,
            vaultID: "pm.thieftblock",
            vaultName: "ThieftBlock",
            vaultCategory: .passwordManager,
            touchedPath: appPath,
            operation: operation,
            verdict: verdict,
            threatKind: .hijackedOrTamperedApp,
            reason: reason,
            detectionLayer: "Self-Guard",
            isProcessCurrentlyHeld: false,
            intervention: intervention
        )
        event.selfGuardRecovery = recovery
        ingestDetectedEvent(event)
    }

    // MARK: - Secure Periodic Auto-Update (`https://saturn.onefellow.com/d/thieftblock-latest.json`)

    public var updateManifestFeedURLString: String {
        autoUpdateManager.manifestURL.absoluteString
    }

    public var hasStagedVerifiedUpdate: Bool {
        guard let url = stagedUpdateAppURL, stagedUpdateManifest != nil else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }

    public func revealStagedUpdateInFinder() {
        guard let url = stagedUpdateAppURL, FileManager.default.fileExists(atPath: url.path) else { return }
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    public func openAppManagementPrivacySettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles") {
            NSWorkspace.shared.open(url)
        }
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
            if !autoUpdateEnabled && !hasStagedVerifiedUpdate {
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

    /// Checks the pinned HTTPS manifest, downloads & verifies any newer signed release into `0700` staging,
    /// and transitions to `.readyToInstall` — NEVER quitting or installing without explicit user action.
    public func checkForUpdates(
        userInitiated: Bool = false,
        currentVersionOverride: String? = nil,
        currentBuildOverride: Int? = nil
    ) {
        guard !isUpdateCheckInFlight else { return }
        isUpdateCheckInFlight = true
        lastAutoUpdateError = nil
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
                    self.stagedUpdateManifest = nil
                    self.stagedUpdateAppURL = nil
                    self.autoUpdateStatus = .upToDate(checkedAt: Date())
                    return
                }

                // Reuse already-staged verified bundle if identical version/build was already downloaded
                if let existingManifest = self.stagedUpdateManifest,
                   let existingURL = self.stagedUpdateAppURL,
                   existingManifest.version == manifest.version,
                   existingManifest.buildNumber == manifest.buildNumber,
                   existingManifest.sha256 == manifest.sha256,
                   FileManager.default.fileExists(atPath: existingURL.path) {
                    self.autoUpdateStatus = .readyToInstall(
                        version: manifest.version,
                        stagedAppPath: existingURL.path
                    )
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
                self.lastAutoUpdateError = nil
                // Always wait for explicit user confirmation ("Install & Restart") before replacing & quitting
                self.autoUpdateStatus = .readyToInstall(
                    version: manifest.version,
                    stagedAppPath: stagedAppURL.path
                )
            } catch {
                let typedErr = error as? AutoUpdateError
                self.lastAutoUpdateError = typedErr
                let msg = typedErr?.localizedMessage(lang: L10n.current) ?? error.localizedDescription
                self.autoUpdateStatus = .error(message: msg)
            }
        }
    }

    public func installStagedUpdateNow(
        targetAppURLOverride: URL? = nil,
        relaunchHandler: (@Sendable (URL) async throws -> Void)? = nil,
        terminationHandler: (@MainActor () -> Void)? = nil
    ) {
        if case .installing = autoUpdateStatus {
            return
        }
        guard let stagedAppURL = stagedUpdateAppURL,
              let manifest = stagedUpdateManifest,
              FileManager.default.fileExists(atPath: stagedAppURL.path) else {
            checkForUpdates(userInitiated: true)
            return
        }

        // If a suspicious process is currently frozen via SIGSTOP, ask explicit confirmation before restarting
        if !pendingHeldEvents.isEmpty,
           !AppRuntime.isXCTestHost {
            NSApp.activate(ignoringOtherApps: true)
            let lang = L10n.current
            let count = pendingHeldEvents.count
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = L10n.tr(
                "Install Update v\(manifest.version) and Restart ThieftBlock?",
                "Zainstalować aktualizację v\(manifest.version) i uruchomić ponownie ThieftBlock?",
                lang: lang
            )
            alert.informativeText = L10n.tr(
                "\(count) frozen process\(count == 1 ? "" : "es") awaiting your verdict will be resumed during restart.",
                "Podczas restartu wznowione zostaną wstrzymane procesy oczekujące na Twoją decyzję (\(count)).",
                lang: lang
            )
            alert.addButton(withTitle: L10n.tr("Install & Restart", "Zainstaluj i uruchom ponownie", lang: lang))
            alert.addButton(withTitle: L10n.tr("Cancel", "Anuluj", lang: lang))
            if alert.runModal() != .alertFirstButtonReturn {
                return
            }
        }

        self.lastAutoUpdateError = nil
        self.autoUpdateStatus = .installing(version: manifest.version)

        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.performVerifiedInstall(
                stagedAppURL: stagedAppURL,
                manifest: manifest,
                targetAppURL: targetAppURLOverride ?? Bundle.main.bundleURL,
                relaunchHandler: relaunchHandler,
                terminationHandler: terminationHandler
            )
        }
    }

    private func performVerifiedInstall(
        stagedAppURL: URL,
        manifest: UpdateManifest,
        targetAppURL: URL,
        relaunchHandler: (@Sendable (URL) async throws -> Void)? = nil,
        terminationHandler: (@MainActor () -> Void)? = nil
    ) async {
        let wasMonitoringBeforeInstall = (globalMode != .disabled)
        self.lastAutoUpdateError = nil
        self.autoUpdateStatus = .installing(version: manifest.version)

        do {
            try await autoUpdateManager.installVerifiedStagedAppAndRelaunch(
                stagedAppURL: stagedAppURL,
                manifest: manifest,
                targetAppURL: targetAppURL,
                prepareForRelaunch: { [weak self] in
                    guard let self else { return }
                    if self.selfGuardEnabled {
                        _ = self.selfGuardManager.prepareVerifiedUpdate()
                    }
                    self.isRestartingForVerifiedUpdate = true
                    self.stopMonitoring()
                    // The replacement can open the archive before this process terminates.
                    self.flushActivityHistory()
                },
                relaunchHandler: relaunchHandler,
                triggerCleanTermination: { [weak self] in
                    guard let self else { return }
                    self.isRestartingForVerifiedUpdate = true
                    self.stopMonitoring()
                    if let terminationHandler {
                        terminationHandler()
                    } else {
                        NSApplication.shared.terminate(nil)
                    }
                }
            )
        } catch {
            self.isRestartingForVerifiedUpdate = false
            if self.selfGuardEnabled {
                _ = self.selfGuardManager.registerActiveInstance()
            }
            self.scheduleActivityHistorySave()
            if self.allowBackgroundUpdateSchedule {
                if wasMonitoringBeforeInstall { self.startMonitoring() }
                self.configurePeriodicAutoUpdateTimer()
                self.configureLogRetentionMaintenance()
            }
            let typedErr = error as? AutoUpdateError
            self.lastAutoUpdateError = typedErr
            let msg = typedErr?.localizedMessage(lang: L10n.current) ?? error.localizedDescription
            self.autoUpdateStatus = .error(message: msg)
        }
    }

    // MARK: - Persistence Helpers

    private func syncCanaryState() {
        isCanaryDeployed = CredentialHardener.isManagedCanary(homeDirectory: homeDirectory)
        if isCanaryDeployed && !vaults.contains(where: { $0.id == "canary.honeypot" }) {
            vaults.append(CredentialHardener.makeCanaryVault(homeDirectory: homeDirectory))
        }
    }

    private func syncSnapshot() {
        let prior = snapshotBox.read()
        snapshotBox.write(
            PolicySnapshot(
                vaults: vaults,
                rules: trustRules,
                globalMode: globalMode,
                homeDirectory: homeDirectory,
                transferDestinations: transferDestinationSnapshot,
                reusingPrefixesFrom: prior
            )
        )
    }

    private var configFileURL: URL {
        storageDirectory.appendingPathComponent("Config/config.json")
    }

    var legacySettingsURL: URL { storageDirectory.appendingPathComponent("config.json") }

    func refreshLegacySettingsWarning() {
        let exists = SecureFileIO.pathEntryExistsNoFollow(legacySettingsURL.path)
        if exists != hasUnsignedLegacySettings { hasUnsignedLegacySettings = exists }
    }

    // Rename only the old directory entry. Never decode, sign or apply legacy bytes.
    func archiveLegacySettings() throws -> URL? {
        guard configurationError == nil, configurationKey != nil, hasUnsignedLegacySettings else {
            throw CocoaError(.fileWriteNoPermission)
        }
        let path = storageDirectory.path
        let physicalPath = path.hasPrefix("/var/") || path.hasPrefix("/tmp/") ? "/private" + path : path
        let directory = open(physicalPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY)
        guard directory >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { close(directory) }
        var info = stat()
        guard fstat(directory, &info) == 0, info.st_uid == getuid() else {
            throw CocoaError(.fileWriteNoPermission)
        }
        let name = legacySettingsURL.lastPathComponent
        if fstatat(directory, name, &info, AT_SYMLINK_NOFOLLOW) != 0 {
            guard errno == ENOENT else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            hasUnsignedLegacySettings = false
            return nil
        }
        guard info.st_mode & S_IFMT == S_IFREG, info.st_uid == getuid() else {
            throw CocoaError(.fileWriteNoPermission)
        }
        let backup = "config.unsigned-\(UUID().uuidString).json"
        guard renameatx_np(directory, name, directory, backup, UInt32(RENAME_EXCL)) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        refreshLegacySettingsWarning()
        return storageDirectory.appendingPathComponent(backup)
    }

    private struct SignedConfiguration: Codable {
        let payload: Data
        let mac: Data
    }

    #if DEBUG
    private static var temporaryTestKeys: [String: SymmetricKey] = [:]
    #endif

    private func loadKey() throws -> (key: SymmetricKey, created: Bool) {
        #if DEBUG
        if AppRuntime.isXCTestHost,
           storageDirectory.path.hasPrefix(FileManager.default.temporaryDirectory.path + "/") {
            if let key = Self.temporaryTestKeys[storageDirectory.path] { return (key, false) }
            let key = SymmetricKey(size: .bits256)
            Self.temporaryTestKeys[storageDirectory.path] = key
            return (key, true)
        }
        #endif
        let identity: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "pro.thieftblock.macos.config-hmac",
            kSecAttrAccount as String: storageDirectory.path
        ]
        var query = identity
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess {
            guard let data = result as? Data, data.count == 32 else { throw CocoaError(.fileReadCorruptFile) }
            return (SymmetricKey(data: data), false)
        }
        guard status == errSecItemNotFound else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        guard !SecureFileIO.pathEntryExistsNoFollow(configFileURL.path) else { throw CocoaError(.fileReadNoPermission) }
        let key = SymmetricKey(size: .bits256)
        var item = identity
        item[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let added = SecItemAdd(item as CFDictionary, nil)
        guard added == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(added)) }
        return (key, true)
    }

    private func persistConfiguration() {
        guard let key = configurationKey else { return }
        let payload = PersistedConfig(
            globalMode: globalMode,
            vaults: vaults,
            trustRules: trustRules.filter {
                !$0.isExpired()
                    && $0.allowedPID == nil
                    && $0.keychainLookup == nil
                    && $0.workspaceScope?.isSessionBound != true
            },
            mutedAlerts: mutedAlerts.isEmpty ? nil : mutedAlerts,
            persistenceBaselineHashes: persistenceBaselineHashes,
            baselineInitialized: baselineInitialized,
            confirmBeforeQuit: confirmBeforeQuit,
            selfGuardEnabled: selfGuardEnabled ? true : nil,
            autoUpdateEnabled: autoUpdateEnabled,
            appLanguage: appLanguage,
            activityLogRetention: activityLogRetention,
            unattendedHoldTimeout: unattendedHoldTimeout == .indefinite ? nil : unattendedHoldTimeout,
            approvedTransferDrives: approvedTransferDrives.isEmpty ? nil : approvedTransferDrives,
            learningSession: (learningSession.phase == .inactive && learningSession.candidates.isEmpty) ? nil : learningSession
        )
        do {
            let data = try JSONEncoder().encode(payload)
            let signed = SignedConfiguration(payload: data, mac: Data(HMAC<SHA256>.authenticationCode(for: data, using: key)))
            try SecureFileIO.writeOwnedRegularFileAtomically(
                data: try JSONEncoder().encode(signed),
                to: configFileURL,
                mode: 0o600,
                enforceSecureParentMode: 0o700
            )
            configurationError = nil
        } catch {
            reportConfigurationError(L10n.tr("Cannot save configuration: ", "Nie można zapisać konfiguracji: ") + error.localizedDescription)
        }
    }

    private func loadConfigurationIfPresent(enableInitialLearningOnFreshInstall: Bool = false) {
        do {
            let directory = configFileURL.deletingLastPathComponent()
            let storageFD = try SecureFileIO.openVerifiedOwnedDirectory(
                at: storageDirectory,
                createIfMissing: true,
                enforceMode: nil
            )
            close(storageFD)
            let configDirFD = try SecureFileIO.openVerifiedOwnedDirectory(
                at: directory,
                createIfMissing: true,
                enforceMode: 0o700
            )
            close(configDirFD)

            let (key, created) = try loadKey()
            // A new key proves nothing about pre-existing settings. Leave the old file
            // untouched for manual review and sign only the built-in defaults on first use.
            refreshLegacySettingsWarning()
            if created {
                configurationKey = key
                if enableInitialLearningOnFreshInstall && !hasUnsignedLegacySettings {
                    let now = Date()
                    learningSession = LearningSessionState(
                        phase: .active,
                        duration: .twentyFourHours,
                        startedAt: now,
                        endsAt: now.addingTimeInterval(LearningDuration.twentyFourHours.seconds),
                        postLearningMode: .armedHold,
                        candidates: []
                    )
                    globalMode = .watchOnly
                }
                persistConfiguration()
            } else {
                guard let rawData = try SecureFileIO.readOwnedRegularFile(
                    at: configFileURL,
                    maxBytes: 16 * 1024 * 1024,
                    requireCurrentUID: true,
                    tightenModeTo0600: true
                ) else {
                    throw CocoaError(.fileReadNoSuchFile)
                }
                let signed = try JSONDecoder().decode(SignedConfiguration.self, from: rawData)
                guard HMAC<SHA256>.isValidAuthenticationCode(signed.mac, authenticating: signed.payload, using: key) else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                try applyConfiguration(signed.payload)
                configurationKey = key
            }
        } catch {
            reportConfigurationError(L10n.tr("Configuration error: ", "Błąd konfiguracji: ") + error.localizedDescription)
        }
    }

    private func reportConfigurationError(_ message: String) {
        configurationError = message
        NSLog("%@", message)
    }

    private func applyConfiguration(_ data: Data) throws {
        let decoded = try JSONDecoder().decode(PersistedConfig.self, from: data)
        self.globalMode = decoded.globalMode
        // Merge catalog defaults with persisted modes/custom vaults so newly added built-in vaults are always present
        var merged = vaults
        for idx in merged.indices {
            if let saved = decoded.vaults.first(where: { $0.id == merged[idx].id }) {
                merged[idx].mode = saved.mode
            }
        }
        for custom in decoded.vaults where custom.category == .custom || custom.category == .canaryTrap || custom.category == .agentWorkspace {
            if !merged.contains(where: { $0.id == custom.id }) {
                merged.append(custom)
            }
        }
        self.vaults = merged
        self.trustRules = decoded.trustRules.filter { !$0.isExpired() }
        self.mutedAlerts = decoded.mutedAlerts ?? []
        self.persistenceBaselineHashes = decoded.persistenceBaselineHashes
        self.baselineInitialized = decoded.baselineInitialized ?? !decoded.persistenceBaselineHashes.isEmpty
        self.confirmBeforeQuit = decoded.confirmBeforeQuit ?? true
        self.selfGuardEnabled = decoded.selfGuardEnabled ?? false
        if self.selfGuardEnabled {
            self.confirmBeforeQuit = true
        }
        self.autoUpdateEnabled = decoded.autoUpdateEnabled ?? true
        self.appLanguage = decoded.appLanguage ?? .system
        self.activityLogRetention = decoded.activityLogRetention ?? .threeDays
        self.unattendedHoldTimeout = decoded.unattendedHoldTimeout ?? .indefinite
        self.approvedTransferDrives = decoded.approvedTransferDrives ?? []
        self.learningSession = decoded.learningSession ?? LearningSessionState()
    }

    // MARK: - Learning Mode Lifecycle & Candidate Promotion (`v1.8.0`)

    private func scheduleLearningCandidateSave() {
        guard learningCandidateSaveTask == nil else { return }
        learningCandidateSaveTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            guard let self, !Task.isCancelled else { return }
            self.learningCandidateSaveTask = nil
            self.persistConfiguration()
        }
    }

    private func configureLearningExpirationTimer() {
        learningTimer?.cancel()
        learningTimer = nil
        guard learningSession.phase == .active, let endsAt = learningSession.endsAt else {
            return
        }
        let remaining = endsAt.timeIntervalSinceNow
        if remaining <= 0 {
            completeActiveLearningWindow(now: Date(), notifyUI: false)
            return
        }
        let timer = DispatchSource.makeTimerSource(queue: .main)
        let delayMs = max(50, Int((remaining * 1000.0).rounded(.up)))
        timer.schedule(deadline: .now() + .milliseconds(delayMs), leeway: .milliseconds(250))
        timer.setEventHandler { [weak self] in
            self?.reconcileLearningSession(now: Date(), notifyUI: true)
        }
        learningTimer = timer
        timer.resume()
    }

    public func reconcileLearningSession(now: Date = Date(), notifyUI: Bool = true) {
        guard learningSession.phase == .active,
              let endsAt = learningSession.endsAt,
              now >= endsAt else {
            return
        }
        completeActiveLearningWindow(now: now, notifyUI: notifyUI)
    }

    private func completeActiveLearningWindow(now: Date = Date(), notifyUI: Bool) {
        learningTimer?.cancel()
        learningTimer = nil
        learningCandidateSaveTask?.cancel()
        learningCandidateSaveTask = nil

        let restoreMode: VaultProtectionMode = (learningSession.postLearningMode == .strictStop)
            ? .strictStop
            : .armedHold
        learningSession.phase = .pendingReview
        learningSession.endsAt = min(learningSession.endsAt ?? now, now)
        globalMode = restoreMode
        reconcilePendingHoldsWithActivePolicy()
        if autoStartMonitoringEnabled {
            startMonitoring()
        }
        persistConfiguration()
        if notifyUI {
            onLearningReviewReady?()
        }
    }

    private func recordLearningObservation(_ event: AccessEvent) {
        guard learningSession.phase == .active else { return }
        let targetVault = vaults.first(where: { $0.id == event.vaultID })
        guard let classified = LearningCandidateEvaluator.classify(
            event: event,
            vault: targetVault,
            existingRules: trustRules,
            homeDirectory: homeDirectory,
            now: event.timestamp
        ) else {
            return
        }

        if let idx = learningSession.candidates.firstIndex(where: { $0.id == classified.id }) {
            learningSession.candidates[idx].observationCount += 1
            if event.timestamp >= learningSession.candidates[idx].lastObservedAt {
                learningSession.candidates[idx].lastObservedAt = event.timestamp
                learningSession.candidates[idx].sampleTouchedPath = classified.sampleTouchedPath
                if let preview = classified.sampleCommandPreview {
                    learningSession.candidates[idx].sampleCommandPreview = preview
                }
            }
            scheduleLearningCandidateSave()
            return
        }

        // Prevent unbounded growth and defend against excluded-noise eviction of eligible candidates (`CWE-400`)
        if learningSession.candidates.count >= LearningSessionState.maxStoredCandidates {
            if let excludedIdx = learningSession.candidates.enumerated()
                .filter({ !$0.element.isEligible })
                .min(by: { lhs, rhs in
                    if lhs.element.observationCount != rhs.element.observationCount {
                        return lhs.element.observationCount < rhs.element.observationCount
                    }
                    return lhs.element.lastObservedAt < rhs.element.lastObservedAt
                })?.offset {
                learningSession.candidates.remove(at: excludedIdx)
            } else if !classified.isEligible {
                return
            } else if let oldestIdx = learningSession.candidates.enumerated()
                .min(by: { $0.element.lastObservedAt < $1.element.lastObservedAt })?.offset {
                learningSession.candidates.remove(at: oldestIdx)
            }
        }

        learningSession.candidates.append(classified)
        scheduleLearningCandidateSave()
    }

    public func requestStartLearningMode(
        duration: LearningDuration = .twentyFourHours,
        resetExistingRules: Bool = false,
        keepDenyRules: Bool = true,
        now: Date = Date(),
        triggerEvent: NSEvent? = nil,
        onCompletion: (@MainActor (Bool) -> Void)? = nil
    ) {
        let executeStart: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            coordinator.learningTimer?.cancel()
            coordinator.learningTimer = nil
            coordinator.learningCandidateSaveTask?.cancel()
            coordinator.learningCandidateSaveTask = nil
            coordinator.lastLearningPromotionNotice = nil

            if resetExistingRules {
                if keepDenyRules {
                    coordinator.trustRules.removeAll { $0.action == .allow }
                } else {
                    coordinator.trustRules.removeAll()
                }
            }

            let targetPostMode: VaultProtectionMode = (coordinator.globalMode == .strictStop)
                ? .strictStop
                : .armedHold
            coordinator.learningSession = LearningSessionState(
                phase: .active,
                duration: duration,
                startedAt: now,
                endsAt: now.addingTimeInterval(duration.seconds),
                postLearningMode: targetPostMode,
                candidates: []
            )
            coordinator.globalMode = .watchOnly
            coordinator.reconcilePendingHoldsWithActivePolicy()
            if coordinator.autoStartMonitoringEnabled {
                coordinator.startMonitoring()
            }
            coordinator.configureLearningExpirationTimer()
            coordinator.persistConfiguration()
            onCompletion?(true)
        }

        if selfGuardEnabled {
            let lang = L10n.current
            let actionTitle = resetExistingRules ? "Reset rules & start Learning Mode" : "Start Learning Mode"
            let reason = resetExistingRules
                ? L10n.tr(
                    "Reset custom trust rules and switch ThieftBlock into Learning Mode (\(duration.localizedShortLabel(lang: .english))).",
                    "Wyczyść reguły użytkownika i przełącz ThieftBlock w Tryb nauki (\(duration.localizedShortLabel(lang: .polish))).",
                    lang: lang
                )
                : L10n.tr(
                    "Switch ThieftBlock into Learning Mode (\(duration.localizedShortLabel(lang: .english))).",
                    "Przełącz ThieftBlock w Tryb nauki (\(duration.localizedShortLabel(lang: .polish))).",
                    lang: lang
                )
            performGuardedAction(
                actionTitle,
                triggerEvent: triggerEvent,
                reason: reason,
                requireOwner: true,
                onRejected: { onCompletion?(false) },
                perform: executeStart
            )
            return
        }

        executeStart(self)
    }

    public func endLearningModeAndReview(now: Date = Date()) {
        guard learningSession.phase == .active else { return }
        lastLearningPromotionNotice = nil
        completeActiveLearningWindow(now: now, notifyUI: false)
    }

    public func cancelLearningMode() {
        learningTimer?.cancel()
        learningTimer = nil
        learningCandidateSaveTask?.cancel()
        learningCandidateSaveTask = nil
        lastLearningPromotionNotice = nil

        let shouldRestoreMode = (learningSession.phase == .active)
        let restoreMode: VaultProtectionMode = (learningSession.postLearningMode == .strictStop)
            ? .strictStop
            : .armedHold
        learningSession = LearningSessionState()
        if shouldRestoreMode {
            globalMode = restoreMode
            reconcilePendingHoldsWithActivePolicy()
            if autoStartMonitoringEnabled {
                startMonitoring()
            }
        }
        persistConfiguration()
    }

    public func dismissLearningReview() {
        guard learningSession.phase == .pendingReview else { return }
        learningCandidateSaveTask?.cancel()
        learningCandidateSaveTask = nil
        lastLearningPromotionNotice = nil
        learningSession = LearningSessionState()
        persistConfiguration()
    }

    public func removeLearningCandidate(id: String) {
        guard let idx = learningSession.candidates.firstIndex(where: { $0.id == id }) else { return }
        learningSession.candidates.remove(at: idx)
        persistConfiguration()
    }

    public func applySelectedLearnedRules(
        candidateIDs: Set<String>,
        finishReview: Bool = true,
        now: Date = Date(),
        triggerEvent: NSEvent? = nil,
        executableInspector: @escaping (String) -> CodeSignatureSummary = { path in
            CodeSignatureInspector.shared.inspect(executableOrBundlePath: path)
        },
        scriptHashReader: @escaping (String) -> String? = { path in
            CodeSignatureInspector.sha256Hex(forFileAt: path)
        },
        onCompletion: (@MainActor (LearningPromotionOutcome?) -> Void)? = nil
    ) {
        let selected = learningSession.eligibleCandidates.filter { candidateIDs.contains($0.id) }
        guard !selected.isEmpty else {
            onCompletion?(LearningPromotionOutcome(createdRulesCount: 0, skippedTamperedOrMissingNames: []))
            return
        }

        let executePromotion: @MainActor (ProtectionCoordinator) -> Void = { coordinator in
            coordinator.learningCandidateSaveTask?.cancel()
            coordinator.learningCandidateSaveTask = nil

            let liveSelected = coordinator.learningSession.eligibleCandidates.filter { candidateIDs.contains($0.id) }
            var createdCount = 0
            var promotedIDs = Set<String>()
            var skippedNames: [String] = []

            for candidate in liveSelected {
                guard let targetVault = coordinator.vaults.first(where: { $0.id == candidate.vaultID }),
                      let builtRule = LearningCandidateEvaluator.verifyAndBuildPermanentRule(
                          for: candidate,
                          targetVault: targetVault,
                          homeDirectory: coordinator.homeDirectory,
                          now: now,
                          executableInspector: executableInspector,
                          scriptHashReader: scriptHashReader
                      ) else {
                    skippedNames.append(candidate.displaySubject)
                    continue
                }

                coordinator.trustRules.removeAll { existing in
                    existing.action == .allow
                        && existing.allowedPID == nil
                        && existing.keychainLookup == nil
                        && existing.workspaceScope == nil
                        && existing.executablePath == builtRule.executablePath
                        && existing.pinnedScriptPath == builtRule.pinnedScriptPath
                        && existing.vaultID == builtRule.vaultID
                }
                coordinator.trustRules.insert(builtRule, at: 0)
                promotedIDs.insert(candidate.id)
                createdCount += 1
            }

            if !promotedIDs.isEmpty {
                coordinator.learningSession.candidates.removeAll { promotedIDs.contains($0.id) }
                coordinator.reconcilePendingHoldsWithActivePolicy()
            }

            let lang = L10n.current
            if !skippedNames.isEmpty {
                let joined = skippedNames.prefix(3).joined(separator: ", ")
                coordinator.lastLearningPromotionNotice = L10n.tr(
                    "Added \(createdCount) rule(s). Skipped \(skippedNames.count) item(s) whose on-disk signature or script hash changed: \(joined).",
                    "Dodano reguł: \(createdCount). Pominięto pozycje (\(skippedNames.count)), których podpis lub skrót skryptu zmienił się na dysku: \(joined).",
                    lang: lang
                )
            } else {
                coordinator.lastLearningPromotionNotice = L10n.tr(
                    "Saved \(createdCount) permanent vault-scoped trust rule(s).",
                    "Zapisano stałe reguły zaufania ograniczone do sejfów: \(createdCount).",
                    lang: lang
                )
            }

            if finishReview && skippedNames.isEmpty {
                if coordinator.learningSession.phase == .active {
                    coordinator.learningTimer?.cancel()
                    coordinator.learningTimer = nil
                    let restoreMode: VaultProtectionMode = (coordinator.learningSession.postLearningMode == .strictStop)
                        ? .strictStop
                        : .armedHold
                    coordinator.globalMode = restoreMode
                    coordinator.reconcilePendingHoldsWithActivePolicy()
                    if coordinator.autoStartMonitoringEnabled {
                        coordinator.startMonitoring()
                    }
                }
                coordinator.learningSession = LearningSessionState()
            }

            coordinator.persistConfiguration()
            onCompletion?(LearningPromotionOutcome(
                createdRulesCount: createdCount,
                skippedTamperedOrMissingNames: skippedNames
            ))
        }

        if selfGuardEnabled {
            let lang = L10n.current
            let reason = L10n.tr(
                "Approve \(selected.count) permanent vault-scoped trust rule(s) from Learning Mode.",
                "Zatwierdź stałe reguły zaufania z Trybu nauki (\(selected.count)).",
                lang: lang
            )
            performGuardedAction(
                "Approve learned rules",
                triggerEvent: triggerEvent,
                reason: reason,
                requireOwner: true,
                onRejected: { onCompletion?(nil) },
                perform: executePromotion
            )
            return
        }

        executePromotion(self)
    }
}
