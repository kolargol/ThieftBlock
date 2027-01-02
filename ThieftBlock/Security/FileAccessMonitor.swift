import CoreServices
import Darwin
import Foundation
import OSLog

enum MonitorHealth: Sendable {
    case paused, unknown, running, degraded
}

struct MonitorSnapshot: Sendable {
    var enabled = false
    var processes: MonitorHealth = .paused
    var lastScan: Date?
    var lastScanInstant: ContinuousClock.Instant?
    var watcherCount = 0
    var unavailableWatchers = 0
    var scanFailed = false
    var powerSaveThrottled = false

    func scannerHealth(at now: ContinuousClock.Instant = .now) -> MonitorHealth {
        guard enabled else { return .paused }
        guard !scanFailed, unavailableWatchers == 0 else { return .degraded }
        guard let lastScanInstant else { return .unknown }
        // Allow for timer leeway and scheduling jitter across several scan periods (including screen-sleep throttling).
        let maxHealthyGap: Duration = powerSaveThrottled ? .seconds(12) : .seconds(4)
        return lastScanInstant.duration(to: now) <= maxHealthyGap ? .running : .degraded
    }
}

/// User-space monitoring combines fork/exec notifications, APFS access-time hints and periodic `libproc` scans.
/// VNode changes schedule additional scans; `EVFILT_VNODE` does not report reads.
public final class FileAccessMonitor: @unchecked Sendable {
    public typealias DetectionCallback = @Sendable (
        _ actor: ProcessInfoRecord,
        _ touchedPath: String,
        _ operation: String,
        _ layer: String,
        _ isPreAuthorizedKernelCall: Bool,
        _ payloadMatch: PayloadTargetMatch?,
        _ initialScan: Bool,
        _ writableTransferPaths: [String]
    ) -> Bool

    private static let logger = Logger(subsystem: "pro.thieftblock.macos", category: "kernel-authorization")

    private let processInspector: ProcessInspector
    private let esBridge: EndpointSecurityBridge
    private let lifecycleMonitor: ProcessLifecycleMonitor
    private let monitorQueue = DispatchQueue(label: "pro.thieftblock.monitor", qos: .userInitiated)

    private struct CachedPIDState {
        var startSec: UInt64
        var startUsec: UInt64
        var unixSyscalls: UInt32?
        var imageToken: String
        var openVaultKeys: Set<String>
        var writableDestinations: Set<String>
        var cliChecked: Bool
    }

    static let structuralVNodeScanEvents: DispatchSource.FileSystemEvent = [.rename, .delete, .link, .revoke]
    private static let fallbackSSHAgentSweepMask: UInt64 = 511

    static func shouldScheduleImmediateVNodeScan(for events: DispatchSource.FileSystemEvent) -> Bool {
        !events.isDisjoint(with: structuralVNodeScanEvents)
    }

    private static let extensionlessChromiumDBs: Set<String> = [
        "Cookies", "Login Data", "Web Data", "DIPS", "Trust Tokens",
        "QuotaManager", "History", "Favicons", "Shortcuts"
    ]

    static let maxVNodeWatchers: Int = configureDescriptorBudget()

    /// Safely raises the process `RLIMIT_NOFILE` soft descriptor limit (default 256 under `launchd`) up to `4096`
    /// (bounded by `rlim_max`) and computes a safe `EVFILT_VNODE` watcher budget (`96...512`) so expanding the catalog
    /// and custom vaults does not exhaust file descriptors or force degraded monitoring.
    static func configureDescriptorBudget(targetSoftLimit: rlim_t = 4096) -> Int {
        var rl = rlimit()
        guard getrlimit(RLIMIT_NOFILE, &rl) == 0 else {
            return 96
        }
        if rl.rlim_cur < targetSoftLimit {
            let desired = min(targetSoftLimit, rl.rlim_max)
            if desired > rl.rlim_cur {
                var updated = rl
                updated.rlim_cur = desired
                _ = setrlimit(RLIMIT_NOFILE, &updated)
                _ = getrlimit(RLIMIT_NOFILE, &rl)
            }
        }
        let cappedSoft = min(UInt64(rl.rlim_cur), 8192)
        return min(max(Int(cappedSoft / 4), 96), 512)
    }

    private var vnodeSources: [String: DispatchSourceFileSystemObject] = [:]
    private var unavailablePaths: Set<String> = []
    private var workspaceRoots: Set<String> = []
    private var canonicalTargets: [String: String] = [:]
    private var activeVaults: [ProtectedVault] = []
    private var notYetInstalledPaths: Set<String> = []
    private var onWatchedTopologyChanged: (@Sendable () -> Void)?
    private var activeDetectionCallback: DetectionCallback?
    private var scanTimer: DispatchSourceTimer?
    private var powerSaveThrottled = false
    private var sshSocketRefreshScheduled = false
    private var watchedPrefixes: [String] = []
    private var _watchedPrefixesSnapshot: [String] = []
    private var watchedCPrefixes: [[UInt8]] = []
    private var watchedFlatPrefixTable = ProcessInspector.WatchedCPrefixFlatTable()
    private var transferDestCPrefixes: [[UInt8]] = []
    private let stateLock = NSLock()
    private let preEvaluatedFDLock = NSLock()
    /// Thread-safe rising-edge latch for open descriptors already allowed/watched at `EVFILT_PROC` time
    /// (`pid|birthUs|imageToken|kind|policyPath`), preventing `performProcessScanLocked` from double-consuming
    /// finite grants (`remainingUses == 1`) while still re-evaluating on any `execve()` image change (`CWE-863`).
    private var preEvaluatedProcDescriptors: Set<String> = []
    private var _activeHomeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    private var _endpointSecurityStatus: EndpointSecurityStatus = .disabled
    private var _hasFullDiskAccess: Bool = false
    private var activeHomeDirectory: String {
        get { stateLock.withLock { _activeHomeDirectory } }
        set { stateLock.withLock { _activeHomeDirectory = newValue } }
    }
    private var sshVaultEnabled: Bool = false
    /// Per-PID syscall-delta cache: skips FD & exec inspection completely for processes that executed 0 Unix syscalls since the last tick.
    private var pidStateCache: [Int32: CachedPIDState] = [:]
    private var scanTickCounter: UInt64 = 0
    private var vnodeScanScheduled = false
    private var lastScanUptimeNS: UInt64 = 0

    /// Tracks active `(pid|imageToken|descriptorKind|canonicalPath)` file descriptors currently open so an unclosed FD
    /// triggers on rising edge while still re-evaluating immediately if `pid` retains an open FD across `execve()` (CWE-863).
    private var activeOpenProcessFiles: Set<String> = []
    static let directoryOperation = "read-only directory observed"
    static let transferOnlyLayer = "Destination FD/libproc"
    private let cliDedupeLock = NSLock()
    private var seenCLIEvents: Set<String> = []
    private var isRunning = false
    private let healthLock = NSLock()
    private var health = MonitorSnapshot()

    func snapshot() -> MonitorSnapshot {
        var result = healthLock.withLock { health }
        if result.enabled { result.processes = lifecycleMonitor.processHealth() }
        return result
    }

    public private(set) var endpointSecurityStatus: EndpointSecurityStatus {
        get { stateLock.withLock { _endpointSecurityStatus } }
        set { stateLock.withLock { _endpointSecurityStatus = newValue } }
    }
    public private(set) var hasFullDiskAccess: Bool {
        get { stateLock.withLock { _hasFullDiskAccess } }
        set { stateLock.withLock { _hasFullDiskAccess = newValue } }
    }

    public init(
        processInspector: ProcessInspector = .shared,
        esBridge: EndpointSecurityBridge = EndpointSecurityBridge(),
        lifecycleMonitor: ProcessLifecycleMonitor? = nil
    ) {
        self.processInspector = processInspector
        self.esBridge = esBridge
        self.lifecycleMonitor = lifecycleMonitor ?? ProcessLifecycleMonitor(processInspector: processInspector)
        if AppRuntime.isXCTestHost {
            self.hasFullDiskAccess = false
        } else {
            self.hasFullDiskAccess = Self.probeFullDiskAccess()
        }
    }

    deinit {
        stop()
    }

    public func refreshFullDiskAccessStatus() -> Bool {
        let status = Self.probeFullDiskAccess(homeDirectory: activeHomeDirectory)
        hasFullDiskAccess = status
        return status
    }

    public func start(
        vaults: [ProtectedVault],
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        transferDestinationCPrefixes: [[UInt8]] = [],
        shouldPreemptivelyFreeze: ProcessLifecycleMonitor.PreExecFreezeCheck? = nil,
        isAuthorizedAtimeReader: ProcessLifecycleMonitor.AuthorizedAtimeReaderCheck? = nil,
        allowUnidentifiedProtectedOpen: (@Sendable (String) -> Bool)? = nil,
        onWatchedTopologyChanged: (@Sendable () -> Void)? = nil,
        onDetection: @escaping DetectionCallback
    ) {
        // Pre-warm Security.framework signature cache for common CLI binaries off the main thread
        Task.detached(priority: .utility) {
            CodeSignatureInspector.shared.prewarmCommonBinaries()
        }

        monitorQueue.async { [weak self] in
            guard let self else { return }
            self.stopLocked()
            self.isRunning = true
            self.onWatchedTopologyChanged = onWatchedTopologyChanged
            self.activeDetectionCallback = onDetection
            self.transferDestCPrefixes = transferDestinationCPrefixes
            self.healthLock.withLock {
                self.health.enabled = true
                self.health.powerSaveThrottled = self.powerSaveThrottled
            }
            self.hasFullDiskAccess = Self.probeFullDiskAccess(homeDirectory: homeDirectory)
            self.updateWatchedPathsLocked(vaults: vaults, homeDirectory: homeDirectory, onDetection: onDetection)

            // The shipped app cannot activate the prototype EndpointSecurity client.
            self.endpointSecurityStatus = self.esBridge.start { [weak self] auditToken, path in
                guard let self else { return true }
                guard self.matchesWatchedPrefix(path) else { return true }
                guard let actor = self.processInspector.inspectProcess(auditToken: auditToken) else {
                    let pid = Int32(bitPattern: auditToken.val.5)
                    let allow = allowUnidentifiedProtectedOpen?(path) ?? false
                    Self.logger.error("Protected open from unidentified PID \(pid): allowed=\(allow)")
                    return allow
                }
                return onDetection(actor, path, "opens", "EndpointSecurity", true, nil, false, [])
            }

            // 2. Start real-time XNU EVFILT_PROC fork/exec interceptor & APFS nanosecond atime sentinel
            if !self.endpointSecurityStatus.isKernelBlockingActive {
                self.lifecycleMonitor.setPowerSaveThrottled(self.powerSaveThrottled)
                self.lifecycleMonitor.start(
                    vaults: vaults,
                    homeDirectory: homeDirectory,
                    shouldPreemptivelyFreeze: shouldPreemptivelyFreeze,
                    isAuthorizedAtimeReader: isAuthorizedAtimeReader,
                    onSSHAgentLifecycleEvent: { [weak self] in
                        self?.scheduleEventDrivenSSHAgentSocketRefresh()
                    },
                    onOpenDescriptor: { [weak self] actor, rawPath, isReadOnlyDirectory, isSocket in
                        guard let self else { return true }
                        return self.handleLiveOpenDescriptorFromProcEvent(
                            actor: actor,
                            rawPath: rawPath,
                            isReadOnlyDirectory: isReadOnlyDirectory,
                            isSocket: isSocket,
                            onDetection: onDetection
                        )
                    },
                    onExecOrPayload: { [weak self] actor, payloadMatch in
                        if let match = payloadMatch {
                            return onDetection(
                                actor,
                                match.matchedPath,
                                match.isScriptBodyMatch ? "scripts" : "reads",
                                "EVFILT_PROC/Exec",
                                false,
                                match,
                                false,
                                []
                            )
                        } else {
                            self?.markCLIEvaluated(
                                pid: actor.pid,
                                startTimeMicroseconds: actor.startTimeMicroseconds,
                                executablePath: actor.executablePath
                            )
                            return onDetection(actor, actor.executablePath, "executes", "CLI Guard", false, nil, false, [])
                        }
                    },
                    onAtimeSecretRead: { actor, touchedPath in
                        _ = onDetection(actor, touchedPath, "reads", "APFS Atime Sentinel", false, nil, false, [])
                    }
                )
            }

            // 3. Start user-space libproc syscall-delta FD + CLI threat scanner (runs when ES kernel hook isn't active,
            //    and always monitors CLI attacks like `security find-generic-password` & `osascript`)
            let timer = DispatchSource.makeTimerSource(queue: self.monitorQueue)
            Self.scheduleScanTimer(timer, throttled: self.powerSaveThrottled, initialDelayMs: 200)
            timer.setEventHandler { [weak self] in
                guard let self, self.isRunning else { return }
                if !self.unavailablePaths.isEmpty && self.vnodeSources.count < Self.maxVNodeWatchers {
                    let beforeUnavailable = self.unavailablePaths
                    for path in beforeUnavailable.prefix(Self.maxVNodeWatchers - self.vnodeSources.count) {
                        self.attachVNodeWatcherLocked(path: path, onDetection: onDetection)
                    }
                    if self.unavailablePaths != beforeUnavailable {
                        self.refreshCanonicalVaultTargetsLocked(onDetection: onDetection)
                    }
                    self.publishWatcherCounts()
                }
                self.performProcessScanLocked(onDetection: onDetection)
            }
            self.scanTimer = timer
            timer.resume()
        }
    }

    private static func scheduleScanTimer(_ timer: DispatchSourceTimer, throttled: Bool, initialDelayMs: Int) {
        if throttled {
            timer.schedule(
                deadline: .now() + .milliseconds(max(initialDelayMs, 600)),
                repeating: .milliseconds(3600),
                leeway: .milliseconds(900)
            )
        } else {
            timer.schedule(
                deadline: .now() + .milliseconds(initialDelayMs),
                repeating: .milliseconds(900),
                leeway: .milliseconds(180)
            )
        }
    }

    /// Throttles background polling timers during display sleep / DarkWake while keeping `EVFILT_PROC` and `EVFILT_VNODE`
    /// real-time kernel watches 100% active, and triggers an immediate catch-up scan on display wake.
    public func setPowerSaveThrottled(_ throttled: Bool) {
        lifecycleMonitor.setPowerSaveThrottled(throttled)
        monitorQueue.async { [weak self] in
            guard let self else { return }
            let changed = (self.powerSaveThrottled != throttled)
            self.powerSaveThrottled = throttled
            self.healthLock.withLock { self.health.powerSaveThrottled = throttled }
            guard changed, self.isRunning, let timer = self.scanTimer else { return }
            Self.scheduleScanTimer(timer, throttled: throttled, initialDelayMs: throttled ? 900 : 80)
            if !throttled, let cb = self.activeDetectionCallback {
                self.performProcessScanLocked(onDetection: cb)
            }
        }
    }

    private func scheduleEventDrivenSSHAgentSocketRefresh() {
        monitorQueue.async { [weak self] in
            guard let self, self.isRunning, self.sshVaultEnabled, !self.sshSocketRefreshScheduled else { return }
            self.sshSocketRefreshScheduled = true
            self.monitorQueue.asyncAfter(deadline: .now() + .milliseconds(80)) { [weak self] in
                guard let self else { return }
                self.sshSocketRefreshScheduled = false
                guard self.isRunning, self.sshVaultEnabled else { return }
                self.refreshActiveSSHAgentSocketsLocked()
                // Follow-up probe at 500ms covers slow-starting `gpg-agent --enable-ssh` socket binding
                self.monitorQueue.asyncAfter(deadline: .now() + .milliseconds(420)) { [weak self] in
                    guard let self, self.isRunning, self.sshVaultEnabled else { return }
                    self.refreshActiveSSHAgentSocketsLocked()
                }
            }
        }
    }

    private func refreshActiveSSHAgentSocketsLocked() {
        guard sshVaultEnabled else { return }
        let discoveredSockets = ProcessInspector.discoverActiveSSHAgentSockets(homeDirectory: activeHomeDirectory)
        var addedNewSocket = false
        for sock in discoveredSockets where !watchedPrefixes.contains(sock) {
            watchedPrefixes.append(sock)
            addedNewSocket = true
        }
        if addedNewSocket {
            let snapshotCopy = watchedPrefixes
            stateLock.withLock { _watchedPrefixesSnapshot = snapshotCopy }
            watchedCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: watchedPrefixes)
            watchedFlatPrefixTable = ProcessInspector.WatchedCPrefixFlatTable(cPrefixes: watchedCPrefixes)
            lifecycleMonitor.addWatchedSocketPaths(discoveredSockets)
        }
    }

    public func updateVaults(
        _ vaults: [ProtectedVault],
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        onDetection: @escaping DetectionCallback
    ) {
        monitorQueue.async { [weak self] in
            guard let self, self.isRunning else { return }
            self.updateWatchedPathsLocked(vaults: vaults, homeDirectory: homeDirectory, onDetection: onDetection)
            self.lifecycleMonitor.updateVaults(vaults, homeDirectory: homeDirectory)
        }
    }

    public func updateTransferDestinationPrefixes(_ cPrefixes: [[UInt8]]) {
        monitorQueue.async { [weak self] in
            guard let self else { return }
            self.transferDestCPrefixes = cPrefixes
        }
    }

    public func recordAllowedPathAccess(_ path: String) {
        lifecycleMonitor.recordHandledPathAccess(path)
    }

    /// Clears open-FD rising-edge latches (`activeOpenProcessFiles` & `pidStateCache`) whenever an `.allow` rule
    /// expires or is revoked so any process still holding an open descriptor to a protected vault is re-evaluated
    /// against active policy on the next scan (`CWE-693`).
    public func invalidateOpenDescriptorLatches() {
        preEvaluatedFDLock.withLock {
            preEvaluatedProcDescriptors.removeAll()
        }
        monitorQueue.async { [weak self] in
            guard let self, self.isRunning else { return }
            self.activeOpenProcessFiles.removeAll()
            self.pidStateCache.removeAll()
        }
    }

    private static func makeCLIDedupeKey(pid: Int32, startTimeMicroseconds: UInt64?, executablePath: String) -> String {
        "\(pid)|\(startTimeMicroseconds ?? 0)|\(executablePath)"
    }

    /// Synchronously records a CLI Guard evaluation before returning from `EVFILT_PROC` so concurrent
    /// `performProcessScanLocked` passes never double-fire or consume two finite rule tokens (`CWE-693`).
    private func markCLIEvaluated(pid: Int32, startTimeMicroseconds: UInt64?, executablePath: String) {
        guard pid > 1 else { return }
        let key = Self.makeCLIDedupeKey(
            pid: pid,
            startTimeMicroseconds: startTimeMicroseconds,
            executablePath: executablePath
        )
        cliDedupeLock.lock()
        seenCLIEvents.insert(key)
        cliDedupeLock.unlock()
    }

    public func stop() {
        monitorQueue.sync {
            stopLocked()
        }
    }

    // MARK: - Internal Monitoring Mechanics

    private func stopLocked() {
        isRunning = false
        healthLock.withLock { health = MonitorSnapshot() }
        vnodeScanScheduled = false
        sshSocketRefreshScheduled = false
        activeDetectionCallback = nil
        scanTimer?.cancel()
        scanTimer = nil

        for src in vnodeSources.values {
            src.cancel()
        }
        vnodeSources.removeAll()
        unavailablePaths.removeAll()
        notYetInstalledPaths.removeAll()
        workspaceRoots.removeAll()
        canonicalTargets.removeAll()
        activeVaults.removeAll()
        onWatchedTopologyChanged = nil

        esBridge.stop()
        lifecycleMonitor.stop()
        endpointSecurityStatus = .disabled
        stateLock.withLock { _watchedPrefixesSnapshot.removeAll() }
        preEvaluatedFDLock.withLock { preEvaluatedProcDescriptors.removeAll() }
        pidStateCache.removeAll()
        activeOpenProcessFiles.removeAll()
        cliDedupeLock.lock()
        seenCLIEvents.removeAll()
        cliDedupeLock.unlock()
    }

    private func updateWatchedPathsLocked(
        vaults: [ProtectedVault],
        homeDirectory: String,
        onDetection: @escaping DetectionCallback
    ) {
        healthLock.withLock {
            health.unavailableWatchers = 0
            health.watcherCount = 0
            health.lastScan = nil
            health.lastScanInstant = nil
            health.scanFailed = false
        }
        for src in vnodeSources.values {
            src.cancel()
        }
        vnodeSources.removeAll()
        unavailablePaths.removeAll()
        notYetInstalledPaths.removeAll()
        workspaceRoots.removeAll()
        canonicalTargets.removeAll()
        activeVaults = vaults

        activeHomeDirectory = homeDirectory
        sshVaultEnabled = vaults.contains { $0.id == "shell.ssh" && $0.mode != .disabled }

        reconcileWatchSetLocked(force: true, onDetection: onDetection)
        publishWatcherCounts()
    }

    /// Compare the mapping, not just the set of paths. Two vaults can share or exchange targets.
    @discardableResult
    private func reconcileWatchSetLocked(force: Bool, onDetection: @escaping DetectionCallback) -> Bool {
        let homeDirectory = activeHomeDirectory
        var targets: [String: String] = [:]
        var prefixes: [String] = []
        var watcherPaths: [String] = []
        let fm = FileManager.default
        let realUserHome = PolicyEngine.normalizePath(fm.homeDirectoryForCurrentUser.path, homeDirectory: "/")
        let normalizedActiveHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: "/")
        let isHermeticSandboxHome = (normalizedActiveHome != realUserHome)

        for vault in activeVaults where vault.mode != .disabled {
            for resolved in vault.resolvedPaths(homeDirectory: homeDirectory) {
                let norm = PolicyEngine.normalizePath(resolved, homeDirectory: homeDirectory)
                // When monitoring an isolated sandbox homeDirectory (e.g. XCTest tempHome), never attach O_EVTONLY watchers
                // to global built-in host paths like `/Library/Keychains` outside that sandbox.
                if isHermeticSandboxHome
                    && vault.category != .custom
                    && vault.category != .agentWorkspace
                    && !PolicyEngine.pathMatchesVaultPrefix(norm, vaultPrefix: normalizedActiveHome) {
                    continue
                }
                let paths = PolicyEngine.watchTargets(for: vault, normalizedPath: norm, homeDirectory: homeDirectory)
                if vault.isAgentWorkspace {
                    workspaceRoots.insert(norm)
                } else if let canonical = paths.last, canonical != norm {
                    targets[norm] = canonical
                }
                for target in paths {
                    if !prefixes.contains(target) {
                        prefixes.append(target)
                        watcherPaths.append(target)
                    }
                    if !vault.isAgentWorkspace && (resolved.hasSuffix("/.gnupg") || target.hasSuffix("/.gnupg")) {
                        watcherPaths.append((target as NSString).appendingPathComponent("private-keys-v1.d"))
                    }
                }
            }
        }

        guard force || targets != canonicalTargets else { return false }
        canonicalTargets = targets
        // Retire only paths no longer needed by any vault, before allocating new descriptors.
        let desired = Set(watcherPaths)
        for path in Set(vnodeSources.keys).subtracting(desired) {
            vnodeSources.removeValue(forKey: path)?.cancel()
        }
        unavailablePaths.formIntersection(desired)
        notYetInstalledPaths.formIntersection(desired)
        for path in watcherPaths {
            if fm.fileExists(atPath: path) {
                notYetInstalledPaths.remove(path)
                attachVNodeWatcherLocked(path: path, onDetection: onDetection)
            } else if !unavailablePaths.contains(path) {
                // A symlink vnode can survive deletion of its destination. Keep polling
                // until that destination exists again, even if the link itself is watched.
                notYetInstalledPaths.insert(path)
            }
        }

        // Discover and monitor all active `SSH_AUTH_SOCK` UNIX domain sockets (`ssh-agent`, `gpg-agent --enable-ssh`, 1Password, Secretive)
        if sshVaultEnabled {
            for sockPath in ProcessInspector.discoverActiveSSHAgentSockets(homeDirectory: homeDirectory) {
                if !prefixes.contains(sockPath) {
                    prefixes.append(sockPath)
                }
            }
        }

        watchedPrefixes = prefixes
        stateLock.withLock { _watchedPrefixesSnapshot = prefixes }
        watchedCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: prefixes)
        watchedFlatPrefixTable = ProcessInspector.WatchedCPrefixFlatTable(cPrefixes: watchedCPrefixes)
        // Force a fresh FD & policy pass across all user PIDs whenever watched vaults or modes change
        preEvaluatedFDLock.withLock { preEvaluatedProcDescriptors.removeAll() }
        pidStateCache.removeAll()
        activeOpenProcessFiles.removeAll()
        return true
    }

    private func attachNewVaultPathsLocked(onDetection: @escaping DetectionCallback) {
        var topologyChanged = false
        var existsBuf = stat()
        for path in notYetInstalledPaths {
            guard (vnodeSources[path] == nil && lstat(path, &existsBuf) == 0)
                    || FileManager.default.fileExists(atPath: path) else { continue }
            notYetInstalledPaths.remove(path)
            attachVNodeWatcherLocked(path: path, onDetection: onDetection)
            topologyChanged = true
        }
        if topologyChanged {
            refreshCanonicalVaultTargetsLocked(force: true, onDetection: onDetection)
        }
    }

    private func refreshCanonicalVaultTargetsLocked(force: Bool = false, onDetection: @escaping DetectionCallback) {
        guard reconcileWatchSetLocked(force: force, onDetection: onDetection) else { return }
        lifecycleMonitor.updateVaults(activeVaults, homeDirectory: activeHomeDirectory)
        onWatchedTopologyChanged?()
    }

    private func publishWatcherCounts() {
        healthLock.withLock {
            health.watcherCount = vnodeSources.count
            health.unavailableWatchers = unavailablePaths.count
        }
    }

    private func attachVNodeWatcherLocked(path: String, onDetection: @escaping DetectionCallback) {
        guard vnodeSources[path] == nil else { return }
        // Guard against opening too many FDs
        guard vnodeSources.count < Self.maxVNodeWatchers else {
            unavailablePaths.insert(path)
            return
        }
        // Also cover reattachment after a rename/delete. Undo policy normalization of macOS aliases
        // before asking the kernel to reject symlinks in every component of a registered workspace.
        // For non-workspace vaults, `O_SYMLINK` watches a symlink leaf itself while canonical target dirs get their own watcher.
        let workspace = workspaceRoots.contains(path)
        let usePrivate = workspace && (path.hasPrefix("/var/") || path.hasPrefix("/tmp/"))
        let openFlags = workspace ? (O_EVTONLY | O_NOFOLLOW_ANY) : (O_EVTONLY | O_SYMLINK)
        let fd = open(usePrivate ? "/private" + path : path, openFlags)
        guard fd >= 0 else {
            unavailablePaths.insert(path)
            return
        }

        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: Self.structuralVNodeScanEvents,
            queue: monitorQueue
        )
        source.setEventHandler { [weak self] in
            guard let self, let current = self.vnodeSources[path], current.handle == UInt(fd) else { return }
            let events = current.data
            if !events.isDisjoint(with: [.rename, .delete, .revoke]) {
                current.cancel()
                self.vnodeSources.removeValue(forKey: path)
                self.reconcileRenamedOrDeletedVaultPathLocked(path: path, onDetection: onDetection)
                self.publishWatcherCounts()
            }
            // Restrict immediate VNode rescans to structural events (`.rename`, `.delete`, `.link`, `.revoke`)
            // so high-churn LevelDB/SQLite/history `.write` flushes do not trigger 4.5 full-system scans/sec.
            if Self.shouldScheduleImmediateVNodeScan(for: events) {
                self.scheduleCoalescedVNodeScanLocked(onDetection: onDetection)
            }
        }
        source.setCancelHandler {
            close(fd)
        }
        unavailablePaths.remove(path)
        vnodeSources[path] = source
        source.resume()
    }

    /// Handles runtime vault move/delete + symlink-replacement races (`mv profile /tmp/p && ln -s /tmp/p profile` — CWE-59):
    /// reattaches watchers, recomputes canonical symlink prefixes immediately (and retries briefly if `ln -s` lands right after `mv`),
    /// and synchronizes `watchedCPrefixes`, `ProcessLifecycleMonitor`, and `PolicySnapshot`.
    private func reconcileRenamedOrDeletedVaultPathLocked(path: String, onDetection: @escaping DetectionCallback) {
        self.attachVNodeWatcherLocked(path: path, onDetection: onDetection)
        refreshCanonicalVaultTargetsLocked(onDetection: onDetection)
        if self.unavailablePaths.contains(path) {
            // Cover two-step `mv dir moved && ln -s moved dir` where `.rename` fires microseconds before `symlink()`
            self.monitorQueue.asyncAfter(deadline: .now() + .milliseconds(60)) { [weak self] in
                guard let self, self.isRunning, self.unavailablePaths.contains(path) else { return }
                self.attachVNodeWatcherLocked(path: path, onDetection: onDetection)
                if !self.unavailablePaths.contains(path) {
                    self.refreshCanonicalVaultTargetsLocked(onDetection: onDetection)
                }
                self.publishWatcherCounts()
                self.scheduleCoalescedVNodeScanLocked(onDetection: onDetection)
            }
        }
    }

    private func scheduleCoalescedVNodeScanLocked(onDetection: @escaping DetectionCallback) {
        guard isRunning, !vnodeScanScheduled else { return }
        vnodeScanScheduled = true

        let nowNS = DispatchTime.now().uptimeNanoseconds
        let minIntervalNS: UInt64 = 220_000_000 // 220 ms max vnode-triggered scan rate
        let elapsedNS = nowNS >= lastScanUptimeNS ? (nowNS - lastScanUptimeNS) : minIntervalNS
        let delayNS: UInt64 = elapsedNS >= minIntervalNS ? 20_000_000 : (minIntervalNS - elapsedNS)

        monitorQueue.asyncAfter(deadline: .now() + .nanoseconds(Int(delayNS))) { [weak self] in
            guard let self else { return }
            self.vnodeScanScheduled = false
            guard self.isRunning else { return }
            self.performProcessScanLocked(onDetection: onDetection)
        }
    }

    private func performProcessScanLocked(onDetection: @escaping DetectionCallback) {
        guard isRunning, !watchedPrefixes.isEmpty else { return }
        lastScanUptimeNS = DispatchTime.now().uptimeNanoseconds
        scanTickCounter &+= 1
        if !notYetInstalledPaths.isEmpty && (scanTickCounter & 15) == 0 {
            attachNewVaultPathsLocked(onDetection: onDetection)
            publishWatcherCounts()
        }

        // Event-driven `NOTE_EXEC` updates handle newly spawned `ssh-agent`/`gpg-agent` daemons in ~80 ms;
        // retain only a slow fallback sweep (~7.7 min) for externally created static socket links.
        if sshVaultEnabled && (scanTickCounter & Self.fallbackSSHAgentSweepMask) == 0 {
            refreshActiveSSHAgentSocketsLocked()
        }

        let myUID = getuid()
        let rawPIDs = ProcessInspector.candidatePIDs(uid: myUID)
        guard !rawPIDs.isEmpty else {
            healthLock.withLock { health.scanFailed = true }
            return
        }
        let allPIDSet = Set(rawPIDs)

        if !pidStateCache.isEmpty {
            for cachedPID in pidStateCache.keys.filter({ !allPIDSet.contains($0) }) {
                pidStateCache.removeValue(forKey: cachedPID)
            }
        }
        cliDedupeLock.lock()
        if !seenCLIEvents.isEmpty {
            seenCLIEvents = seenCLIEvents.filter { entry in
                guard let bar = entry.firstIndex(of: "|"),
                      let entryPID = Int32(entry[..<bar]) else { return false }
                return allPIDSet.contains(entryPID)
            }
        }
        cliDedupeLock.unlock()
        preEvaluatedFDLock.lock()
        if !preEvaluatedProcDescriptors.isEmpty {
            preEvaluatedProcDescriptors = preEvaluatedProcDescriptors.filter { entry in
                guard let bar = entry.firstIndex(of: "|"),
                      let entryPID = Int32(entry[..<bar]) else { return false }
                return allPIDSet.contains(entryPID)
            }
        }
        preEvaluatedFDLock.unlock()

        var descriptorBuffer = ProcessInspector.DescriptorBuffer()
        let selfPID = getpid()
        let currentlyHeldPIDs = ProcessInterceptor.shared.currentlyHeldPIDs()
        let kernelBlocking = endpointSecurityStatus.isKernelBlockingActive
        let initialScan = healthLock.withLock { health.lastScan == nil }
        let cPrefixes = watchedCPrefixes
        let flatTable = watchedFlatPrefixTable
        let destCPrefixes = transferDestCPrefixes
        var currentScanOpenFiles: Set<String> = []

        for pid in rawPIDs {
            guard pid > 1, pid != selfPID else { continue }

            // If this PID is already frozen via SIGSTOP awaiting user input, keep its open entries latched
            // with zero syscalls and never re-emit duplicate notifications while suspended.
            if !kernelBlocking && currentlyHeldPIDs.contains(pid) {
                if let cached = pidStateCache[pid] {
                    if !cached.openVaultKeys.isEmpty {
                        currentScanOpenFiles.formUnion(cached.openVaultKeys)
                    }
                } else {
                    let prefix = "\(pid)|"
                    for key in activeOpenProcessFiles where key.hasPrefix(prefix) {
                        currentScanOpenFiles.insert(key)
                    }
                }
                continue
            }

            guard let stamp = ProcessInspector.queryActivityStamp(for: pid), stamp.uid == myUID else { continue }

            let previous = pidStateCache[pid]
            let sameProcessInstance = (
                previous != nil
                && previous!.startSec == stamp.startSec
                && previous!.startUsec == stamp.startUsec
            )

            // Syscall-Delta Fast Path (UInt32 wrap-safe across >2^31 syscalls):
            // If this process executed ZERO Unix syscalls (`open`/`openat`/`close`/`dup`/`execve`) since our last scan,
            // its open file descriptor table and executable image are guaranteed unchanged — skip all FD/path syscalls!
            if !kernelBlocking,
               let prev = previous,
               sameProcessInstance,
               prev.cliChecked,
               ProcessInspector.hasUnchangedSyscallDelta(previous: prev.unixSyscalls, current: stamp.unixSyscalls) {
                if !prev.openVaultKeys.isEmpty {
                    currentScanOpenFiles.formUnion(prev.openVaultKeys)
                }
                continue
            }

            var pidOpenVaultKeys: Set<String> = []
            var writableDestinations: Set<String> = []
            var inspectedActor: ProcessInfoRecord?
            var currentImageToken = previous?.imageToken ?? ""
            var didResolveImageToken = false

            func ensureLiveImageToken() -> String {
                if !didResolveImageToken {
                    currentImageToken = Self.liveExecutableImageToken(for: pid)
                    didResolveImageToken = true
                }
                return currentImageToken
            }

            // A. Fast C-filtered single-pass open-FD vnode scan (collects protected vault FDs and writable transfer destination FDs)
            if !kernelBlocking {
                let candidates = ProcessInspector.openDescriptorCandidates(
                    for: pid,
                    hintFDCount: stamp.openFDCount,
                    buffer: &descriptorBuffer,
                    vaultCPrefixes: cPrefixes,
                    transferDestCPrefixes: destCPrefixes,
                    flatVaultTable: flatTable
                )
                let activeImageToken = !candidates.vaultPaths.isEmpty ? ensureLiveImageToken() : ""
                let sameExecutableImage = sameProcessInstance
                    && (previous == nil || previous!.imageToken.isEmpty || previous!.imageToken == activeImageToken)

                // Track each destination once per process, not once per source/destination pair.
                if !candidates.readableVaultPaths.isEmpty {
                    writableDestinations = Set(candidates.writableTransferPaths)
                }
                let allDestinations = Array(writableDestinations)
                let newDestinations = sameExecutableImage && !writableDestinations.isEmpty
                    ? allDestinations.filter { previous?.writableDestinations.contains($0) != true }
                    : allDestinations
                let readableSources = writableDestinations.isEmpty ? [] : Set(candidates.readableVaultPaths.map {
                    resolveWatchedVaultPath($0)
                })

                for (index, rawPath) in candidates.vaultPaths.enumerated() {
                    let normPath = resolveWatchedVaultPath(rawPath)
                    guard matchesWatchedPrefix(normPath) else { continue }

                    let policyPath = Self.descriptorPolicyPath(raw: rawPath, normalized: normPath)
                    // A directory and a regular file can occupy the same path across scans.
                    let directory = candidates.readOnlyDirectoryIndices.contains(index)
                    let openKey = "\(pid)|\(activeImageToken)|\(directory ? "d" : "f")|\(policyPath)"
                    pidOpenVaultKeys.insert(openKey)
                    let isAlreadyOpenInThisScan = !currentScanOpenFiles.insert(openKey).inserted
                    if isAlreadyOpenInThisScan {
                        continue
                    }

                    let birthUs = stamp.startSec &* 1_000_000 &+ stamp.startUsec
                    let preEvalKey = "\(pid)|\(birthUs)|\(activeImageToken)|\(directory ? "d" : "f")|\(policyPath)"
                    let wasPreEvaluatedAtExec = birthUs > 0 && preEvaluatedFDLock.withLock {
                        preEvaluatedProcDescriptors.contains(preEvalKey)
                    }
                    let wasAlreadyOpenBefore = (sameExecutableImage && activeOpenProcessFiles.contains(openKey))
                        || wasPreEvaluatedAtExec
                    let effectiveWritableDests = readableSources.contains(normPath)
                        ? (wasAlreadyOpenBefore ? newDestinations : allDestinations) : []
                    if wasAlreadyOpenBefore && effectiveWritableDests.isEmpty { continue }

                    if inspectedActor == nil {
                        inspectedActor = processInspector.inspectProcess(pid: pid)
                    }
                    if let actor = inspectedActor {
                        if !wasAlreadyOpenBefore { self.lifecycleMonitor.recordHandledPathAccess(normPath) }
                        let isAgentSock = ProcessInspector.isSSHAgentSocketPath(normPath, homeDirectory: self.activeHomeDirectory)
                        let verifiedDirectory = directory && rawPath == normPath && stamp.startSec > 0
                            && actor.startTimeMicroseconds == stamp.startSec * 1_000_000 + stamp.startUsec
                            && effectiveWritableDests.isEmpty
                        let operation = verifiedDirectory ? Self.directoryOperation : "open file observed"
                        _ = onDetection(
                            actor,
                            policyPath,
                            isAgentSock ? "connects" : operation,
                            wasAlreadyOpenBefore ? Self.transferOnlyLayer : (isAgentSock ? "UNIX Socket/libproc" : "VNode/libproc"),
                            false,
                            nil,
                            initialScan,
                            effectiveWritableDests
                        )
                    }
                }
            }

            // B. Zero-overhead command-line infostealer check (`security`, `osascript`, `gpg`, `op`, `lldb`, `gcore`, `mdfind`)
            //    Uses `stamp.isSuspiciousCLIComm` from `pbi_comm` so non-matching processes incur 0 `proc_pidpath` syscalls!
            if stamp.isSuspiciousCLIComm,
               !currentlyHeldPIDs.contains(pid),
               let execPath = ProcessInspector.executablePath(for: pid) {
                let birthUs = stamp.startSec &* 1_000_000 &+ stamp.startUsec
                let cliKey = Self.makeCLIDedupeKey(
                    pid: pid,
                    startTimeMicroseconds: birthUs > 0 ? birthUs : nil,
                    executablePath: execPath
                )
                let alreadySeen: Bool = {
                    cliDedupeLock.lock()
                    defer { cliDedupeLock.unlock() }
                    return seenCLIEvents.contains(cliKey)
                }()
                if !alreadySeen {
                    let last = ProcessInspector.fastLastPathComponent(execPath)
                    let canonLast = PolicyEngine.canonicalVersionedCLIToolName(last)
                    let cliGuardBinaries: Set<String> = [
                        "security", "osascript", "gpg", "gpg2", "op", "lldb", "gcore", "mdfind",
                        "ssh", "ssh-add", "scp", "sftp", "aws", "az", "gh", "gcloud"
                    ]
                    if cliGuardBinaries.contains(canonLast) {
                        cliDedupeLock.lock()
                        let inserted = seenCLIEvents.insert(cliKey).inserted
                        cliDedupeLock.unlock()
                        if inserted {
                            if inspectedActor == nil {
                                inspectedActor = processInspector.inspectProcess(pid: pid)
                            }
                            if let actor = inspectedActor {
                                _ = onDetection(actor, execPath, "executes", "CLI Guard", false, nil, false, [])
                            }
                        }
                    }
                }
            }

            pidStateCache[pid] = CachedPIDState(
                startSec: stamp.startSec,
                startUsec: stamp.startUsec,
                unixSyscalls: stamp.unixSyscalls,
                imageToken: pidOpenVaultKeys.isEmpty ? "" : currentImageToken,
                openVaultKeys: pidOpenVaultKeys,
                writableDestinations: writableDestinations,
                cliChecked: true
            )
        }

        if !kernelBlocking {
            activeOpenProcessFiles = currentScanOpenFiles
            healthLock.withLock {
                health.lastScan = Date()
                health.lastScanInstant = .now
                health.scanFailed = false
            }
        }
    }

    /// Collapses SQLite `-journal`, `-wal`, `-shm`, and `-lock` companion descriptors onto the primary database path
    /// ONLY when the base filename is a recognized database, so standalone secret files whose names end in `-journal`
    /// (e.g. `api-token-journal`) are never rewritten away from their protected vault target (CWE-863).
    public static func canonicalizeSQLiteSidecar(_ path: String, forDisplay: Bool = false) -> String {
        let suffixes = ["-journal", "-wal", "-shm", "-lock"]
        for suffix in suffixes where path.hasSuffix(suffix) {
            let base = String(path.dropLast(suffix.count))
            let baseName = ProcessInspector.fastLastPathComponent(base)
            if base.hasSuffix(".db")
                || base.hasSuffix(".sqlite")
                || base.hasSuffix(".sqlite3")
                || base.hasSuffix(".dat")
                || base.hasSuffix(".storedata")
                || base.contains(".keychain")
                || Self.extensionlessChromiumDBs.contains(baseName) {
                return base
            }
        }
        return path
    }

    private func handleLiveOpenDescriptorFromProcEvent(
        actor: ProcessInfoRecord,
        rawPath: String,
        isReadOnlyDirectory: Bool,
        isSocket: Bool,
        onDetection: DetectionCallback
    ) -> Bool {
        let prefixesSnapshot = stateLock.withLock { _watchedPrefixesSnapshot }
        let homeSnapshot = activeHomeDirectory
        let normPath = Self.resolveWatchedVaultPath(rawPath, watchedPrefixes: prefixesSnapshot)
        guard Self.matchesWatchedPrefix(normPath, in: prefixesSnapshot) else {
            return true
        }
        let policyPath = Self.descriptorPolicyPath(raw: rawPath, normalized: normPath)
        let isAgentSock = isSocket || ProcessInspector.isSSHAgentSocketPath(normPath, homeDirectory: homeSnapshot)
        let verifiedDirectory = isReadOnlyDirectory
            && !isAgentSock
            && rawPath == normPath
            && (actor.startTimeMicroseconds ?? 0) > 0
            && ProcessInspector.birthTimestampMicroseconds(for: actor.pid) == actor.startTimeMicroseconds
        let operation = isAgentSock ? "connects" : (verifiedDirectory ? Self.directoryOperation : "open file observed")
        let layer = isAgentSock ? "UNIX Socket/libproc" : "VNode/libproc"
        let permitted = onDetection(actor, policyPath, operation, layer, false, nil, false, [])
        lifecycleMonitor.recordHandledPathAccess(normPath, permitted: permitted)
        if permitted, let birthUs = actor.startTimeMicroseconds, birthUs > 0 {
            let imageToken = Self.liveExecutableImageToken(for: actor.pid)
            let preEvalKey = "\(actor.pid)|\(birthUs)|\(imageToken)|\(isReadOnlyDirectory ? "d" : "f")|\(policyPath)"
            preEvaluatedFDLock.withLock {
                _ = preEvaluatedProcDescriptors.insert(preEvalKey)
            }
        }
        return permitted
    }

    private static func resolveWatchedVaultPath(_ rawPath: String, watchedPrefixes: [String]) -> String {
        let rawNorm = PolicyEngine.normalizePath(rawPath, homeDirectory: "")
        if watchedPrefixes.contains(rawNorm) {
            return rawNorm
        }
        let canonical = canonicalizeSQLiteSidecar(rawNorm)
        if canonical != rawNorm && !matchesWatchedPrefix(canonical, in: watchedPrefixes) && matchesWatchedPrefix(rawNorm, in: watchedPrefixes) {
            return rawNorm
        }
        return canonical
    }

    /// Normalizes a candidate open-FD path while preserving any path that directly matches an explicit single-file vault
    /// (such as a custom vault protecting `secret-journal` or `backup.sqlite-wal`), preventing sidecar stripping from
    /// dropping monitored descriptors outside directory vaults (CWE-863).
    private func resolveWatchedVaultPath(_ rawPath: String) -> String {
        Self.resolveWatchedVaultPath(rawPath, watchedPrefixes: watchedPrefixes)
    }

    // Keep sidecar grouping for real databases. Trimming or stripping a suffix must
    // never turn a different descriptor into an exact maintenance or config match.
    static func descriptorPolicyPath(raw: String, normalized: String) -> String {
        guard raw != normalized else { return normalized }
        if normalized.hasSuffix("/.docker/config.json") ||
            normalized.hasSuffix("/Library/Keychains/login.keychain-db") ||
            PolicyEngine.keychainMaintenanceKind(ProcessInspector.fastLastPathComponent(normalized)) != nil {
            return raw
        }
        return normalized
    }

    /// Normalizes high-churn rotating filenames (LevelDB `.ldb`/`.log` compaction segments and Keychain `.flXXXXXXXX` lockfiles)
    /// strictly for the verified-owner `allowedReopenCooldown` key so routine owner compactions don't flood the 500-event log.
    public static func normalizedAllowedCooldownPath(_ normPath: String) -> String {
        let last = ProcessInspector.fastLastPathComponent(normPath)
        guard !last.isEmpty, let slashIdx = normPath.lastIndex(of: "/") else {
            return normPath
        }
        let dir = normPath[..<slashIdx]
        if (last.hasSuffix(".ldb") || last.hasSuffix(".log")),
           (dir.hasSuffix("/leveldb") || dir.hasSuffix(".leveldb") || dir.hasSuffix("/Session Storage")) {
            return "\(dir)/*.leveldb-segment"
        }
        if last.hasPrefix(".fl"), last.count == 11, dir.contains("/Keychains") {
            return "\(dir)/.fl*"
        }
        return normPath
    }

    /// Lightweight live executable-image token (`<execPath>#<kernelCDHash>` or `<execPath>#<dev:ino:mtime:mtimensec>`)
    /// queried only for processes holding open vault FDs so retaining an open descriptor across `execve()` into a new
    /// or modified executable immediately invalidates FD deduplication and triggers full policy re-evaluation (CWE-863).
    static func liveExecutableImageToken(for pid: Int32) -> String {
        let execPath = ProcessInspector.executablePath(for: pid) ?? ""
        if let kernelID = CodeSignatureInspector.queryLiveKernelCodeIdentity(pid: pid) {
            return "\(execPath)#\(kernelID.cdHashHex)"
        }
        if let vnodeToken = CodeSignatureInspector.queryLiveMappedExecutableVnodeToken(pid: pid, executablePath: execPath) {
            return "\(execPath)#\(vnodeToken)"
        }
        return execPath
    }

    private static func matchesWatchedPrefix(_ path: String, in prefixes: [String]) -> Bool {
        for prefix in prefixes {
            if PolicyEngine.pathMatchesVaultPrefix(path, vaultPrefix: prefix) {
                return true
            }
        }
        return false
    }

    private func matchesWatchedPrefix(_ path: String) -> Bool {
        Self.matchesWatchedPrefix(path, in: watchedPrefixes)
    }

    public static func probeFullDiskAccess(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> Bool {
        let fm = FileManager.default
        let realUserHome = PolicyEngine.normalizePath(fm.homeDirectoryForCurrentUser.path, homeDirectory: "/")
        let normalizedHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: "/")
        if normalizedHome != realUserHome {
            return true
        }
        let userScopedProbes = [
            (homeDirectory as NSString).appendingPathComponent("Library/Application Support/com.apple.TCC"),
            (homeDirectory as NSString).appendingPathComponent("Library/Safari"),
            (homeDirectory as NSString).appendingPathComponent("Library/Mail"),
            (homeDirectory as NSString).appendingPathComponent("Library/Messages")
        ]
        var st = stat()
        for candidate in userScopedProbes where lstat(candidate, &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR {
            return (try? fm.contentsOfDirectory(atPath: candidate)) != nil
        }
        return (try? fm.contentsOfDirectory(atPath: "/Library/Application Support/com.apple.TCC")) != nil
    }
}
