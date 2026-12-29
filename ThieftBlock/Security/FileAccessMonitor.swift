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

    func scannerHealth(at now: ContinuousClock.Instant = .now) -> MonitorHealth {
        guard enabled else { return .paused }
        guard !scanFailed, unavailableWatchers == 0 else { return .degraded }
        guard let lastScanInstant else { return .unknown }
        // Allow for timer leeway and scheduling jitter across several 900 ms scan periods.
        return lastScanInstant.duration(to: now) <= .seconds(4) ? .running : .degraded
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
        var unixSyscalls: Int32
        var imageToken: String
        var openVaultKeys: Set<String>
        var writableDestinations: Set<String>
        var cliChecked: Bool
    }

    private static let extensionlessChromiumDBs: Set<String> = [
        "Cookies", "Login Data", "Web Data", "DIPS", "Trust Tokens",
        "QuotaManager", "History", "Favicons", "Shortcuts"
    ]

    private static let maxVNodeWatchers = 96

    private var vnodeSources: [String: DispatchSourceFileSystemObject] = [:]
    private var unavailablePaths: Set<String> = []
    private var workspaceRoots: Set<String> = []
    private var configuredVaultPaths: Set<String> = []
    private var activeVaults: [ProtectedVault] = []
    private var notYetInstalledPaths: Set<String> = []
    private var onWatchedTopologyChanged: (@Sendable () -> Void)?
    private var scanTimer: DispatchSourceTimer?
    private var watchedPrefixes: [String] = []
    private var watchedCPrefixes: [[UInt8]] = []
    private var transferDestCPrefixes: [[UInt8]] = []
    private var activeHomeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    private var sshVaultEnabled: Bool = false
    /// Per-PID syscall-delta cache: skips FD & exec inspection completely for processes that executed 0 Unix syscalls since the last tick.
    private var pidStateCache: [Int32: CachedPIDState] = [:]
    private var scanTickCounter: UInt64 = 0
    private var vnodeScanScheduled = false
    private var lastScanUptimeNS: UInt64 = 0

    /// Tracks active `(pid|imageToken|canonicalPath)` file descriptors currently open so an unclosed FD
    /// triggers on rising edge while still re-evaluating immediately if `pid` retains an open FD across `execve()` (CWE-863).
    private var activeOpenProcessFiles: Set<String> = []
    static let transferOnlyLayer = "Destination FD/libproc"
    private var seenCLIEvents: Set<String> = []
    private var isRunning = false
    private let healthLock = NSLock()
    private var health = MonitorSnapshot()

    func snapshot() -> MonitorSnapshot {
        var result = healthLock.withLock { health }
        if result.enabled { result.processes = lifecycleMonitor.processHealth() }
        return result
    }

    public private(set) var endpointSecurityStatus: EndpointSecurityStatus = .disabled
    public private(set) var hasFullDiskAccess: Bool = false

    public init(
        processInspector: ProcessInspector = .shared,
        esBridge: EndpointSecurityBridge = EndpointSecurityBridge(),
        lifecycleMonitor: ProcessLifecycleMonitor? = nil
    ) {
        self.processInspector = processInspector
        self.esBridge = esBridge
        self.lifecycleMonitor = lifecycleMonitor ?? ProcessLifecycleMonitor(processInspector: processInspector)
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil {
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
            self.transferDestCPrefixes = transferDestinationCPrefixes
            self.healthLock.withLock { self.health.enabled = true }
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
                self.lifecycleMonitor.start(
                    vaults: vaults,
                    homeDirectory: homeDirectory,
                    shouldPreemptivelyFreeze: shouldPreemptivelyFreeze,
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
                            self?.markCLIEvaluated(pid: actor.pid, executablePath: actor.executablePath)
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
            timer.schedule(deadline: .now() + .milliseconds(200), repeating: .milliseconds(900), leeway: .milliseconds(180))
            timer.setEventHandler { [weak self] in
                guard let self, self.isRunning else { return }
                if !self.unavailablePaths.isEmpty && self.vnodeSources.count < Self.maxVNodeWatchers {
                    let beforeUnavailable = self.unavailablePaths
                    for path in beforeUnavailable.prefix(Self.maxVNodeWatchers - self.vnodeSources.count) {
                        self.attachVNodeWatcherLocked(path: path, onDetection: onDetection)
                    }
                    if self.unavailablePaths != beforeUnavailable
                        && self.refreshCanonicalVaultTargetsLocked(onDetection: onDetection) {
                        self.watchedCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: self.watchedPrefixes)
                        self.lifecycleMonitor.updateVaults(self.activeVaults, homeDirectory: self.activeHomeDirectory)
                        self.lifecycleMonitor.addWatchedSocketPaths(self.watchedPrefixes)
                        self.onWatchedTopologyChanged?()
                    }
                    self.publishWatcherCounts()
                }
                self.performProcessScanLocked(onDetection: onDetection)
            }
            self.scanTimer = timer
            timer.resume()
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

    private func markCLIEvaluated(pid: Int32, executablePath: String) {
        guard pid > 1 else { return }
        let key = "\(pid)|\(executablePath)"
        monitorQueue.async { [weak self] in
            self?.seenCLIEvents.insert(key)
        }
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
        scanTimer?.cancel()
        scanTimer = nil

        for src in vnodeSources.values {
            src.cancel()
        }
        vnodeSources.removeAll()
        unavailablePaths.removeAll()
        notYetInstalledPaths.removeAll()
        workspaceRoots.removeAll()
        configuredVaultPaths.removeAll()
        activeVaults.removeAll()
        onWatchedTopologyChanged = nil

        esBridge.stop()
        lifecycleMonitor.stop()
        endpointSecurityStatus = .disabled
        pidStateCache.removeAll()
        activeOpenProcessFiles.removeAll()
        seenCLIEvents.removeAll()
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
        configuredVaultPaths.removeAll()
        activeVaults = vaults

        activeHomeDirectory = homeDirectory
        sshVaultEnabled = vaults.contains { $0.id == "shell.ssh" && $0.mode != .disabled }

        var prefixes: [String] = []
        let fm = FileManager.default
        let realUserHome = PolicyEngine.normalizePath(fm.homeDirectoryForCurrentUser.path, homeDirectory: "/")
        let normalizedActiveHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: "/")
        let isHermeticSandboxHome = (normalizedActiveHome != realUserHome)

        for vault in vaults where vault.mode != .disabled {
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
                if vault.isAgentWorkspace {
                    workspaceRoots.insert(norm)
                } else {
                    configuredVaultPaths.insert(norm)
                }
                let watchTargets = PolicyEngine.watchTargets(for: vault, normalizedPath: norm, homeDirectory: homeDirectory)
                for target in watchTargets {
                    if !prefixes.contains(target) {
                        prefixes.append(target)
                    }
                    if fm.fileExists(atPath: target) {
                        attachVNodeWatcherLocked(path: target, onDetection: onDetection)
                    } else {
                        notYetInstalledPaths.insert(target)
                    }
                    if !vault.isAgentWorkspace && (resolved.hasSuffix("/.gnupg") || target.hasSuffix("/.gnupg")) {
                        let keys = (target as NSString).appendingPathComponent("private-keys-v1.d")
                        if fm.fileExists(atPath: keys) {
                            attachVNodeWatcherLocked(path: keys, onDetection: onDetection)
                        } else {
                            notYetInstalledPaths.insert(keys)
                        }
                    }
                }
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
        publishWatcherCounts()
        watchedCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: prefixes)
        // Force a fresh FD & policy pass across all user PIDs whenever watched vaults or modes change
        pidStateCache.removeAll()
        activeOpenProcessFiles.removeAll()
    }

    private func attachNewVaultPathsLocked(onDetection: @escaping DetectionCallback) {
        var topologyChanged = false
        var existsBuf = stat()
        for path in notYetInstalledPaths where lstat(path, &existsBuf) == 0 || FileManager.default.fileExists(atPath: path) {
            notYetInstalledPaths.remove(path)
            attachVNodeWatcherLocked(path: path, onDetection: onDetection)
            topologyChanged = true
        }
        if refreshCanonicalVaultTargetsLocked(onDetection: onDetection) {
            topologyChanged = true
        }
        if topologyChanged {
            watchedCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: watchedPrefixes)
            lifecycleMonitor.updateVaults(activeVaults, homeDirectory: activeHomeDirectory)
            lifecycleMonitor.addWatchedSocketPaths(watchedPrefixes)
            onWatchedTopologyChanged?()
        }
    }

    @discardableResult
    private func refreshCanonicalVaultTargetsLocked(onDetection: @escaping DetectionCallback) -> Bool {
        var addedAny = false
        let fm = FileManager.default
        for basePath in configuredVaultPaths {
            var st = stat()
            if vnodeSources[basePath] == nil, (lstat(basePath, &st) == 0 || fm.fileExists(atPath: basePath)) {
                notYetInstalledPaths.remove(basePath)
                attachVNodeWatcherLocked(path: basePath, onDetection: onDetection)
                addedAny = true
            }
            guard let canon = PolicyEngine.canonicalVaultTargetPath(
                forNormalizedPath: basePath,
                homeDirectory: activeHomeDirectory
            ) else {
                continue
            }
            if !watchedPrefixes.contains(canon) {
                watchedPrefixes.append(canon)
                addedAny = true
            }
            if vnodeSources[canon] == nil && fm.fileExists(atPath: canon) {
                attachVNodeWatcherLocked(path: canon, onDetection: onDetection)
                addedAny = true
            }
            if basePath.hasSuffix("/.gnupg") || canon.hasSuffix("/.gnupg") {
                let keys = (canon as NSString).appendingPathComponent("private-keys-v1.d")
                if vnodeSources[keys] == nil && fm.fileExists(atPath: keys) {
                    attachVNodeWatcherLocked(path: keys, onDetection: onDetection)
                }
            }
        }
        return addedAny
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

        let mask: DispatchSource.FileSystemEvent = [.write, .extend, .attrib, .rename, .delete, .link, .revoke]
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: mask, queue: monitorQueue)
        source.setEventHandler { [weak self] in
            guard let self, let current = self.vnodeSources[path], current.handle == UInt(fd) else { return }
            if !current.data.isDisjoint(with: [.rename, .delete, .revoke]) {
                current.cancel()
                self.vnodeSources.removeValue(forKey: path)
                self.reconcileRenamedOrDeletedVaultPathLocked(path: path, onDetection: onDetection)
                self.publishWatcherCounts()
            }
            // Coalesce rapid bursts of SQLite/LevelDB writes so active browsers don't trigger 30 scans/sec
            self.scheduleCoalescedVNodeScanLocked(onDetection: onDetection)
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
        let changed = self.refreshCanonicalVaultTargetsLocked(onDetection: onDetection)
        if changed {
            self.watchedCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: self.watchedPrefixes)
            self.lifecycleMonitor.updateVaults(self.activeVaults, homeDirectory: self.activeHomeDirectory)
            self.lifecycleMonitor.addWatchedSocketPaths(self.watchedPrefixes)
            self.onWatchedTopologyChanged?()
        }
        if self.unavailablePaths.contains(path) {
            // Cover two-step `mv dir moved && ln -s moved dir` where `.rename` fires microseconds before `symlink()`
            self.monitorQueue.asyncAfter(deadline: .now() + .milliseconds(60)) { [weak self] in
                guard let self, self.isRunning, self.unavailablePaths.contains(path) else { return }
                self.attachVNodeWatcherLocked(path: path, onDetection: onDetection)
                if !self.unavailablePaths.contains(path)
                    && self.refreshCanonicalVaultTargetsLocked(onDetection: onDetection) {
                    self.watchedCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: self.watchedPrefixes)
                    self.lifecycleMonitor.updateVaults(self.activeVaults, homeDirectory: self.activeHomeDirectory)
                    self.lifecycleMonitor.addWatchedSocketPaths(self.watchedPrefixes)
                    self.onWatchedTopologyChanged?()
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
        if !notYetInstalledPaths.isEmpty {
            attachNewVaultPathsLocked(onDetection: onDetection)
            publishWatcherCounts()
        }

        // Periodically refresh active `SSH_AUTH_SOCK` sockets (~14s) in case `ssh-agent` or `gpg-agent --enable-ssh` started mid-session
        if sshVaultEnabled && (scanTickCounter & 15) == 0 {
            let discoveredSockets = ProcessInspector.discoverActiveSSHAgentSockets(homeDirectory: activeHomeDirectory)
            var addedNewSocket = false
            for sock in discoveredSockets where !watchedPrefixes.contains(sock) {
                watchedPrefixes.append(sock)
                addedNewSocket = true
            }
            if addedNewSocket {
                watchedCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: watchedPrefixes)
                lifecycleMonitor.addWatchedSocketPaths(discoveredSockets)
            }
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
        if !seenCLIEvents.isEmpty {
            seenCLIEvents = seenCLIEvents.filter { entry in
                guard let bar = entry.firstIndex(of: "|"),
                      let entryPID = Int32(entry[..<bar]) else { return false }
                return allPIDSet.contains(entryPID)
            }
        }

        var descriptorBuffer = ProcessInspector.DescriptorBuffer()
        let selfPID = getpid()
        let currentlyHeldPIDs = ProcessInterceptor.shared.currentlyHeldPIDs()
        let kernelBlocking = endpointSecurityStatus.isKernelBlockingActive
        let initialScan = healthLock.withLock { health.lastScan == nil }
        let cPrefixes = watchedCPrefixes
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

            // Syscall-Delta Fast Path:
            // If this process executed ZERO Unix syscalls (`open`/`openat`/`close`/`dup`/`execve`) since our last scan,
            // its open file descriptor table and executable image are guaranteed unchanged — skip all FD/path syscalls!
            if !kernelBlocking,
               let prev = previous,
               sameProcessInstance,
               prev.cliChecked,
               stamp.unixSyscalls >= 0,
               prev.unixSyscalls == stamp.unixSyscalls {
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
                    transferDestCPrefixes: destCPrefixes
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

                for rawPath in candidates.vaultPaths {
                    let normPath = resolveWatchedVaultPath(rawPath)
                    guard matchesWatchedPrefix(normPath) else { continue }

                    let openKey = "\(pid)|\(activeImageToken)|\(normPath)"
                    pidOpenVaultKeys.insert(openKey)
                    let isAlreadyOpenInThisScan = !currentScanOpenFiles.insert(openKey).inserted
                    if isAlreadyOpenInThisScan {
                        continue
                    }

                    let wasAlreadyOpenBefore = sameExecutableImage && activeOpenProcessFiles.contains(openKey)
                    let effectiveWritableDests = readableSources.contains(normPath)
                        ? (wasAlreadyOpenBefore ? newDestinations : allDestinations) : []
                    if wasAlreadyOpenBefore && effectiveWritableDests.isEmpty { continue }

                    if inspectedActor == nil {
                        inspectedActor = processInspector.inspectProcess(pid: pid)
                    }
                    if let actor = inspectedActor {
                        if !wasAlreadyOpenBefore { self.lifecycleMonitor.recordHandledPathAccess(normPath) }
                        let isAgentSock = ProcessInspector.isSSHAgentSocketPath(normPath, homeDirectory: self.activeHomeDirectory)
                        _ = onDetection(
                            actor,
                            normPath,
                            isAgentSock ? "connects" : "open file observed",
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
                let cliKey = "\(pid)|\(execPath)"
                if !seenCLIEvents.contains(cliKey) {
                    let last = ProcessInspector.fastLastPathComponent(execPath)
                    let cliGuardBinaries: Set<String> = [
                        "security", "osascript", "gpg", "gpg2", "op", "lldb", "gcore", "mdfind",
                        "ssh", "ssh-add", "scp", "sftp"
                    ]
                    if cliGuardBinaries.contains(last) {
                        seenCLIEvents.insert(cliKey)
                        if inspectedActor == nil {
                            inspectedActor = processInspector.inspectProcess(pid: pid)
                        }
                        if let actor = inspectedActor {
                            _ = onDetection(actor, execPath, "executes", "CLI Guard", false, nil, false, [])
                        }
                    }
                }
            }

            pidStateCache[pid] = CachedPIDState(
                startSec: stamp.startSec,
                startUsec: stamp.startUsec,
                unixSyscalls: stamp.unixSyscalls,
                imageToken: didResolveImageToken ? currentImageToken : (pidOpenVaultKeys.isEmpty ? "" : (previous?.imageToken ?? "")),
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
                || (forDisplay && base.hasSuffix(".storedata"))
                || base.contains(".keychain")
                || Self.extensionlessChromiumDBs.contains(baseName) {
                return base
            }
        }
        return path
    }

    /// Normalizes a candidate open-FD path while preserving any path that directly matches an explicit single-file vault
    /// (such as a custom vault protecting `secret-journal` or `backup.sqlite-wal`), preventing sidecar stripping from
    /// dropping monitored descriptors outside directory vaults (CWE-863).
    private func resolveWatchedVaultPath(_ rawPath: String) -> String {
        let rawNorm = PolicyEngine.normalizePath(rawPath, homeDirectory: "")
        if watchedPrefixes.contains(rawNorm) {
            return rawNorm
        }
        let canonical = Self.canonicalizeSQLiteSidecar(rawNorm)
        if canonical != rawNorm && !matchesWatchedPrefix(canonical) && matchesWatchedPrefix(rawNorm) {
            return rawNorm
        }
        return canonical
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

    /// Lightweight live executable-image token (`<execPath>#<kernelCDHash>` or `<execPath>#<dev:ino:mtime>`)
    /// queried only for processes holding open vault FDs so retaining an open descriptor across `execve()` into a new
    /// or modified executable immediately invalidates FD deduplication and triggers full policy re-evaluation (CWE-863).
    private static func liveExecutableImageToken(for pid: Int32) -> String {
        let execPath = ProcessInspector.executablePath(for: pid) ?? ""
        if let kernelID = CodeSignatureInspector.queryLiveKernelCodeIdentity(pid: pid) {
            return "\(execPath)#\(kernelID.cdHashHex)"
        }
        var reg = proc_regionwithpathinfo()
        let regionSize = Int32(MemoryLayout<proc_regionwithpathinfo>.size)
        if proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, 0, &reg, regionSize) == regionSize {
            let vstat = reg.prp_vip.vip_vi.vi_stat
            return "\(execPath)#\(vstat.vst_dev):\(vstat.vst_ino):\(vstat.vst_mtime):\(vstat.vst_mtimensec)"
        }
        return execPath
    }

    private func matchesWatchedPrefix(_ path: String) -> Bool {
        for prefix in watchedPrefixes {
            if PolicyEngine.pathMatchesVaultPrefix(path, vaultPrefix: prefix) {
                return true
            }
        }
        return false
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
        let safariDir = (homeDirectory as NSString).appendingPathComponent("Library/Safari")
        guard fm.fileExists(atPath: safariDir) else {
            // If Safari directory has never been created, check ~/Library/Application Support/com.apple.TCC
            let tccDir = "/Library/Application Support/com.apple.TCC"
            return (try? fm.contentsOfDirectory(atPath: tccDir)) != nil
        }
        return (try? fm.contentsOfDirectory(atPath: safariDir)) != nil
    }
}
