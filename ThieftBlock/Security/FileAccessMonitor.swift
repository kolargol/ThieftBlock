import CoreServices
import Darwin
import Foundation

/// Multi-layered macOS real-time secrets & vault access monitor:
/// 1. Apple `EndpointSecurity` kernel pre-open authorization (`ES_EVENT_TYPE_AUTH_OPEN`) when entitled.
/// 2. XNU `kevent64(EVFILT_PROC, NOTE_FORK | NOTE_EXEC)` real-time shell/script command & symlink interceptor + APFS nanosecond `atime` sentinel.
/// 3. `kqueue` VNode watchers (`EVFILT_VNODE` via `DispatchSourceFileSystemObject` with `O_EVTONLY`) on vault directories & secret files.
/// 4. High-efficiency `libproc` process FD table (`PROC_PIDFDVNODEPATHINFO`) + `KERN_PROCARGS2` CLI scraper scanner.
public final class FileAccessMonitor: @unchecked Sendable {
    public typealias DetectionCallback = @Sendable (
        _ actor: ProcessInfoRecord,
        _ touchedPath: String,
        _ operation: String,
        _ layer: String,
        _ isPreAuthorizedKernelCall: Bool,
        _ payloadMatch: PayloadTargetMatch?
    ) -> Bool

    private let processInspector: ProcessInspector
    private let esBridge: EndpointSecurityBridge
    private let lifecycleMonitor: ProcessLifecycleMonitor
    private let monitorQueue = DispatchQueue(label: "pro.thieftblock.monitor", qos: .userInitiated)

    private var vnodeSources: [DispatchSourceFileSystemObject] = []
    private var vnodeFDs: [Int32] = []
    private var scanTimer: DispatchSourceTimer?
    private var watchedPrefixes: [String] = []
    /// Tracks active `(pid|canonicalPath)` file descriptors currently open so an unclosed FD
    /// (including FDs held open by long-running browsers or SIGSTOP-frozen processes) triggers ONLY on rising edge.
    private var activeOpenProcessFiles: Set<String> = []
    /// Cooldown for allowed owner re-opens so routine background SQLite transactions don't flood the live log.
    private var allowedReopenCooldown: [String: Date] = [:]
    private var seenCLIEvents: Set<Int32> = []
    private var isRunning = false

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
        self.hasFullDiskAccess = Self.probeFullDiskAccess()
    }

    deinit {
        stop()
    }

    public func refreshFullDiskAccessStatus() -> Bool {
        let status = Self.probeFullDiskAccess()
        hasFullDiskAccess = status
        return status
    }

    public func start(
        vaults: [ProtectedVault],
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        shouldPreemptivelyFreeze: ProcessLifecycleMonitor.PreExecFreezeCheck? = nil,
        onDetection: @escaping DetectionCallback
    ) {
        // Pre-warm Security.framework signature cache for common CLI binaries off the main thread
        Task.detached(priority: .utility) {
            CodeSignatureInspector.shared.prewarmCommonBinaries()
        }

        monitorQueue.async { [weak self] in
            guard let self else { return }
            self.stopLocked(preserveCooldowns: true)
            self.isRunning = true
            self.hasFullDiskAccess = Self.probeFullDiskAccess(homeDirectory: homeDirectory)
            self.updateWatchedPathsLocked(vaults: vaults, homeDirectory: homeDirectory, onDetection: onDetection)

            // 1. Attempt EndpointSecurity kernel pre-open hook
            self.endpointSecurityStatus = self.esBridge.start { [weak self] pid, path in
                guard let self else { return true }
                guard self.matchesWatchedPrefix(path) else { return true }
                guard let actor = self.processInspector.inspectProcess(pid: pid) else { return true }
                return onDetection(actor, path, "opens", "EndpointSecurity", true, nil)
            }

            // 2. Start real-time XNU EVFILT_PROC fork/exec interceptor & APFS nanosecond atime sentinel
            if !self.endpointSecurityStatus.isKernelBlockingActive {
                self.lifecycleMonitor.start(
                    vaults: vaults,
                    homeDirectory: homeDirectory,
                    shouldPreemptivelyFreeze: shouldPreemptivelyFreeze,
                    onExecOrPayload: { actor, payloadMatch in
                        if let match = payloadMatch {
                            return onDetection(
                                actor,
                                match.matchedPath,
                                match.isScriptBodyMatch ? "scripts" : "reads",
                                "EVFILT_PROC/Exec",
                                false,
                                match
                            )
                        } else {
                            return onDetection(actor, actor.executablePath, "executes", "CLI Guard", false, nil)
                        }
                    },
                    onAtimeSecretRead: { actor, touchedPath in
                        _ = onDetection(actor, touchedPath, "reads", "APFS Atime Sentinel", false, nil)
                    }
                )
            }

            // 3. Start user-space libproc FD + CLI threat scanner (runs when ES kernel hook isn't active,
            //    and always monitors CLI attacks like `security find-generic-password` & `osascript`)
            let timer = DispatchSource.makeTimerSource(queue: self.monitorQueue)
            timer.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(450), leeway: .milliseconds(80))
            timer.setEventHandler { [weak self] in
                self?.performProcessScanLocked(onDetection: onDetection)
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

    public func recordAllowedPathAccess(_ path: String) {
        lifecycleMonitor.recordHandledPathAccess(path)
    }

    public func stop() {
        monitorQueue.sync {
            stopLocked(preserveCooldowns: false)
        }
    }

    // MARK: - Internal Monitoring Mechanics

    private func stopLocked(preserveCooldowns: Bool = false) {
        isRunning = false
        scanTimer?.cancel()
        scanTimer = nil

        for src in vnodeSources {
            src.cancel()
        }
        vnodeSources.removeAll()
        vnodeFDs.removeAll()

        esBridge.stop()
        lifecycleMonitor.stop()
        endpointSecurityStatus = .disabled
        if !preserveCooldowns {
            activeOpenProcessFiles.removeAll()
            allowedReopenCooldown.removeAll()
        }
        seenCLIEvents.removeAll()
    }

    private func updateWatchedPathsLocked(
        vaults: [ProtectedVault],
        homeDirectory: String,
        onDetection: @escaping DetectionCallback
    ) {
        for src in vnodeSources {
            src.cancel()
        }
        vnodeSources.removeAll()
        vnodeFDs.removeAll()

        var prefixes: [String] = []
        let fm = FileManager.default

        for vault in vaults where vault.mode != .disabled {
            for resolved in vault.resolvedPaths(homeDirectory: homeDirectory) {
                let norm = PolicyEngine.normalizePath(resolved, homeDirectory: homeDirectory)
                if !prefixes.contains(norm) {
                    prefixes.append(norm)
                }
                if fm.fileExists(atPath: resolved) {
                    attachVNodeWatcherLocked(path: resolved, onDetection: onDetection)
                }
            }
        }
        watchedPrefixes = prefixes
    }

    private func attachVNodeWatcherLocked(path: String, onDetection: @escaping DetectionCallback) {
        // Guard against opening too many FDs
        guard vnodeSources.count < 64 else { return }
        let fd = open(path, O_EVTONLY)
        guard fd >= 0 else { return }

        let mask: DispatchSource.FileSystemEvent = [.write, .extend, .attrib, .rename, .delete, .link]
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: mask, queue: monitorQueue)
        source.setEventHandler { [weak self] in
            // Immediate scan when any protected vnode changes or gets touched
            self?.performProcessScanLocked(onDetection: onDetection)
        }
        source.setCancelHandler {
            close(fd)
        }
        vnodeFDs.append(fd)
        vnodeSources.append(source)
        source.resume()
    }

    private func performProcessScanLocked(onDetection: @escaping DetectionCallback) {
        guard isRunning, !watchedPrefixes.isEmpty else { return }

        let now = Date()
        if allowedReopenCooldown.count > 512 {
            allowedReopenCooldown = allowedReopenCooldown.filter { now.timeIntervalSince($0.value) < 900.0 }
        }

        let pids = ProcessInspector.listUserPIDs()
        let activePIDSet = Set(pids)
        seenCLIEvents = seenCLIEvents.intersection(activePIDSet)

        let currentlyHeldPIDs = ProcessInterceptor.shared.currentlyHeldPIDs()
        var currentScanOpenFiles: Set<String> = []

        for pid in pids {
            // A. Fast open-FD vnode scan (when kernel EndpointSecurity pre-open auth isn't active)
            if !endpointSecurityStatus.isKernelBlockingActive {
                // If this PID is already frozen via SIGSTOP awaiting user input, keep its open entries latched
                // and never re-emit duplicate notifications while suspended.
                if currentlyHeldPIDs.contains(pid) {
                    let prefix = "\(pid)|"
                    for key in activeOpenProcessFiles where key.hasPrefix(prefix) {
                        currentScanOpenFiles.insert(key)
                    }
                    continue
                }

                let openPaths = ProcessInspector.openFilePaths(for: pid)
                var inspectedActor: ProcessInfoRecord?

                for rawPath in openPaths {
                    let normPath = Self.canonicalizeSQLiteSidecar(
                        PolicyEngine.normalizePath(rawPath, homeDirectory: "")
                    )
                    guard matchesWatchedPrefix(normPath) else { continue }

                    let openKey = "\(pid)|\(normPath)"
                    let isAlreadyOpenInThisScan = !currentScanOpenFiles.insert(openKey).inserted
                    if isAlreadyOpenInThisScan {
                        continue
                    }

                    // Rising-edge trigger only: skip if this PID already held this canonical file open in previous tick
                    if activeOpenProcessFiles.contains(openKey) {
                        continue
                    }

                    // Suppress noisy close+reopen churn for already-verified allowed owner reads within 60s
                    // Keyed by executablePath (rather than transient XPC PID) so short-lived Apple XPC helpers don't spam the log.
                    if inspectedActor == nil {
                        inspectedActor = processInspector.inspectProcess(pid: pid)
                    }
                    if let actor = inspectedActor {
                        let cooldownKey = "\(actor.executablePath)|\(normPath)"
                        if let lastAllowed = allowedReopenCooldown[cooldownKey], now.timeIntervalSince(lastAllowed) < 900.0 {
                            self.lifecycleMonitor.recordHandledPathAccess(normPath)
                            continue
                        }
                        self.lifecycleMonitor.recordHandledPathAccess(normPath)
                        let wasAllowed = onDetection(actor, normPath, "reads", "VNode/libproc", false, nil)
                        if wasAllowed {
                            allowedReopenCooldown[cooldownKey] = now
                        }
                    }
                }
            }

            // B. Command-line infostealer check (`security find-generic-password`, `osascript`)
            if !seenCLIEvents.contains(pid),
               !currentlyHeldPIDs.contains(pid),
               let execPath = ProcessInspector.executablePath(for: pid) {
                let last = URL(fileURLWithPath: execPath).lastPathComponent
                if last == "security" || last == "osascript" {
                    seenCLIEvents.insert(pid)
                    if let actor = processInspector.inspectProcess(pid: pid) {
                        _ = onDetection(actor, execPath, "executes", "CLI Guard", false, nil)
                    }
                }
            }
        }

        if !endpointSecurityStatus.isKernelBlockingActive {
            activeOpenProcessFiles = currentScanOpenFiles
        }
    }

    /// Collapses SQLite `-wal`, `-shm`, `-journal`, and `-lock` companion descriptors onto the primary database path
    /// so a single SQLite connection produces one clean log entry instead of four redundant sidecar entries.
    public static func canonicalizeSQLiteSidecar(_ path: String) -> String {
        if path.hasSuffix("-journal") {
            return String(path.dropLast("-journal".count))
        }
        let suffixes = ["-wal", "-shm", "-lock"]
        let extensionlessChromiumDBs = ["Cookies", "Login Data", "Web Data", "DIPS", "Trust Tokens", "QuotaManager", "History", "Favicons", "Shortcuts"]
        for suffix in suffixes where path.hasSuffix(suffix) {
            let base = String(path.dropLast(suffix.count))
            let baseName = URL(fileURLWithPath: base).lastPathComponent
            if base.hasSuffix(".db")
                || base.hasSuffix(".sqlite")
                || base.hasSuffix(".sqlite3")
                || base.contains(".keychain")
                || extensionlessChromiumDBs.contains(baseName) {
                return base
            }
        }
        return path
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
        let safariDir = (homeDirectory as NSString).appendingPathComponent("Library/Safari")
        let fm = FileManager.default
        guard fm.fileExists(atPath: safariDir) else {
            // If Safari directory has never been created, check ~/Library/Application Support/com.apple.TCC
            let tccDir = "/Library/Application Support/com.apple.TCC"
            return (try? fm.contentsOfDirectory(atPath: tccDir)) != nil
        }
        return (try? fm.contentsOfDirectory(atPath: safariDir)) != nil
    }
}
