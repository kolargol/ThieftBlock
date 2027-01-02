import Darwin
import Foundation

/// Real-time XNU `kevent64(EVFILT_PROC, NOTE_FORK | NOTE_EXEC | NOTE_EXIT)` process-tree monitor
/// paired with an APFS nanosecond `st_atimespec` sentinel for discrete credential files.
///
/// Notifications race the target process. Access-time changes can suggest a past read, not identify its actor.
public final class ProcessLifecycleMonitor: @unchecked Sendable {
    /// Ultra-fast (<30 µs) synchronous pre-check invoked BEFORE `SecStaticCodeCheckValidity` or ancestry walking.
    /// Returning `true` requests `SIGSTOP`; a fast reader may already have produced output.
    public typealias PreExecFreezeCheck = @Sendable (
        _ pid: Int32,
        _ executablePath: String,
        _ processName: String,
        _ arguments: [String],
        _ matchedVaultPaths: [String]
    ) -> Bool

    /// Returns `true` when the command was allowed/watched (or did not match any threat), `false` when held/stopped.
    public typealias ExecPayloadCallback = @Sendable (
        _ actor: ProcessInfoRecord,
        _ payloadMatch: PayloadTargetMatch?
    ) -> Bool

    /// Returns `true` when an inherited or subshell-opened vault file/socket descriptor was allowed/watched, `false` when held/stopped.
    public typealias OpenDescriptorCallback = @Sendable (
        _ actor: ProcessInfoRecord,
        _ rawPath: String,
        _ isReadOnlyDirectory: Bool,
        _ isSocket: Bool
    ) -> Bool

    public typealias AtimeReadCallback = @Sendable (
        _ actor: ProcessInfoRecord,
        _ touchedPath: String
    ) -> Void

    public typealias AuthorizedAtimeReaderCheck = @Sendable (
        _ actor: ProcessInfoRecord,
        _ touchedPath: String
    ) -> Bool

    private struct RecentExecEntry {
        var timestamp: Date
        var actor: ProcessInfoRecord
    }

    struct StatFingerprint: Equatable {
        let dev: dev_t
        let ino: ino_t
        let mode: mode_t
        let size: off_t
        let mtimeSec: Int
        let mtimeNsec: Int
        let ctimeSec: Int
        let ctimeNsec: Int

        init(_ st: stat) {
            self.dev = st.st_dev
            self.ino = st.st_ino
            self.mode = st.st_mode
            self.size = st.st_size
            self.mtimeSec = st.st_mtimespec.tv_sec
            self.mtimeNsec = st.st_mtimespec.tv_nsec
            self.ctimeSec = st.st_ctimespec.tv_sec
            self.ctimeNsec = st.st_ctimespec.tv_nsec
        }
    }

    struct OperandFileStamp: Equatable {
        let candidatePath: String
        let linkEntry: StatFingerprint?
        let targetFile: StatFingerprint?
    }

    /// Tracks the single `NOTE_FORK` -> trailing `NOTE_EXEC` handoff for a process generation (`CWE-696` defense).
    /// Subsequent `NOTE_EXEC` notifications (a second `execve` in the same PID) or any change to `cwd` / referenced
    /// script or operand file metadata (`dev`, `ino`, `size`, `mtime`, `ctime`) always trigger a full re-inspection.
    private struct EvaluatedExecState {
        var birthTimeMicroseconds: UInt64
        var executablePath: String
        var arguments: [String]
        var cwd: String?
        var openVaultFDPaths: [String]
        var stdinRegularFile: String?
        var operandStamps: [OperandFileStamp]
        var operandStampsSaturated: Bool
        var awaitingTrailingNoteExecFromFork: Bool
        var timestamp: Date
    }

    private let processInspector: ProcessInspector
    private let stateLock = NSLock()

    private var kq: Int32 = -1
    private var workerThread: Thread?
    private var atimeTimer: DispatchSourceTimer?
    private let atimeQueue = DispatchQueue(label: "pro.thieftblock.atime-sentinel", qos: .utility)
    private let deferredFDWatchQueue = DispatchQueue(
        label: "pro.thieftblock.deferred-fd-watch",
        qos: .userInteractive,
        attributes: .concurrent
    )
    private static let maxConcurrentDeferredFDWatches = 8
    private var activeDeferredWatchPIDs: Set<Int32> = []

    private static let shutdownWakeIdent: UInt64 = 0x5442_5354

    private var isRunning = false
    private var loopActive = false
    private var lastResync: ContinuousClock.Instant?
    private var watcherFailure = false
    private var powerSaveThrottled = false
    private var onSSHAgentLifecycleEvent: (@Sendable () -> Void)?

    func processHealth() -> MonitorHealth {
        guard stateLock.try() else { return .unknown }
        defer { stateLock.unlock() }
        guard isRunning, loopActive, !watcherFailure, !watchedPIDs.isEmpty, let lastResync else { return .degraded }
        let maxResyncGap: Duration = powerSaveThrottled ? .seconds(10) : .seconds(3)
        return lastResync.duration(to: .now) <= maxResyncGap ? .running : .degraded
    }
    private var watchedPIDs: Set<Int32> = []
    private var resyncTickCount: UInt64 = 0
    private var evaluatedExecStates: [Int32: EvaluatedExecState] = [:]
    private var watchedPrefixes: [String] = []
    private var watchedCPrefixes: [[UInt8]] = []
    private var watchedFlatPrefixTable = ProcessInspector.WatchedCPrefixFlatTable()
    private var activeVaults: [ProtectedVault] = []
    private var homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path

    // APFS nanosecond access-time tracking for discrete shell/canary/custom secret files
    private var trackedAtimeFiles: [String] = []
    private var customAtimeFiles: Set<String> = []
    private var lastObservedAtimeNS: [String: Int64] = [:]
    private var recentlyHandledPaths: [String: Date] = [:]
    private var recentExecRing: [RecentExecEntry] = []

    public init(processInspector: ProcessInspector = .shared) {
        self.processInspector = processInspector
    }

    deinit {
        stop()
    }

    public func start(
        vaults: [ProtectedVault],
        homeDirectory: String,
        shouldPreemptivelyFreeze: PreExecFreezeCheck? = nil,
        isAuthorizedAtimeReader: AuthorizedAtimeReaderCheck? = nil,
        onSSHAgentLifecycleEvent: (@Sendable () -> Void)? = nil,
        onOpenDescriptor: OpenDescriptorCallback? = nil,
        onExecOrPayload: @escaping ExecPayloadCallback,
        onAtimeSecretRead: @escaping AtimeReadCallback
    ) {
        stop()

        let newKq = kqueue()
        guard newKq >= 0 else { return }

        // Register EVFILT_USER wake event so stop() can wake a long-sleeping kevent64 thread immediately (<50 µs)
        var wakeReg = kevent64_s(
            ident: Self.shutdownWakeIdent,
            filter: Int16(EVFILT_USER),
            flags: UInt16(EV_ADD | EV_CLEAR),
            fflags: 0,
            data: 0,
            udata: 0,
            ext: (0, 0)
        )
        _ = kevent64(newKq, &wakeReg, 1, nil, 0, 0, nil)

        stateLock.lock()
        self.kq = newKq
        self.isRunning = true
        self.resyncTickCount = 0
        self.homeDirectory = homeDirectory
        self.onSSHAgentLifecycleEvent = onSSHAgentLifecycleEvent
        let throttled = self.powerSaveThrottled
        updateVaultConfigLocked(vaults: vaults, homeDirectory: homeDirectory)
        stateLock.unlock()

        // Pre-warm the `.userInteractive` deferred open-FD watcher pool so the first shell fork avoids pthread spawn latency.
        deferredFDWatchQueue.async {}

        // Seed EVFILT_PROC watchers on all currently running same-UID processes (Terminal, zsh, bash, IDEs, agents)
        attachWatchersToExistingUserProcesses(kq: newKq)

        let thread = Thread { [weak self] in
            self?.runKeventLoop(
                kq: newKq,
                shouldPreemptivelyFreeze: shouldPreemptivelyFreeze,
                onOpenDescriptor: onOpenDescriptor,
                onExecOrPayload: onExecOrPayload
            )
        }
        thread.name = "pro.thieftblock.evfilt-proc"
        thread.qualityOfService = .userInteractive
        self.workerThread = thread
        thread.start()

        // Lightweight top-level PID delta resync (1 syscall when idle) every 400ms + APFS atime sentinel every 1.2s
        // (throttled to 2.4s with 600ms coalescing leeway during display sleep / DarkWake while EVFILT_PROC stays instant).
        let timer = DispatchSource.makeTimerSource(queue: atimeQueue)
        Self.scheduleAtimeTimer(timer, throttled: throttled)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            let activeKq = self.isRunning ? self.kq : -1
            let isThrottled = self.powerSaveThrottled
            self.resyncTickCount &+= 1
            let tick = self.resyncTickCount
            self.stateLock.unlock()

            if activeKq >= 0 {
                self.attachWatchersToExistingUserProcesses(kq: activeKq, tick: tick)
            }
            if isThrottled || (tick % 3) == 1 {
                if activeKq >= 0 {
                    self.pruneExecCaches(now: Date())
                }
                self.pollSecretFileAtimes(
                    isAuthorizedAtimeReader: isAuthorizedAtimeReader,
                    onAtimeSecretRead: onAtimeSecretRead
                )
            }
        }
        self.atimeTimer = timer
        timer.resume()
    }

    private static func scheduleAtimeTimer(_ timer: DispatchSourceTimer, throttled: Bool) {
        if throttled {
            timer.schedule(deadline: .now() + .milliseconds(600), repeating: .milliseconds(2400), leeway: .milliseconds(600))
        } else {
            timer.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(400), leeway: .milliseconds(80))
        }
    }

    public func setPowerSaveThrottled(_ throttled: Bool) {
        stateLock.lock()
        let changed = (powerSaveThrottled != throttled)
        powerSaveThrottled = throttled
        stateLock.unlock()
        guard changed else { return }
        atimeQueue.async { [weak self] in
            guard let self, let timer = self.atimeTimer else { return }
            Self.scheduleAtimeTimer(timer, throttled: throttled)
        }
    }

    public func updateVaults(_ vaults: [ProtectedVault], homeDirectory: String) {
        stateLock.lock()
        self.homeDirectory = homeDirectory
        updateVaultConfigLocked(vaults: vaults, homeDirectory: homeDirectory)
        stateLock.unlock()
    }

    public func addWatchedSocketPaths(_ socketPaths: [String]) {
        stateLock.lock()
        var changed = false
        for sock in socketPaths where !watchedPrefixes.contains(sock) {
            watchedPrefixes.append(sock)
            changed = true
        }
        if changed {
            watchedCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: watchedPrefixes)
            watchedFlatPrefixTable = ProcessInspector.WatchedCPrefixFlatTable(cPrefixes: watchedCPrefixes)
        }
        stateLock.unlock()
    }

    /// Marks `path` as already handled by `NOTE_EXEC`, `libproc` FD detection, or user Allow resume so the APFS
    /// `atime` sentinel does not emit a duplicate event for the same read. Blocked/held accesses refresh `lastObservedAtimeNS`
    /// without opening a 3.2s `recentlyHandledPaths` suppression window (`CWE-693`).
    public func recordHandledPathAccess(_ rawPath: String, permitted: Bool = true) {
        let norm = PolicyEngine.normalizePath(rawPath, homeDirectory: homeDirectory)
        stateLock.lock()
        if permitted {
            recentlyHandledPaths[norm] = Date()
        }
        if let ns = Self.readFileAtimeNanoseconds(norm) {
            lastObservedAtimeNS[norm] = ns
        }
        stateLock.unlock()
    }

    public func stop() {
        stateLock.lock()
        let wasRunning = isRunning
        isRunning = false
        loopActive = false
        lastResync = nil
        watcherFailure = false
        let oldKq = kq
        kq = -1
        watchedPIDs.removeAll()
        activeDeferredWatchPIDs.removeAll()
        evaluatedExecStates.removeAll()
        recentExecRing.removeAll()
        recentlyHandledPaths.removeAll()
        lastObservedAtimeNS.removeAll()
        trackedAtimeFiles.removeAll()
        customAtimeFiles.removeAll()
        watchedPrefixes.removeAll()
        watchedCPrefixes.removeAll()
        watchedFlatPrefixTable = ProcessInspector.WatchedCPrefixFlatTable()
        activeVaults.removeAll()
        onSSHAgentLifecycleEvent = nil
        stateLock.unlock()

        atimeTimer?.cancel()
        atimeTimer = nil

        if wasRunning && oldKq >= 0 {
            var wake = kevent64_s(
                ident: Self.shutdownWakeIdent,
                filter: Int16(EVFILT_USER),
                flags: 0,
                fflags: UInt32(NOTE_TRIGGER),
                data: 0,
                udata: 0,
                ext: (0, 0)
            )
            _ = kevent64(oldKq, &wake, 1, nil, 0, 0, nil)
            close(oldKq)
        }
        workerThread?.cancel()
        workerThread = nil
    }

    // MARK: - XNU EVFILT_PROC Real-Time Event Loop

    private static let procFilterFlags: UInt32 =
        UInt32(bitPattern: NOTE_FORK) | UInt32(bitPattern: NOTE_EXEC) | NOTE_EXIT

    private static let preFreezeCLICandidateNames: Set<String> = [
        "aws", "az", "gh", "gcloud",
        "security", "osascript", "gpg", "gpg2", "op", "git", "git-credential-osxkeychain", "sftp",
        "lldb", "gdb", "gcore", "frida", "frida-trace", "dtrace", "vmmap", "heap",
        "mdfind", "find", "grep", "egrep", "fgrep", "rg", "tmutil", "mount_apfs",
        "nc", "ncat", "netcat", "socat", "curl",
        "expect", "tclsh", "tclsh8.5", "wish", "jsc", "jjs", "swift", "m4", "ed", "ex"
    ]

    /// Incremental PID delta watcher: performs ONE `proc_listpids` syscall and only calls `proc_pidinfo` on
    /// genuinely new unseen PIDs (`0` `proc_pidinfo` syscalls when the system is idle).
    private func attachWatchersToExistingUserProcesses(kq: Int32, tick: UInt64 = 1) {
        let myUID = getuid()
        let rawPIDs = ProcessInspector.candidatePIDs(uid: myUID)
        guard !rawPIDs.isEmpty else { return }

        stateLock.lock()
        watcherFailure = false
        if (tick & 7) == 0 {
            watchedPIDs.formIntersection(rawPIDs)
        }
        let knownWatched = watchedPIDs
        stateLock.unlock()

        let selfPID = getpid()

        for pid in rawPIDs {
            guard pid > 1, pid != selfPID else { continue }
            if knownWatched.contains(pid) {
                continue
            }
            var bsd = proc_bsdinfo()
            let sz = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
            guard sz == Int32(MemoryLayout<proc_bsdinfo>.size) else { continue }
            if bsd.pbi_uid == myUID {
                registerProcWatcher(kq: kq, pid: pid)
            }
        }

        stateLock.lock()
        if isRunning && self.kq == kq {
            lastResync = .now
        }
        stateLock.unlock()
    }

    /// Returns whether the child needs first inspection, even if the kernel rejected its watcher.
    @discardableResult
    private func registerProcWatcher(kq: Int32, pid: Int32) -> Bool {
        guard kq >= 0, pid > 1, pid != getpid() else { return false }

        stateLock.lock()
        let inserted = watchedPIDs.insert(pid).inserted
        stateLock.unlock()
        guard inserted else { return false }

        var kev = kevent64_s(
            ident: UInt64(pid),
            filter: Int16(EVFILT_PROC),
            flags: UInt16(EV_ADD | EV_CLEAR),
            fflags: Self.procFilterFlags,
            data: 0,
            udata: 0,
            ext: (0, 0)
        )
        let rc = kevent64(kq, &kev, 1, nil, 0, 0, nil)
        if rc < 0 {
            let error = errno
            stateLock.lock()
            if error != ESRCH { watcherFailure = true }
            watchedPIDs.remove(pid)
            stateLock.unlock()
        }
        return true
    }

    private func runKeventLoop(
        kq: Int32,
        shouldPreemptivelyFreeze: PreExecFreezeCheck?,
        onOpenDescriptor: OpenDescriptorCallback?,
        onExecOrPayload: @escaping ExecPayloadCallback
    ) {
        let noteFork = UInt32(bitPattern: NOTE_FORK)
        let noteExec = UInt32(bitPattern: NOTE_EXEC)
        let noteExit = NOTE_EXIT

        var events = [kevent64_s](repeating: kevent64_s(), count: 64)
        stateLock.lock()
        if self.kq == kq { loopActive = true }
        stateLock.unlock()
        defer {
            stateLock.lock()
            if self.kq == kq && !Thread.current.isCancelled { loopActive = false }
            stateLock.unlock()
        }

        while !Thread.current.isCancelled {
            stateLock.lock()
            let active = isRunning && self.kq == kq
            stateLock.unlock()
            if !active { break }

            // Sleep up to 5s between kernel events (0% idle CPU); stop() wakes instantly via EVFILT_USER
            var timeout = timespec(tv_sec: 5, tv_nsec: 0)
            let count = events.withUnsafeMutableBufferPointer { buf in
                kevent64(kq, nil, 0, buf.baseAddress, Int32(buf.count), 0, &timeout)
            }

            if count < 0 {
                if errno == EINTR { continue }
                break
            }

            var shouldBreak = false
            for idx in 0..<Int(count) {
                let ev = events[idx]
                if ev.filter == Int16(EVFILT_USER) {
                    shouldBreak = true
                    break
                }
                if (ev.flags & UInt16(EV_ERROR)) != 0 {
                    continue
                }
                let pid = Int32(ev.ident)
                let fflags = ev.fflags

                if (fflags & noteFork) != 0 {
                    // NOTE_FORK identifies the parent. Do not poll an older interactive shell
                    // sibling for an exec while the newly forked reader runs uninspected.
                    var children = ProcessInspector.listChildPIDs(of: pid).filter {
                        registerProcWatcher(kq: kq, pid: $0)
                    }
                    if children.isEmpty {
                        // Child publication and the periodic watcher resync can race NOTE_FORK.
                        // Retry once, including children already registered by the resync.
                        let visible = ProcessInspector.listChildPIDs(of: pid)
                        children = visible.filter { registerProcWatcher(kq: kq, pid: $0) }
                        if children.isEmpty { children = visible }
                    }
                    for childPID in children {
                        inspectLiveProcess(
                            pid: childPID,
                            isForkEvent: true,
                            shouldPreemptivelyFreeze: shouldPreemptivelyFreeze,
                            onOpenDescriptor: onOpenDescriptor,
                            onExecOrPayload: onExecOrPayload
                        )
                    }
                }

                if (fflags & noteExec) != 0 {
                    inspectLiveProcess(
                        pid: pid,
                        isForkEvent: false,
                        shouldPreemptivelyFreeze: shouldPreemptivelyFreeze,
                        onOpenDescriptor: onOpenDescriptor,
                        onExecOrPayload: onExecOrPayload
                    )
                }

                if (fflags & noteExit) != 0 {
                    stateLock.lock()
                    watchedPIDs.remove(pid)
                    evaluatedExecStates.removeValue(forKey: pid)
                    stateLock.unlock()
                }
            }
            if shouldBreak { break }
        }
    }

    private static func isGUIBundleOrSystemDaemonPath(_ execPath: String) -> Bool {
        execPath.contains(".app/Contents/")
            || execPath.hasPrefix("/System/Library/")
            || execPath.hasPrefix("/usr/libexec/")
    }

    private static let sshAgentHostProcessNames: Set<String> = [
        "ssh-agent", "gpg-agent", "com.maxgoedjen.Secretive.SecretAgent", "1Password"
    ]

    private static func isShellHistoryPath(_ rawPath: String, homeDirectory: String) -> Bool {
        let normHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let norm = PolicyEngine.normalizePath(rawPath, homeDirectory: normHome)
        let name = ProcessInspector.fastLastPathComponent(norm)
        if name.hasSuffix("_history") || name.hasSuffix(".history") || name.hasSuffix(".historynew") || name == "fish_history" {
            return true
        }
        return norm.contains("/.zsh_sessions/") || norm.contains("/.bash_sessions/")
    }

    /// Drops `fd >= 3` internal `shell.history` descriptors inherited by a non-exec'd forked subshell from its
    /// interactive parent shell (`ppid`), while retaining all `FD 0..2` redirections (`$(< ~/.zsh_history)`) and all
    /// non-history protected vaults (`~/.ssh`, `~/.aws`, browsers, keychains, custom vaults).
    private static func filterInheritedParentHistoryDescriptors(
        _ candidates: ProcessInspector.OpenDescriptorCandidates,
        childPID: Int32,
        cPrefixes: [[UInt8]],
        homeDirectory: String
    ) -> ProcessInspector.OpenDescriptorCandidates {
        guard !candidates.vaultPaths.isEmpty else { return candidates }
        var bsd = proc_bsdinfo()
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        let parentPID: Int32 = (proc_pidinfo(childPID, PROC_PIDTBSDINFO, 0, &bsd, bsdSize) == bsdSize)
            ? Int32(bsd.pbi_ppid) : 0
        var parentOpenPaths: Set<String>?

        var filtered = ProcessInspector.OpenDescriptorCandidates()
        filtered.writableTransferPaths = candidates.writableTransferPaths
        for (idx, rawPath) in candidates.vaultPaths.enumerated() {
            let fdNum = idx < candidates.fdNumbers.count ? candidates.fdNumbers[idx] : 0
            if fdNum >= 3, parentPID > 1, isShellHistoryPath(rawPath, homeDirectory: homeDirectory) {
                if parentOpenPaths == nil {
                    parentOpenPaths = Set(ProcessInspector.openCandidateVaultPaths(for: parentPID, cPrefixes: cPrefixes))
                }
                if parentOpenPaths?.contains(rawPath) == true {
                    continue
                }
            }
            let newIdx = filtered.vaultPaths.count
            if candidates.readOnlyDirectoryIndices.contains(idx) {
                filtered.readOnlyDirectoryIndices.insert(newIdx)
            }
            if candidates.socketIndices.contains(idx) {
                filtered.socketIndices.insert(newIdx)
            }
            filtered.vaultPaths.append(rawPath)
            filtered.fdNumbers.append(fdNum)
        }
        return filtered
    }

    private func inspectLiveProcess(
        pid: Int32,
        isForkEvent: Bool,
        shouldPreemptivelyFreeze: PreExecFreezeCheck?,
        onOpenDescriptor: OpenDescriptorCallback?,
        onExecOrPayload: @escaping ExecPayloadCallback
    ) {
        guard pid > 1, pid != getpid() else { return }
        guard let fastBirthUs = ProcessInspector.birthTimestampMicroseconds(for: pid) else {
            return
        }
        if ProcessInterceptor.shared.isConfirmedSuspendedGeneration(pid: pid, expectedStartTimeMicroseconds: fastBirthUs) {
            return
        }

        // Phase 1: Ultra-fast kernel-memory read (<10 µs, ZERO disk I/O, ZERO lstat(), ZERO SecStaticCode latency)
        guard var fastExecPath = ProcessInspector.executablePath(for: pid), !fastExecPath.isEmpty else {
            return
        }
        var fastProcName = ProcessInspector.fastLastPathComponent(fastExecPath)
        guard !fastProcName.isEmpty, fastProcName != "/" else { return }

        // Check un-exec'd interactive/stream login shell forks BEFORE allocating `[String]` via `argumentsOnly` so non-exec subshells
        // (`bash (history -r)`, `tcsh (history -L)`, `$(<&3)`) enter the Nyquist FD watcher within ~10 µs (`CWE-362`),
        // while `-c` / script invocations continue directly into Phase-2 payload pre-freezing.
        if isForkEvent
            && ProcessInterceptor.isKnownLoginShellPath(fastExecPath)
            && ProcessInspector.hasSameInteractiveOrStreamArgvAsParent(pid: pid, execPath: fastExecPath) {
            scheduleDeferredInProcessOpenDescriptorWatch(
                pid: pid,
                expectedBirthUs: fastBirthUs,
                watchedExecPath: fastExecPath,
                watchedProcName: fastProcName,
                watchedArgs: [],
                isSubshellFork: true,
                shouldPreemptivelyFreeze: shouldPreemptivelyFreeze,
                onOpenDescriptor: onOpenDescriptor
            )
            return
        }

        var fastArgs = ProcessInspector.argumentsOnly(for: pid)
        var descriptorBuffer = ProcessInspector.DescriptorBuffer()

        if isForkEvent && fastArgs.isEmpty && !Self.isGUIBundleOrSystemDaemonPath(fastExecPath) {
            scheduleDeferredInProcessOpenDescriptorWatch(
                pid: pid,
                expectedBirthUs: fastBirthUs,
                watchedExecPath: fastExecPath,
                watchedProcName: fastProcName,
                watchedArgs: fastArgs,
                isSubshellFork: true,
                shouldPreemptivelyFreeze: shouldPreemptivelyFreeze,
                onOpenDescriptor: onOpenDescriptor
            )
            return
        }
        if !isForkEvent && fastArgs.isEmpty {
            for _ in 0..<2 {
                guard ProcessInspector.birthTimestampMicroseconds(for: pid) == fastBirthUs,
                      let updatedPath = ProcessInspector.executablePath(for: pid),
                      !updatedPath.isEmpty else {
                    return
                }
                let updatedArgs = ProcessInspector.argumentsOnly(for: pid)
                if !updatedArgs.isEmpty {
                    fastExecPath = updatedPath
                    fastProcName = ProcessInspector.fastLastPathComponent(updatedPath)
                    fastArgs = updatedArgs
                    break
                }
            }
        }

        let now = Date()
        let cwd = ProcessInspector.currentWorkingDirectory(for: pid)
        stateLock.lock()
        let prefixes = watchedPrefixes
        let cPrefixes = watchedCPrefixes
        let flatTable = watchedFlatPrefixTable
        let home = homeDirectory
        let sshAgentCallback = Self.sshAgentHostProcessNames.contains(fastProcName) ? onSSHAgentLifecycleEvent : nil
        stateLock.unlock()

        sshAgentCallback?()

        // Inspect inherited or shell-redirected open descriptors (`pbcopy < ~/.ssh/id_ed25519`, `< ~/.ssh/id_rsa`, `3< key`)
        // in kernel memory (<10 µs, zero disk I/O) before deduplicating or starting SecStaticCode validation.
        let fastOpenFD: ProcessInspector.OpenDescriptorCandidates = {
            guard onOpenDescriptor != nil, !flatTable.isEmpty else {
                return ProcessInspector.OpenDescriptorCandidates()
            }
            let raw = ProcessInspector.openDescriptorCandidates(
                for: pid,
                buffer: &descriptorBuffer,
                vaultCPrefixes: cPrefixes,
                transferDestCPrefixes: [],
                flatVaultTable: flatTable
            )
            if isForkEvent && ProcessInterceptor.isKnownLoginShellPath(fastExecPath) {
                return Self.filterInheritedParentHistoryDescriptors(
                    raw,
                    childPID: pid,
                    cPrefixes: cPrefixes,
                    homeDirectory: home
                )
            }
            return raw
        }()

        let lowerFastName = fastProcName.lowercased()
        let isFastScriptRunner = ProcessInfoRecord.isScriptRunner(executablePath: fastExecPath, processName: fastProcName)
        let isFastScriptOrOsa = isFastScriptRunner || lowerFastName == "osascript"
        let fastStdinRegularFile = isFastScriptOrOsa
            ? ProcessInspector.regularFileDescriptorPath(pid: pid, fd: STDIN_FILENO)
            : nil

        stateLock.lock()
        let candidatePrev: EvaluatedExecState? = {
            guard !fastArgs.isEmpty,
                  let prev = evaluatedExecStates[pid],
                  prev.birthTimeMicroseconds == fastBirthUs,
                  now.timeIntervalSince(prev.timestamp) < 0.5,
                  (isForkEvent || prev.awaitingTrailingNoteExecFromFork),
                  prev.executablePath == fastExecPath,
                  prev.arguments == fastArgs,
                  prev.cwd == cwd,
                  prev.openVaultFDPaths == fastOpenFD.vaultPaths,
                  prev.stdinRegularFile == fastStdinRegularFile else {
                return nil
            }
            return prev
        }()
        stateLock.unlock()

        if let prev = candidatePrev,
           !prev.operandStampsSaturated,
           Self.areOperandStampsUnchanged(prev.operandStamps) {
            if !isForkEvent {
                stateLock.lock()
                if evaluatedExecStates[pid]?.birthTimeMicroseconds == fastBirthUs {
                    evaluatedExecStates[pid]?.awaitingTrailingNoteExecFromFork = false
                }
                stateLock.unlock()
            }
            return
        }

        // Phase 2: Stop direct & redirected-FD readers before realpath, script loading and signature inspection.
        func tryFreeze(_ paths: [String]) -> Bool {
            guard let freezeCheck = shouldPreemptivelyFreeze,
                  freezeCheck(pid, fastExecPath, fastProcName, fastArgs, paths) else { return false }
            return ProcessInterceptor.shared.holdProcess(
                pid: pid,
                processName: fastProcName,
                executablePath: fastExecPath,
                expectedStartTimeMicroseconds: fastBirthUs
            ) == .held
        }
        var didPreFreeze = false
        if !fastOpenFD.vaultPaths.isEmpty {
            let normFDPaths = fastOpenFD.vaultPaths.map { PolicyEngine.normalizePath($0, homeDirectory: home) }
            didPreFreeze = tryFreeze(normFDPaths)
        }
        // Ultra-fast (<1 µs, zero syscall) inline `-c`/`-e` watched-prefix substring pre-freeze BEFORE reading
        // full `KERN_PROCARGS2` environment strings (`argumentsAndEnvironment`), stopping `bash -c '( ... )'` inside `_dyld_start`.
        if !didPreFreeze, isFastScriptOrOsa, fastArgs.count >= 2, shouldPreemptivelyFreeze != nil {
            outerFastScan: for rawArg in fastArgs.dropFirst() where rawArg.count >= 4 {
                let normArg = rawArg.contains("/private/") ? PolicyEngine.normalizePath(rawArg, homeDirectory: home) : rawArg
                for pref in prefixes where normArg.contains(pref) || rawArg.contains(pref) {
                    didPreFreeze = tryFreeze([pref])
                    break outerFastScan
                }
            }
        }
        if !didPreFreeze,
           shouldPreemptivelyFreeze != nil,
           (Self.explicitOperandFileUtilities.contains(fastProcName)
            && !CommandPayloadAnalyzer.isTrustedMetadataListingTool(executablePath: fastExecPath, processName: fastProcName)),
           let target = CommandPayloadAnalyzer.directVaultOperand(
               processName: fastProcName,
               executablePath: fastExecPath,
               arguments: fastArgs,
               cwd: cwd,
               watchedPrefixes: prefixes,
               homeDirectory: home
           ) {
            didPreFreeze = tryFreeze([target])
        }
        let fastEnv: [String] = (isFastScriptOrOsa && (fastArgs.count > 1 || fastStdinRegularFile != nil))
            ? ProcessInspector.argumentsAndEnvironment(for: pid).env
            : []
        let matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: fastProcName,
            executablePath: fastExecPath,
            arguments: fastArgs,
            cwd: cwd,
            watchedPrefixes: prefixes,
            environment: fastEnv,
            stdinRegularFilePath: fastStdinRegularFile,
            homeDirectory: home
        )

        let isPreFreezeCLICandidate = Self.preFreezeCLICandidateNames.contains(lowerFastName)
            || lowerFastName.hasPrefix("gh-")
            || isFastScriptRunner
        if !didPreFreeze && (!matches.isEmpty || isPreFreezeCLICandidate) {
            didPreFreeze = tryFreeze(matches.map(\.matchedPath))
        }

        // Phase 3: Full cryptographic identity & process-ancestry inspection (safe from race once pre-frozen)
        guard let actor = processInspector.inspectProcess(pid: pid) else {
            if didPreFreeze {
                _ = ProcessInterceptor.shared.resumeProcess(pid: pid)
            }
            // If an ultra-fast immutable SSV or root-protected binary (`/usr/bin/ssh`, `/usr/local/MacGPG2/bin/gpg`)
            // exited between Phase 1 and Phase 3, record its verified immutable identity in `recentExecRing` so
            // `APFS Atime Sentinel` still recognizes the authorized owner read.
            if !fastExecPath.isEmpty,
               (PolicyEngine.isAppleSystemBinaryPath(fastExecPath) || PolicyEngine.isRootProtectedExecutablePath(fastExecPath)) {
                let immutableSig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: fastExecPath, computeHash: false)
                if immutableSig.isSigned && immutableSig.isValid && !immutableSig.isAdHoc {
                    let exitedOwnerRecord = ProcessInfoRecord(
                        pid: pid,
                        executablePath: fastExecPath,
                        processName: fastProcName,
                        arguments: fastArgs,
                        codeSignature: immutableSig,
                        startTimeMicroseconds: fastBirthUs
                    )
                    stateLock.lock()
                    recentExecRing.append(RecentExecEntry(timestamp: now, actor: exitedOwnerRecord))
                    stateLock.unlock()
                }
            }
            return
        }

        // If execve() replaced the process image between Phase 1 and Phase 3 (e.g. forked `zsh` -> `/usr/bin/less`),
        // re-evaluate command payload targets and open descriptors against the actual executed binary so non-interpreter
        // commands like `less log.json` never inherit transient shell-interpreter script-body matches.
        let effectiveCwd: String?
        let effectiveMatches: [PayloadTargetMatch]
        let effectiveOpenFD: ProcessInspector.OpenDescriptorCandidates
        if actor.executablePath != fastExecPath || actor.processName != fastProcName || actor.arguments != fastArgs {
            effectiveCwd = ProcessInspector.currentWorkingDirectory(for: pid) ?? cwd
            let actorLower = actor.processName.lowercased()
            let actorEnv: [String] = (actor.isScriptRunner || actorLower == "osascript")
                ? ProcessInspector.argumentsAndEnvironment(for: pid).env
                : []
            effectiveMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                actor: actor,
                cwd: effectiveCwd,
                watchedPrefixes: prefixes,
                environment: actorEnv,
                homeDirectory: home
            )
            if onOpenDescriptor != nil, !cPrefixes.isEmpty {
                let refreshedFD = ProcessInspector.openDescriptorCandidates(
                    for: pid,
                    buffer: &descriptorBuffer,
                    vaultCPrefixes: cPrefixes,
                    transferDestCPrefixes: []
                )
                effectiveOpenFD = refreshedFD
                if !didPreFreeze, !refreshedFD.vaultPaths.isEmpty,
                   let freezeCheck = shouldPreemptivelyFreeze {
                    let normRefreshed = refreshedFD.vaultPaths.map { PolicyEngine.normalizePath($0, homeDirectory: home) }
                    if freezeCheck(pid, actor.executablePath, actor.processName, actor.arguments, normRefreshed) {
                        didPreFreeze = ProcessInterceptor.shared.holdProcess(
                            pid: pid,
                            processName: actor.processName,
                            executablePath: actor.executablePath,
                            expectedStartTimeMicroseconds: actor.startTimeMicroseconds ?? fastBirthUs
                        ) == .held
                    }
                }
            } else {
                effectiveOpenFD = fastOpenFD
            }
        } else {
            effectiveCwd = cwd
            effectiveMatches = matches
            effectiveOpenFD = fastOpenFD
        }

        let operandSnapshot = !actor.arguments.isEmpty
            ? Self.captureOperandFileStamps(arguments: actor.arguments, cwd: effectiveCwd, homeDirectory: home)
            : (stamps: [], saturated: false)

        stateLock.lock()
        if !actor.arguments.isEmpty {
            evaluatedExecStates[pid] = EvaluatedExecState(
                birthTimeMicroseconds: actor.startTimeMicroseconds ?? fastBirthUs,
                executablePath: actor.executablePath,
                arguments: actor.arguments,
                cwd: effectiveCwd,
                openVaultFDPaths: effectiveOpenFD.vaultPaths,
                stdinRegularFile: actor.stdinRegularFilePath,
                operandStamps: operandSnapshot.stamps,
                operandStampsSaturated: operandSnapshot.saturated,
                awaitingTrailingNoteExecFromFork: isForkEvent,
                timestamp: now
            )
        }
        recentExecRing.append(RecentExecEntry(timestamp: now, actor: actor))
        if recentExecRing.count > 64 {
            recentExecRing.removeFirst(recentExecRing.count - 64)
        }
        stateLock.unlock()

        var allPermitted = true

        // 1. Check command-line / scraper threats (`security`, `osascript`, supply-chain `ssh-add` / `pbpaste`)
        if !onExecOrPayload(actor, nil) {
            allPermitted = false
        }

        // 2. Evaluate file, symlink, relative-cwd, inline `-c`, stdin-redirected script, and external script targets
        var reportedNormalizedPaths = Set<String>()
        for match in effectiveMatches {
            let normMatch = PolicyEngine.normalizePath(match.matchedPath, homeDirectory: home)
            reportedNormalizedPaths.insert(normMatch)
            let permitted = onExecOrPayload(actor, match)
            recordHandledPathAccess(match.matchedPath, permitted: permitted)
            if !permitted {
                allPermitted = false
            }
        }

        // 3. Evaluate inherited / shell-redirected open vault descriptors (`pbcopy < ~/.ssh/id_ed25519`, `< ~/.ssh/id_rsa`, `$(< key)`)
        if let onOpenDescriptor, !effectiveOpenFD.vaultPaths.isEmpty {
            var seenPassDescriptors = Set<String>()
            for (idx, rawPath) in effectiveOpenFD.vaultPaths.enumerated() {
                let isDir = effectiveOpenFD.readOnlyDirectoryIndices.contains(idx)
                let isSock = effectiveOpenFD.socketIndices.contains(idx)
                let normFDPath = PolicyEngine.normalizePath(rawPath, homeDirectory: home)
                let passKey = "\(isDir ? "d" : (isSock ? "s" : "f"))|\(normFDPath)"
                guard seenPassDescriptors.insert(passKey).inserted else { continue }
                if reportedNormalizedPaths.contains(normFDPath) && actor.stdinRegularFilePath == nil {
                    continue
                }
                let permitted = onOpenDescriptor(actor, rawPath, isDir, isSock)
                recordHandledPathAccess(normFDPath, permitted: permitted)
                if !permitted {
                    allPermitted = false
                }
            }
        }

        // If full PolicyEngine evaluation ultimately allowed/watched the process, transparently resume it
        if didPreFreeze && allPermitted {
            _ = ProcessInterceptor.shared.resumeProcess(pid: pid)
        }

        // 4. For piped/streamed zero-operand shells, Tcl/script interpreters, or batch line editors (`... | ksh`,
        //    `... | tclsh`, `... | zsh`, `... | ed -s`), watch briefly off-thread for in-process vault file opens.
        let actorLower = actor.processName.lowercased()
        if allPermitted,
           effectiveMatches.isEmpty,
           effectiveOpenFD.vaultPaths.isEmpty,
           actor.stdinRegularFilePath == nil,
           (actor.isScriptRunner || actorLower == "ed" || actorLower == "ex"),
           Self.isZeroOperandStdinStreamInvocation(arguments: actor.arguments),
           !ProcessInterceptor.hasInteractiveTerminal(pid: pid) {
            scheduleDeferredInProcessOpenDescriptorWatch(
                pid: pid,
                expectedBirthUs: actor.startTimeMicroseconds ?? fastBirthUs,
                watchedExecPath: actor.executablePath,
                watchedProcName: actor.processName,
                watchedArgs: actor.arguments,
                isSubshellFork: false,
                shouldPreemptivelyFreeze: shouldPreemptivelyFreeze,
                onOpenDescriptor: onOpenDescriptor
            )
        }
    }

    private static func isZeroOperandStdinStreamInvocation(arguments: [String]) -> Bool {
        guard arguments.count > 1 else { return true }
        for arg in arguments.dropFirst() {
            if arg == "-" { continue }
            guard arg.hasPrefix("-") else { return false }
            let lower = arg.lowercased()
            if lower == "-c" || lower == "-e" || lower == "--eval" || lower == "--command"
                || lower.hasPrefix("-c") || lower.hasPrefix("-e") || lower.hasPrefix("--eval=") {
                return false
            }
        }
        return true
    }

    /// Bounded (`<= 4` concurrent tasks, `CWE-400`-safe) off-thread Nyquist open-FD watcher for non-exec forked subshells
    /// (`bash $(<file)`, `bash ( ... history -r file ... )`, `tcsh ( ... history -L file ... )`, `zsh $(<&3)`) and
    /// piped zero-operand interpreters (`printf 'builtin cat ...' | ksh`, `printf 'fcopy [open ...]' | tclsh`).
    private func scheduleDeferredInProcessOpenDescriptorWatch(
        pid: Int32,
        expectedBirthUs: UInt64,
        watchedExecPath: String,
        watchedProcName: String,
        watchedArgs: [String],
        isSubshellFork: Bool,
        shouldPreemptivelyFreeze: PreExecFreezeCheck?,
        onOpenDescriptor: OpenDescriptorCallback?
    ) {
        guard onOpenDescriptor != nil else { return }
        stateLock.lock()
        guard isRunning,
              !watchedFlatPrefixTable.isEmpty,
              activeDeferredWatchPIDs.count < Self.maxConcurrentDeferredFDWatches,
              activeDeferredWatchPIDs.insert(pid).inserted else {
            stateLock.unlock()
            return
        }
        let cPrefixes = watchedCPrefixes
        let flatTable = watchedFlatPrefixTable
        let home = homeDirectory
        stateLock.unlock()

        deferredFDWatchQueue.async { [weak self] in
            defer {
                self?.stateLock.lock()
                self?.activeDeferredWatchPIDs.remove(pid)
                self?.stateLock.unlock()
            }
            guard let self, let onOpenDescriptor else { return }
            var buf = ProcessInspector.DescriptorBuffer()
            let totalChecks = 1600
            for iter in 0..<totalChecks {
                if iter >= 1400 {
                    usleep(120)
                }
                if (iter & 63) == 0 {
                    self.stateLock.lock()
                    let stillRunning = self.isRunning
                    self.stateLock.unlock()
                    if !stillRunning { return }
                }

                if (iter & 7) == 0 {
                    guard ProcessInspector.birthTimestampMicroseconds(for: pid) == expectedBirthUs else {
                        return
                    }
                    guard let currentPath = ProcessInspector.executablePath(for: pid),
                          currentPath == watchedExecPath else {
                        // Process exited or transitioned via `execve()` (`NOTE_EXEC` handles the new binary).
                        return
                    }
                }
                if (iter & 15) == 0,
                   ProcessInterceptor.shared.isConfirmedSuspendedGeneration(pid: pid, expectedStartTimeMicroseconds: expectedBirthUs) {
                    return
                }

                let rawCandidates = ProcessInspector.openDescriptorCandidates(
                    for: pid,
                    buffer: &buf,
                    vaultCPrefixes: cPrefixes,
                    transferDestCPrefixes: [],
                    flatVaultTable: flatTable
                )
                guard !rawCandidates.vaultPaths.isEmpty else { continue }

                guard ProcessInspector.birthTimestampMicroseconds(for: pid) == expectedBirthUs,
                      let verifiedPath = ProcessInspector.executablePath(for: pid),
                      verifiedPath == watchedExecPath else {
                    return
                }

                // Distinguish shell `< file` redirections onto `STDIN_FILENO` right before `execve()` (`pbcopy < key`,
                // zsh `< key` -> `/usr/bin/more`) from in-process subshell reads on `fd >= 3` (`tcsh ( history -L key )`,
                // `bash ( exec 3< key; $(<&3) )`). Freeze `fd >= 3` immediately before running `filterInheritedParentHistoryDescriptors`
                // so ultra-fast subshells cannot finish writing to stdout during filtering (`CWE-362`).
                if isSubshellFork {
                    var hasStdinVaultFD = rawCandidates.fdNumbers.contains(STDIN_FILENO)
                    let quickChecks = hasStdinVaultFD ? 64 : 4
                    for step in 0..<quickChecks {
                        guard let postPath = ProcessInspector.executablePath(for: pid),
                              !postPath.isEmpty else {
                            break
                        }
                        if postPath != watchedExecPath {
                            return
                        }
                        if !hasStdinVaultFD && step == 3 && ProcessInspector.regularFileDescriptorPath(pid: pid, fd: STDIN_FILENO) != nil {
                            hasStdinVaultFD = true
                        }
                    }
                    if hasStdinVaultFD && quickChecks == 4 {
                        for _ in 0..<60 {
                            guard let postPath = ProcessInspector.executablePath(for: pid),
                                  !postPath.isEmpty else {
                                break
                            }
                            if postPath != watchedExecPath {
                                return
                            }
                        }
                    }
                }

                let rawNormPaths = rawCandidates.vaultPaths.map { PolicyEngine.normalizePath($0, homeDirectory: home) }
                let freezeArgs = isSubshellFork ? ["-subshell"] : watchedArgs
                var didFreeze = false
                if let freezeCheck = shouldPreemptivelyFreeze,
                   freezeCheck(pid, watchedExecPath, watchedProcName, freezeArgs, rawNormPaths) {
                    didFreeze = ProcessInterceptor.shared.holdProcess(
                        pid: pid,
                        processName: watchedProcName,
                        executablePath: watchedExecPath,
                        expectedStartTimeMicroseconds: expectedBirthUs
                    ) == .held
                }

                let candidates = isSubshellFork
                    ? Self.filterInheritedParentHistoryDescriptors(
                        rawCandidates,
                        childPID: pid,
                        cPrefixes: cPrefixes,
                        homeDirectory: home
                    )
                    : rawCandidates
                guard !candidates.vaultPaths.isEmpty else {
                    if didFreeze {
                        _ = ProcessInterceptor.shared.resumeProcess(pid: pid)
                    }
                    continue
                }

                let actor: ProcessInfoRecord
                if let liveActor = self.processInspector.inspectProcess(pid: pid) {
                    guard liveActor.startTimeMicroseconds == nil || liveActor.startTimeMicroseconds == expectedBirthUs else {
                        if didFreeze {
                            _ = ProcessInterceptor.shared.resumeProcess(pid: pid)
                        }
                        return
                    }
                    actor = liveActor
                } else {
                    // Subshell exited in the microsecond after kernel-verified `open()` (`expectedBirthUs` matched above):
                    // preserve the confirmed vault access event instead of silently dropping it (`CWE-693`).
                    let fallbackSig = CodeSignatureInspector.shared.inspect(
                        executableOrBundlePath: watchedExecPath,
                        computeHash: false
                    )
                    actor = ProcessInfoRecord(
                        pid: pid,
                        uid: getuid(),
                        executablePath: watchedExecPath,
                        processName: watchedProcName,
                        arguments: watchedArgs.isEmpty ? [watchedExecPath] : watchedArgs,
                        codeSignature: fallbackSig,
                        startTimeMicroseconds: expectedBirthUs
                    )
                }

                var allPermitted = true
                var seenKeys = Set<String>()
                for (idx, rawPath) in candidates.vaultPaths.enumerated() {
                    let isDir = candidates.readOnlyDirectoryIndices.contains(idx)
                    let isSock = candidates.socketIndices.contains(idx)
                    let normFDPath = PolicyEngine.normalizePath(rawPath, homeDirectory: home)
                    let key = "\(isDir ? "d" : (isSock ? "s" : "f"))|\(normFDPath)"
                    guard seenKeys.insert(key).inserted else { continue }
                    let permitted = onOpenDescriptor(actor, rawPath, isDir, isSock)
                    self.recordHandledPathAccess(normFDPath, permitted: permitted)
                    if !permitted {
                        allPermitted = false
                    }
                }
                if didFreeze && allPermitted {
                    _ = ProcessInterceptor.shared.resumeProcess(pid: pid)
                }
                return
            }
        }
    }

    static func captureOperandFileStamps(
        arguments: [String],
        cwd: String?,
        homeDirectory: String
    ) -> (stamps: [OperandFileStamp], saturated: Bool) {
        guard arguments.count > 1 else { return ([], false) }
        // Saturated snapshots cannot suppress a duplicate. Decide before any filesystem I/O.
        guard arguments.count <= 257 else { return ([], true) }
        var paths: [String] = []
        var seenPaths: Set<String> = []

        for rawArg in arguments.dropFirst() {
            let trimmed = rawArg.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, trimmed != "-", trimmed != "--" else { continue }

            var candidates: [String] = []
            if trimmed.hasPrefix("-") {
                if let eq = trimmed.firstIndex(of: "=") {
                    let rhs = String(trimmed[trimmed.index(after: eq)...])
                        .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    if !rhs.isEmpty { candidates.append(rhs) }
                } else if (trimmed.hasPrefix("-f") || trimmed.hasPrefix("-r") || trimmed.hasPrefix("-b") || trimmed.hasPrefix("-i")),
                          trimmed.count > 2 {
                    candidates.append(String(trimmed.dropFirst(2)))
                }
            } else {
                candidates.append(trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "\"'")))
            }

            for cand in candidates where !cand.isEmpty && !cand.contains("://") {
                let expanded: String
                if cand == "~" {
                    expanded = homeDirectory
                } else if cand.hasPrefix("~/") {
                    expanded = homeDirectory + String(cand.dropFirst(1))
                } else if cand.hasPrefix("$HOME/") {
                    expanded = homeDirectory + String(cand.dropFirst("$HOME".count))
                } else if cand.hasPrefix("${HOME}/") {
                    expanded = homeDirectory + String(cand.dropFirst("${HOME}".count))
                } else if cand.hasPrefix("/") {
                    expanded = cand
                } else if let base = cwd, !base.isEmpty {
                    expanded = base == "/" ? ("/" + cand) : (base + "/" + cand)
                } else {
                    continue
                }
                guard seenPaths.insert(expanded).inserted else { continue }
                guard paths.count < 16 else { return ([], true) }
                paths.append(expanded)
            }
        }
        // Bare relative operands can be scripts. Keep them eligible for replacement checks.
        return (paths.map { makeOperandFileStamp(for: $0) }, false)
    }

    private static func makeOperandFileStamp(for path: String) -> OperandFileStamp {
        var lst = stat()
        let linkFP: StatFingerprint? = (lstat(path, &lst) == 0) ? StatFingerprint(lst) : nil
        let targetFP: StatFingerprint?
        if let link = linkFP {
            if (link.mode & S_IFMT) != S_IFLNK {
                targetFP = link
            } else {
                var tst = stat()
                targetFP = (stat(path, &tst) == 0) ? StatFingerprint(tst) : nil
            }
        } else {
            targetFP = nil
        }
        return OperandFileStamp(candidatePath: path, linkEntry: linkFP, targetFile: targetFP)
    }

    private static func areOperandStampsUnchanged(_ stamps: [OperandFileStamp]) -> Bool {
        for prev in stamps {
            if let tf = prev.targetFile, tf.mtimeNsec == 0, tf.ctimeNsec == 0 {
                // Coarse 1-second timestamp filesystem: never skip re-inspection
                return false
            }
            if makeOperandFileStamp(for: prev.candidatePath) != prev {
                return false
            }
        }
        return true
    }

    static func canRecentExecExplainAuthorizedAtimeAdvance(
        _ actor: ProcessInfoRecord,
        homeDirectory: String
    ) -> Bool {
        let tail = Array(actor.arguments.dropFirst())
        if let first = tail.first {
            let trimmed = first.trimmingCharacters(in: .whitespacesAndNewlines)
            if ["-V", "--version", "-h", "--help", "version", "help"].contains(trimmed) {
                return false
            }
            if actor.processName.lowercased() == "ssh", trimmed == "-Q" {
                return false
            }
        }

        let normHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let homeInTmp = normHome.hasPrefix("/tmp/")
            || normHome.hasPrefix("/private/tmp/")
            || normHome.hasPrefix("/var/tmp/")
            || normHome.hasPrefix("/private/var/tmp/")
        let downloadsPrefix = normHome + "/Downloads/"

        func isUntrustedStagingPath(_ rawPath: String) -> Bool {
            guard !rawPath.isEmpty else { return false }
            let norm = PolicyEngine.normalizePath(rawPath, homeDirectory: normHome)
            if norm.hasPrefix(downloadsPrefix) {
                return true
            }
            if !homeInTmp,
               (norm.hasPrefix("/tmp/")
                || norm.hasPrefix("/private/tmp/")
                || norm.hasPrefix("/var/tmp/")
                || norm.hasPrefix("/private/var/tmp/")) {
                return true
            }
            return false
        }

        if isUntrustedStagingPath(actor.executablePath) {
            return false
        }
        if actor.ancestry.contains(where: { isUntrustedStagingPath($0.executablePath) }) {
            return false
        }
        return true
    }

    private func pruneExecCaches(now: Date) {
        stateLock.lock()
        if evaluatedExecStates.count > 128 {
            evaluatedExecStates = evaluatedExecStates.filter { now.timeIntervalSince($0.value.timestamp) < 2.0 }
        }
        if recentlyHandledPaths.count > 256 {
            recentlyHandledPaths = recentlyHandledPaths.filter { now.timeIntervalSince($0.value) < 5.0 }
        }
        recentExecRing.removeAll { now.timeIntervalSince($0.timestamp) > 4.0 }
        stateLock.unlock()
    }

    // MARK: - APFS Nanosecond `st_atimespec` Secret-File Read Sentinel

    private func updateVaultConfigLocked(vaults: [ProtectedVault], homeDirectory: String) {
        var prefixes: [String] = []
        var discreteFiles: [String] = []
        customAtimeFiles.removeAll()
        let fm = FileManager.default
        let realUserHome = PolicyEngine.normalizePath(fm.homeDirectoryForCurrentUser.path, homeDirectory: "/")
        let normalizedActiveHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: "/")
        let isHermeticSandboxHome = (normalizedActiveHome != realUserHome)

        for vault in vaults where vault.mode != .disabled {
            for resolved in vault.resolvedPaths(homeDirectory: homeDirectory) {
                let norm = PolicyEngine.normalizePath(resolved, homeDirectory: homeDirectory)
                if isHermeticSandboxHome
                    && vault.category != .custom
                    && vault.category != .agentWorkspace
                    && !PolicyEngine.pathMatchesVaultPrefix(norm, vaultPrefix: normalizedActiveHome) {
                    continue
                }
                let effectiveTargets = PolicyEngine.watchTargets(for: vault, normalizedPath: norm, homeDirectory: homeDirectory)
                for target in effectiveTargets where !prefixes.contains(target) {
                    prefixes.append(target)
                }

                // Track discrete secret files for shell credentials, canary traps, and custom secret paths.
                // Exclude `shell.history` because interactive shells update `st_atimespec` on `~/.zsh_sessions/*` and `*_history`
                // during routine tab startup/prompt rendering (external readers remain covered by EVFILT_PROC and VNode/libproc).
                guard vault.id != "shell.history",
                      (vault.category == .shellCredential
                        || vault.category == .canaryTrap
                        || vault.category == .custom) else {
                    continue
                }

                let scanRoot = effectiveTargets.last ?? norm
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: scanRoot, isDirectory: &isDir) else { continue }
                func trackFile(_ path: String) {
                    guard !discreteFiles.contains(path) else { return }
                    if vault.category == .custom {
                        customAtimeFiles.insert(path)
                    } else if !Self.isTrackableSecretFile(path) {
                        return
                    }
                    discreteFiles.append(path)
                }
                if !isDir.boolValue {
                    trackFile(scanRoot)
                } else if let children = try? fm.contentsOfDirectory(atPath: scanRoot) {
                    for child in children.prefix(64) {
                        let full = (scanRoot as NSString).appendingPathComponent(child)
                        var childDir: ObjCBool = false
                        guard fm.fileExists(atPath: full, isDirectory: &childDir) else { continue }
                        if !childDir.boolValue {
                            trackFile(full)
                        } else if !child.hasSuffix("_sessions"),
                                  let grandchildren = try? fm.contentsOfDirectory(atPath: full) {
                            // Also track 1-level nested secret directories such as `~/.gnupg/private-keys-v1.d/*.key`
                            for grand in grandchildren.prefix(64) {
                                let grandFull = (full as NSString).appendingPathComponent(grand)
                                var grandDir: ObjCBool = false
                                if fm.fileExists(atPath: grandFull, isDirectory: &grandDir),
                                   !grandDir.boolValue {
                                    trackFile(grandFull)
                                }
                            }
                        }
                    }
                }
            }
        }

        if vaults.contains(where: { $0.id == "shell.ssh" && $0.mode != .disabled }) {
            let sockets = ProcessInspector.discoverActiveSSHAgentSockets(homeDirectory: homeDirectory)
            for sock in sockets where !prefixes.contains(sock) {
                prefixes.append(sock)
            }
        }

        watchedPrefixes = prefixes
        watchedCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: prefixes)
        watchedFlatPrefixTable = ProcessInspector.WatchedCPrefixFlatTable(cPrefixes: watchedCPrefixes)
        activeVaults = vaults
        trackedAtimeFiles = discreteFiles

        // Seed baseline atime without triggering false alerts on existing timestamps
        for file in discreteFiles where lastObservedAtimeNS[file] == nil {
            if let ns = Self.readFileAtimeNanoseconds(file) {
                lastObservedAtimeNS[file] = ns
            }
        }
    }

    private func pollSecretFileAtimes(
        isAuthorizedAtimeReader: AuthorizedAtimeReaderCheck? = nil,
        onAtimeSecretRead: @escaping AtimeReadCallback
    ) {
        stateLock.lock()
        guard isRunning else {
            stateLock.unlock()
            return
        }
        let files = trackedAtimeFiles
        let vaultsSnapshot = activeVaults
        let home = homeDirectory
        stateLock.unlock()

        let now = Date()
        let fallbackEngine = PolicyEngine()

        for file in files {
            guard let currentNS = Self.readFileAtimeNanoseconds(file) else { continue }

            stateLock.lock()
            let previousNS = lastObservedAtimeNS[file]
            lastObservedAtimeNS[file] = currentNS

            guard let prev = previousNS, currentNS > prev else {
                stateLock.unlock()
                continue
            }

            // Skip if NOTE_EXEC, libproc FD scanner, or user Allow resume already handled this path recently
            if let handledAt = recentlyHandledPaths[file], now.timeIntervalSince(handledAt) < 3.2 {
                stateLock.unlock()
                continue
            }
            recentlyHandledPaths[file] = now
            let isCustomFile = customAtimeFiles.contains(file)
            // Cover the 1.2s sampling period plus scheduling jitter so fast sub-millisecond owner reads (`ssh`, `gpg`, `gh`, `aws`)
            // are recognized even when prompt helpers (`starship`, `git`, `direnv`) execute immediately afterward.
            let candidates = recentExecRing
                .filter { now.timeIntervalSince($0.timestamp) <= 3.2 }
                .map(\.actor)
            stateLock.unlock()

            // 1. Suppress unconfirmed atime alerts when a verified vault owner (or non-finite user Allow rule)
            //    executed a real credential-capable invocation during the sampling interval.
            let explainedByAuthorizedOwner = candidates.contains { candidate in
                guard Self.canRecentExecExplainAuthorizedAtimeAdvance(candidate, homeDirectory: home) else {
                    return false
                }
                if let check = isAuthorizedAtimeReader {
                    return check(candidate, file)
                }
                return fallbackEngine.evaluateFileAccess(
                    actor: candidate,
                    touchedPath: file,
                    operation: "reads",
                    detectionLayer: "APFS Atime Sentinel",
                    vaults: vaultsSnapshot,
                    rules: [],
                    globalMode: .armedHold,
                    homeDirectory: home
                )?.verdict == .allowed
            }
            if explainedByAuthorizedOwner {
                continue
            }

            // 2. A GUI or background reader may have been running for hours, and prompt tools (`starship`, `git`, `zsh`)
            //    executing nearby are not causal evidence of reading `file`. Only attribute when a recent command's
            //    explicit arguments/payload targeted `file`; otherwise emit an honest `Unknown reader` `.alertOnly` event.
            if !isCustomFile,
               let explicitTargetActor = Self.findPlausibleAtimeCandidate(
                   forSecretFile: file,
                   in: candidates,
                   homeDirectory: home
               ) {
                onAtimeSecretRead(explicitTargetActor, file)
            } else {
                onAtimeSecretRead(
                    ProcessInfoRecord(pid: 0, executablePath: "", processName: "Unknown reader"),
                    file
                )
            }
        }
    }

    private static let explicitOperandFileUtilities: Set<String> = [
        "cat", "head", "tail", "sed", "gsed", "awk", "gawk", "nawk", "mawk",
        "grep", "egrep", "fgrep", "rg",
        "touch", "mkdir", "rm", "cp", "mv", "ln", "chmod", "chown", "stat", "ls",
        "wc", "sort", "uniq", "tr", "cut", "tee",
        "pbcopy", "more", "less", "base64", "xxd", "hexdump", "od", "strings",
        "dd", "openssl", "sqlite3", "plutil", "defaults", "PlistBuddy", "plistbuddy",
        "tar", "bsdtar", "gtar",
        "zip", "gzip", "bzip2", "xz", "zstd", "rsync", "ditto", "pax", "cpio",
        "iconv", "nl", "pr", "fold", "fmt", "rev", "paste", "diff", "cmp",
        "shasum", "md5", "afhash", "xattr", "ul", "col",
        "ed", "ex", "vi", "vim", "nvim", "nano", "pico", "m4"
    ]

    /// Selects the most recent executed actor ONLY when its explicit command-line operands or inline script payload
    /// directly targeted `secretFile` (or its symlink destination / enclosing directory). Never guesses or blames
    /// bystander prompt commands (`starship`, `git status`, `direnv`, `pmset`) or idle interactive shells.
    public static func findPlausibleAtimeCandidate(
        forSecretFile secretFile: String,
        in candidates: [ProcessInfoRecord],
        homeDirectory: String
    ) -> ProcessInfoRecord? {
        let normHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let normSecret = PolicyEngine.normalizePath(secretFile, homeDirectory: normHome)
        let resolvedSecret = (try? FileManager.default.destinationOfSymbolicLink(atPath: normSecret))
            .map { PolicyEngine.normalizePath($0, homeDirectory: normHome) } ?? normSecret
        let targetPrefixes = resolvedSecret == normSecret ? [normSecret] : [normSecret, resolvedSecret]
        let secretBasename = ProcessInspector.fastLastPathComponent(normSecret)

        for actor in candidates.reversed() {
            guard actor.arguments.count >= 2 else { continue }

            // 1. Check CommandPayloadAnalyzer against `secretFile` directly
            let directHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                actor: actor,
                cwd: nil,
                watchedPrefixes: targetPrefixes,
                homeDirectory: normHome
            )
            if !directHits.isEmpty {
                return actor
            }

            // 2. Check explicit relative basename or enclosing directory operands (`cat id_ed25519`, `tar -cf out.tar ~/.ssh`)
            var afterDoubleDash = false
            let matchedOperand = actor.arguments.dropFirst().contains { raw in
                if !afterDoubleDash && raw == "--" {
                    afterDoubleDash = true
                    return false
                }
                if !afterDoubleDash && raw.hasPrefix("-") {
                    return false
                }
                guard !raw.isEmpty else { return false }
                if raw.hasPrefix("/") || raw.hasPrefix("~/") {
                    let expanded = PolicyEngine.normalizePath(raw, homeDirectory: normHome)
                    if expanded == normSecret || expanded == resolvedSecret {
                        return true
                    }
                    if expanded != "/" && expanded != normHome && normSecret.hasPrefix(expanded + "/") {
                        return true
                    }
                    if expanded.hasPrefix("/"),
                       let symDest = try? FileManager.default.destinationOfSymbolicLink(atPath: expanded) {
                        let normDest = PolicyEngine.normalizePath(symDest, homeDirectory: normHome)
                        if normDest == normSecret || normDest == resolvedSecret || normSecret.hasPrefix(normDest + "/") {
                            return true
                        }
                    }
                    return false
                }
                return !secretBasename.isEmpty && (raw == secretBasename || raw.hasSuffix("/" + secretBasename))
            }
            if matchedOperand {
                return actor
            }
        }
        return nil
    }

    static func isTrackableSecretFile(_ path: String) -> Bool {
        if path.contains("/.zsh_sessions/") || path.contains("/.bash_sessions/") {
            return false
        }
        let name = ProcessInspector.fastLastPathComponent(path)
        let nonSecretMetadataNames: Set<String> = [
            ".DS_Store", ".metadata_never_index", "known_hosts", "known_hosts.old",
            "pubring.kbx", "pubring.kbx~", "pubring.gpg", "pubring.gpg~",
            "trustdb.gpg", "tofu.db", ".gpg-v21-migrated",
            "reader_0.status", "reader_1.status"
        ]
        if nonSecretMetadataNames.contains(name)
            || name.hasPrefix(".#lk")
            || name.hasPrefix("S.gpg-agent")
            || name.hasSuffix(".lock") {
            return false
        }
        if name.hasSuffix(".pub")
            || name.hasSuffix("_history")
            || name.hasSuffix(".history")
            || name.hasSuffix(".historynew")
            || name.hasSuffix(".session") {
            // Shell history files update atime on every interactive prompt command, so rely on EVFILT_PROC/FD for history
            return false
        }
        return true
    }

    private static func readFileAtimeNanoseconds(_ path: String) -> Int64? {
        var st = stat()
        // lstat() reads inode metadata without updating st_atimespec itself; track strictly regular files
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        return Int64(st.st_atimespec.tv_sec) * 1_000_000_000 + Int64(st.st_atimespec.tv_nsec)
    }
}
