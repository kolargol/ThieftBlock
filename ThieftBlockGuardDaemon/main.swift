import Darwin
import Foundation
import Security
import SystemConfiguration

// MARK: - Minimal Privileged Watchdog (`thieftblock-guardd`)
//
// Responsibilities:
// 1. `--install-daemon --app-bundle <path> --console-uid <uid>`:
//    Validates root euid, verifies cryptographic signature of `ThieftBlock.app`, creates root-owned
//    `/Library/Application Support/ThieftBlock/SelfGuard` (rejecting symlinks), stages & verifies a root-owned
//    backup copy of `ThieftBlock.app`, installs `thieftblock-guardd` and `/Library/LaunchDaemons/pro.thieftblock.selfguard.plist`,
//    and bootstraps the system LaunchDaemon.
// 2. `--uninstall-daemon`:
//    Boots out `system/pro.thieftblock.selfguard` and cleanly removes the LaunchDaemon plist, socket, and backup directory.
// 3. `--daemon` (or `--test-root <dir> --socket <sockPath>` when unprivileged in XCTest):
//    Monitors `ThieftBlock` via zero-polling `kqueue` (`EVFILT_PROC` / `NOTE_EXIT`), authenticates IPC callers via kernel
//    `LOCAL_PEERTOKEN` (`audit_token_t` + `SecCodeCopyGuestWithAttributes`), restores `ThieftBlock.app` from the root-owned
//    backup if deleted or tampered, and relaunches strictly inside the console user's unprivileged Aqua session.

private struct RuntimePaths {
    let rootDir: String
    let backupDir: String
    let backupAppPath: String
    let stateFilePath: String
    let socketPath: String
    let isTestMode: Bool
    let allowedTestExecPaths: Set<String>

    static let production = RuntimePaths(
        rootDir: SelfGuardProtocol.rootDirectoryPath,
        backupDir: SelfGuardProtocol.backupDirectoryPath,
        backupAppPath: SelfGuardProtocol.backupAppBundlePath,
        stateFilePath: SelfGuardProtocol.stateFilePath,
        socketPath: SelfGuardProtocol.productionSocketPath,
        isTestMode: false,
        allowedTestExecPaths: []
    )
}

private enum GuardSecurity {
    private static let csRuntimeFlag: UInt32 = 0x0001_0000
    private static let csAdhocFlag: UInt32 = 0x0000_0002

    /// Compiled Apple-anchored Team ID requirement for production & Apple Development builds (`74K56878JF`).
    private static let teamRequirement: SecRequirement? = {
        let reqStr = """
        (identifier "\(SelfGuardProtocol.expectedAppBundleID)" or identifier "\(SelfGuardProtocol.expectedDebugAppBundleID)") \
        and anchor apple generic and certificate leaf[subject.OU] = "\(SelfGuardProtocol.expectedTeamID)"
        """
        var req: SecRequirement?
        guard SecRequirementCreateWithString(reqStr as CFString, [], &req) == errSecSuccess else {
            return nil
        }
        return req
    }()

    static func isSelfSignedWithAppleTeam() -> Bool {
        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess,
              let code = selfCode,
              let req = teamRequirement else {
            return false
        }
        let teamReqStr = "anchor apple generic and certificate leaf[subject.OU] = \"\(SelfGuardProtocol.expectedTeamID)\""
        var daemonReq: SecRequirement?
        guard SecRequirementCreateWithString(teamReqStr as CFString, [], &daemonReq) == errSecSuccess,
              let dReq = daemonReq else {
            return false
        }
        _ = req
        return SecCodeCheckValidity(code, [], dReq) == errSecSuccess
    }

    /// Validates an on-disk `.app` bundle (or executable in `--test-root` mode), returning its main CDHash hex when valid.
    static func verifyBundleOnDisk(
        atPath path: String,
        allowTestModeUnsigned: Bool,
        pinnedDebugCDHash: String?
    ) -> (valid: Bool, cdHash: String?) {
        var st = stat()
        guard lstat(path, &st) == 0 else { return (false, nil) }
        // Never follow a top-level symlink bundle
        if (st.st_mode & S_IFMT) == S_IFLNK {
            return (false, nil)
        }

        if allowTestModeUnsigned {
            #if DEBUG
            return FileManager.default.fileExists(atPath: path) ? (true, "test-mode") : (false, nil)
            #else
            return (false, nil)
            #endif
        }

        let url = URL(fileURLWithPath: path)
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess,
              let code = staticCode else {
            return (false, nil)
        }

        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate)
        if let req = teamRequirement,
           SecStaticCodeCheckValidityWithErrors(code, flags, req, nil) == errSecSuccess {
            return (true, extractCDHashHex(from: code))
        }

        #if DEBUG
        if !isSelfSignedWithAppleTeam(),
           SecStaticCodeCheckValidityWithErrors(code, SecCSFlags(rawValue: kSecCSCheckNestedCode), nil, nil) == errSecSuccess,
           let hash = extractCDHashHex(from: code) {
            if let expected = pinnedDebugCDHash, !expected.isEmpty {
                return (hash == expected, hash)
            }
            return (true, hash)
        }
        #endif

        return (false, nil)
    }

    /// Validates a connecting UNIX socket client directly from its kernel-stamped `LOCAL_PEERTOKEN` (`audit_token_t`).
    static func verifySocketPeer(
        auditToken: audit_token_t,
        allowTestModeUnsigned: Bool,
        allowedTestExecPaths: Set<String>,
        pinnedDebugCDHash: String?
    ) -> (valid: Bool, pid: Int32, pidVersion: UInt32, euid: uid_t, executablePath: String) {
        let pid = Int32(bitPattern: auditToken.val.5)
        let euid = uid_t(auditToken.val.1)
        let pidVersion = auditToken.val.7
        guard pid > 1 else {
            return (false, pid, pidVersion, euid, "")
        }

        var tokenCopy = auditToken
        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let pathLen = proc_pidpath_audittoken(&tokenCopy, &pathBuf, UInt32(pathBuf.count))
        let execPath = pathLen > 0 ? String(cString: pathBuf) : ""

        if allowTestModeUnsigned {
            #if DEBUG
            let allowed = !execPath.isEmpty && (allowedTestExecPaths.isEmpty || allowedTestExecPaths.contains(execPath))
            return (allowed, pid, pidVersion, euid, execPath)
            #else
            return (false, pid, pidVersion, euid, execPath)
            #endif
        }

        let tokenData = withUnsafeBytes(of: &tokenCopy) { Data($0) }
        let attrs = [kSecGuestAttributeAudit: tokenData] as CFDictionary
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest) == errSecSuccess,
              let liveGuest = guest else {
            return (false, pid, pidVersion, euid, execPath)
        }

        let staticView = unsafeBitCast(liveGuest, to: SecStaticCode.self)
        var infoRef: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
        guard SecCodeCopySigningInformation(staticView, infoFlags, &infoRef) == errSecSuccess,
              let dict = infoRef as? [String: Any] else {
            return (false, pid, pidVersion, euid, execPath)
        }

        if let status = dict[kSecCodeInfoStatus as String] as? UInt32,
           (status & SecCodeStatus.valid.rawValue) == 0 {
            return (false, pid, pidVersion, euid, execPath)
        }

        let csFlags = (dict[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        if let req = teamRequirement,
           SecCodeCheckValidity(liveGuest, [], req) == errSecSuccess {
            // Require Hardened Runtime on non-debug builds so DYLD injection / task_for_pid could not tamper with client
            #if !DEBUG
            guard (csFlags & csRuntimeFlag) != 0, (csFlags & csAdhocFlag) == 0 else {
                return (false, pid, pidVersion, euid, execPath)
            }
            #endif
            return (true, pid, pidVersion, euid, execPath)
        }

        #if DEBUG
        if !isSelfSignedWithAppleTeam(),
           let expectedHash = pinnedDebugCDHash,
           !expectedHash.isEmpty,
           SecCodeCheckValidity(liveGuest, [], nil) == errSecSuccess,
           extractCDHashHex(from: staticView) == expectedHash {
            return (true, pid, pidVersion, euid, execPath)
        }
        #endif

        return (false, pid, pidVersion, euid, execPath)
    }

    static func verifyLivePID(
        _ pid: Int32,
        expectedUID: uid_t,
        allowTestModeUnsigned: Bool,
        pinnedDebugCDHash: String?
    ) -> Bool {
        guard pid > 1 else { return false }
        var bsd = proc_bsdinfo()
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, bsdSize) == bsdSize,
              bsd.pbi_uid == expectedUID else {
            return false
        }
        if allowTestModeUnsigned {
            #if DEBUG
            return true
            #else
            return false
            #endif
        }
        let attrs = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest) == errSecSuccess,
              let liveGuest = guest else {
            return false
        }
        if let req = teamRequirement, SecCodeCheckValidity(liveGuest, [], req) == errSecSuccess {
            return true
        }
        #if DEBUG
        if !isSelfSignedWithAppleTeam(),
           let expected = pinnedDebugCDHash,
           !expected.isEmpty,
           SecCodeCheckValidity(liveGuest, [], nil) == errSecSuccess {
            let staticView = unsafeBitCast(liveGuest, to: SecStaticCode.self)
            return extractCDHashHex(from: staticView) == expected
        }
        #endif
        return false
    }

    private static func extractCDHashHex(from code: SecStaticCode) -> String? {
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
              let dict = infoRef as? [String: Any],
              let data = dict[kSecCodeInfoUnique as String] as? Data,
              !data.isEmpty else {
            return nil
        }
        return data.map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Secure Root Filesystem Helpers

private enum SecureFS {
    /// Creates or validates a directory owned by the current effective UID (`root:wheel` in production),
    /// failing closed if any path component is a symbolic link (`CWE-59`).
    static func ensureSafeDirectory(_ rawPath: String, mode: mode_t, requireRootOwnership: Bool) throws {
        let path: String
        if !requireRootOwnership && rawPath.hasPrefix("/var/") {
            path = "/private" + rawPath
        } else if !requireRootOwnership && rawPath.hasPrefix("/tmp/") {
            path = "/private" + rawPath
        } else {
            path = rawPath
        }
        let components = path.split(separator: "/").map(String.init)
        var current = ""
        for comp in components {
            current += "/" + comp
            var st = stat()
            if lstat(current, &st) == 0 {
                guard (st.st_mode & S_IFMT) == S_IFDIR else {
                    throw NSError(
                        domain: "pro.thieftblock.selfguard",
                        code: 10,
                        userInfo: [NSLocalizedDescriptionKey: "Refusing non-directory or symlink component at \(current)"]
                    )
                }
                if requireRootOwnership && current.hasPrefix("/Library/Application Support/ThieftBlock") {
                    _ = chown(current, 0, 0)
                    if current == path {
                        _ = chmod(current, mode)
                    }
                }
            } else {
                guard mkdir(current, mode) == 0 else {
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
                if requireRootOwnership {
                    _ = chown(current, 0, 0)
                }
                _ = chmod(current, mode)
            }
        }
    }

    static func copyBundleWithDitto(from src: String, to dst: String) throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        proc.arguments = [src, dst]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try proc.run()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else {
            throw NSError(
                domain: "pro.thieftblock.selfguard",
                code: 11,
                userInfo: [NSLocalizedDescriptionKey: "ditto copy failed (\(proc.terminationStatus))"]
            )
        }
    }

    /// Stages `appPath` into a `0700` staging directory inaccessible to unprivileged processes, verifies its code signature
    /// inside staging (closing any `CWE-367` TOCTOU gap), and atomically swaps it into `paths.backupAppPath`.
    @discardableResult
    static func stageAndRefreshBackup(
        from appPath: String,
        paths: RuntimePaths,
        pinnedDebugCDHash: String?
    ) -> Bool {
        let fm = FileManager.default
        do {
            try ensureSafeDirectory(paths.backupDir, mode: 0o700, requireRootOwnership: !paths.isTestMode)
            let stagingPath = (paths.backupDir as NSString).appendingPathComponent(".staging-\(UUID().uuidString.prefix(8)).app")
            defer { try? fm.removeItem(atPath: stagingPath) }

            if paths.isTestMode {
                try fm.copyItem(atPath: appPath, toPath: stagingPath)
            } else {
                try copyBundleWithDitto(from: appPath, to: stagingPath)
            }

            let check = GuardSecurity.verifyBundleOnDisk(
                atPath: stagingPath,
                allowTestModeUnsigned: paths.isTestMode,
                pinnedDebugCDHash: pinnedDebugCDHash
            )
            guard check.valid else {
                return false
            }

            if fm.fileExists(atPath: paths.backupAppPath) {
                if renamex_np(stagingPath, paths.backupAppPath, UInt32(RENAME_SWAP)) == 0 {
                    try? fm.removeItem(atPath: stagingPath)
                    return true
                }
                try? fm.removeItem(atPath: paths.backupAppPath)
            }
            try fm.moveItem(atPath: stagingPath, toPath: paths.backupAppPath)
            return true
        } catch {
            NSLog("[thieftblock-guardd] Failed to refresh backup bundle: %@", error.localizedDescription)
            return false
        }
    }

    static func restoreFromVerifiedBackup(
        to targetAppPath: String,
        consoleUID: UInt32,
        paths: RuntimePaths,
        pinnedDebugCDHash: String?
    ) -> Bool {
        let fm = FileManager.default
        guard GuardSecurity.verifyBundleOnDisk(
            atPath: paths.backupAppPath,
            allowTestModeUnsigned: paths.isTestMode,
            pinnedDebugCDHash: pinnedDebugCDHash
        ).valid else {
            NSLog("[thieftblock-guardd] Backup bundle missing or failed signature verification")
            return false
        }

        let parentDir = (targetAppPath as NSString).deletingLastPathComponent
        var parentStat = stat()
        guard lstat(parentDir, &parentStat) == 0, (parentStat.st_mode & S_IFMT) == S_IFDIR else {
            return false
        }

        let tempRestore = (parentDir as NSString).appendingPathComponent(".ThieftBlock-restore-\(UUID().uuidString.prefix(8)).app")
        defer { try? fm.removeItem(atPath: tempRestore) }

        do {
            if paths.isTestMode {
                try fm.copyItem(atPath: paths.backupAppPath, toPath: tempRestore)
            } else {
                try copyBundleWithDitto(from: paths.backupAppPath, to: tempRestore)
                // Restore console-user ownership via lchown (never following symlinks) so future user-space Auto-Updates work seamlessly
                let pw = getpwuid(uid_t(consoleUID))
                let gid: gid_t = pw != nil ? pw!.pointee.pw_gid : gid_t(20) // staff
                recursivelyLchown(atPath: tempRestore, uid: uid_t(consoleUID), gid: gid)
            }

            // Remove any tampered symlink or corrupted bundle at targetAppPath before placing restored bundle
            var targetStat = stat()
            if lstat(targetAppPath, &targetStat) == 0 {
                if (targetStat.st_mode & S_IFMT) == S_IFLNK {
                    unlink(targetAppPath)
                } else if renamex_np(tempRestore, targetAppPath, UInt32(RENAME_SWAP)) == 0 {
                    try? fm.removeItem(atPath: tempRestore)
                    return GuardSecurity.verifyBundleOnDisk(
                        atPath: targetAppPath,
                        allowTestModeUnsigned: paths.isTestMode,
                        pinnedDebugCDHash: pinnedDebugCDHash
                    ).valid
                } else {
                    try? fm.removeItem(atPath: targetAppPath)
                }
            }

            try fm.moveItem(atPath: tempRestore, toPath: targetAppPath)
            return GuardSecurity.verifyBundleOnDisk(
                atPath: targetAppPath,
                allowTestModeUnsigned: paths.isTestMode,
                pinnedDebugCDHash: pinnedDebugCDHash
            ).valid
        } catch {
            NSLog("[thieftblock-guardd] Failed restoring backup to %@: %@", targetAppPath, error.localizedDescription)
            return false
        }
    }

    private static func recursivelyLchown(atPath rootPath: String, uid: uid_t, gid: gid_t) {
        _ = lchown(rootPath, uid, gid)
        let rootURL = URL(fileURLWithPath: rootPath)
        guard let enumerator = FileManager.default.enumerator(
            at: rootURL,
            includingPropertiesForKeys: nil,
            options: []
        ) else {
            return
        }
        for case let itemURL as URL in enumerator {
            _ = lchown(itemURL.path, uid, gid)
        }
    }
}

// MARK: - Watchdog Daemon Core

private final class SelfGuardDaemon {
    private let paths: RuntimePaths
    private let queue = DispatchQueue(label: "pro.thieftblock.selfguard.daemon")
    private var state: SelfGuardProtocol.PersistedDaemonState
    private var listenFD: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private var processSource: DispatchSourceProcess?
    private var dynamicStore: SCDynamicStore?

    private var monitoredPID: Int32 = 0
    private var monitoredPIDVersion: UInt32 = 0
    private var quitLeasePID: Int32 = 0
    private var quitLeasePIDVersion: UInt32 = 0
    private var quitLeaseDeadline: Date = .distantPast
    private var updateLeaseDeadline: Date = .distantPast
    private var pendingUpdateRecoveryWork: DispatchWorkItem?
    private var pendingRelaunchWork: DispatchWorkItem?
    private var recentCrashTimestamps: [Date] = []
    private var sawConsoleLogoutWhilePaused = false

    init(paths: RuntimePaths, initialState: SelfGuardProtocol.PersistedDaemonState) {
        self.paths = paths
        self.state = initialState
    }

    func start() throws {
        signal(SIGPIPE, SIG_IGN)

        // If the Mac rebooted since an in-app Quit pause, clear the single-session pause immediately.
        let currentBoot = SelfGuardProtocol.currentSystemBootTimeSeconds()
        if state.pausedUntilNextLaunch,
           let pausedBoot = state.pausedBootTimeSec,
           pausedBoot > 0,
           currentBoot > 0,
           pausedBoot != currentBoot {
            state.pausedUntilNextLaunch = false
            state.pausedBootTimeSec = nil
            saveState()
        }

        try startSocketListener()
        if !paths.isTestMode {
            startConsoleSessionObserver()
        }

        queue.async { [weak self] in
            self?.bootstrapInitialSupervision()
        }
    }

    private func startSocketListener() throws {
        let sockPath = paths.socketPath
        var st = stat()
        if lstat(sockPath, &st) == 0 {
            unlink(sockPath)
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxSunPath = MemoryLayout.size(ofValue: addr.sun_path)
        let utf8 = Array(sockPath.utf8)
        guard !utf8.isEmpty && utf8.count < maxSunPath else {
            close(fd)
            throw NSError(
                domain: "pro.thieftblock.selfguard",
                code: 12,
                userInfo: [NSLocalizedDescriptionKey: "Socket path exceeds sockaddr_un limit: \(sockPath)"]
            )
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            for idx in 0..<utf8.count {
                rawBuf[idx] = utf8[idx]
            }
            rawBuf[utf8.count] = 0
        }

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        // Socket permissions allow the console user's ThieftBlock.app to connect;
        // every connection is strictly authenticated via kernel `LOCAL_PEERTOKEN` + `SecCode`.
        _ = chmod(sockPath, paths.isTestMode ? 0o600 : 0o666)
        guard listen(fd, 8) == 0 else {
            let err = errno
            close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        self.listenFD = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        src.setEventHandler { [weak self] in
            self?.acceptPendingClients()
        }
        src.setCancelHandler {
            close(fd)
        }
        self.acceptSource = src
        src.resume()
    }

    private func startConsoleSessionObserver() {
        let callback: SCDynamicStoreCallBack = { _, _, info in
            guard let info else { return }
            let daemon = Unmanaged<SelfGuardDaemon>.fromOpaque(info).takeUnretainedValue()
            daemon.handleConsoleUserChanged()
        }
        var ctx = SCDynamicStoreContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil,
            release: nil,
            copyDescription: nil
        )
        guard let store = SCDynamicStoreCreate(nil, "pro.thieftblock.selfguard" as CFString, callback, &ctx) else {
            return
        }
        let keys = ["State:/Users/ConsoleUser" as CFString] as CFArray
        if SCDynamicStoreSetNotificationKeys(store, keys, nil),
           SCDynamicStoreSetDispatchQueue(store, queue) {
            self.dynamicStore = store
        }
    }

    private func handleConsoleUserChanged() {
        var uid: uid_t = 0
        let name = SCDynamicStoreCopyConsoleUser(nil, &uid, nil) as String?
        let isLoggedOut = (name == nil || name == "loginwindow" || uid == 0)

        if isLoggedOut {
            if state.pausedUntilNextLaunch {
                sawConsoleLogoutWhilePaused = true
            }
            return
        }

        if uid == uid_t(state.consoleUID) {
            if state.pausedUntilNextLaunch && sawConsoleLogoutWhilePaused {
                sawConsoleLogoutWhilePaused = false
                state.pausedUntilNextLaunch = false
                state.pausedBootTimeSec = nil
                saveState()
            }
            if !state.pausedUntilNextLaunch && monitoredPID <= 1 {
                scheduleRelaunch(delayMilliseconds: 600)
            }
        }
    }

    private func bootstrapInitialSupervision() {
        guard !state.pausedUntilNextLaunch else { return }
        if let existingPID = findAlreadyRunningVerifiedInstance() {
            attachProcessMonitor(pid: existingPID, pidVersion: 0)
            return
        }
        if isTargetUserOnConsole() {
            scheduleRelaunch(delayMilliseconds: 250)
        }
    }

    private func findAlreadyRunningVerifiedInstance() -> Int32? {
        let count = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        guard count > 0 else { return nil }
        let capacity = Int(count) / MemoryLayout<Int32>.size + 32
        var pids = [Int32](repeating: 0, count: capacity)
        let bytes = pids.withUnsafeMutableBytes { buf in
            proc_listpids(UInt32(PROC_ALL_PIDS), 0, buf.baseAddress, Int32(buf.count))
        }
        guard bytes > 0 else { return nil }
        let total = min(pids.count, Int(bytes) / MemoryLayout<Int32>.size)
        let selfPID = getpid()

        let expectedExecPrefix = state.monitoredAppPath + "/"
        for idx in 0..<total {
            let pid = pids[idx]
            guard pid > 1, pid != selfPID else { continue }
            var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            guard proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count)) > 0 else { continue }
            let execPath = String(cString: pathBuf)
            guard execPath == state.monitoredAppPath || execPath.hasPrefix(expectedExecPrefix) else {
                continue
            }
            if GuardSecurity.verifyLivePID(
                pid,
                expectedUID: uid_t(state.consoleUID),
                allowTestModeUnsigned: paths.isTestMode,
                pinnedDebugCDHash: state.pinnedDebugCDHash
            ) {
                return pid
            }
        }
        return nil
    }

    private func acceptPendingClients() {
        var clientAddr = sockaddr_un()
        var addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                accept(listenFD, sa, &addrLen)
            }
        }
        guard clientFD >= 0 else { return }
        defer { close(clientFD) }

        var noSigPipe: Int32 = 1
        _ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 1, tv_usec: 500_000)
        _ = setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var peerToken = audit_token_t()
        var tokenLen = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(clientFD, SOL_LOCAL, LOCAL_PEERTOKEN, &peerToken, &tokenLen) == 0,
              tokenLen == socklen_t(MemoryLayout<audit_token_t>.size) else {
            sendResponse(SelfGuardProtocol.IPCResponse(ok: false, error: "missing_peer_token"), to: clientFD)
            return
        }

        let peer = GuardSecurity.verifySocketPeer(
            auditToken: peerToken,
            allowTestModeUnsigned: paths.isTestMode,
            allowedTestExecPaths: paths.allowedTestExecPaths,
            pinnedDebugCDHash: state.pinnedDebugCDHash
        )
        // Only the verified ThieftBlock application running as the console user (or root) may invoke IPC commands.
        guard peer.valid, (peer.euid == uid_t(state.consoleUID) || peer.euid == 0) else {
            sendResponse(SelfGuardProtocol.IPCResponse(ok: false, error: "unauthorized_peer"), to: clientFD)
            return
        }

        guard let requestData = readLineFrame(from: clientFD),
              let request = try? JSONDecoder().decode(SelfGuardProtocol.IPCRequest.self, from: requestData) else {
            sendResponse(SelfGuardProtocol.IPCResponse(ok: false, error: "invalid_request"), to: clientFD)
            return
        }

        let response = handleAuthenticatedRequest(request, peerPID: peer.pid, peerPIDVersion: peer.pidVersion, peerExecPath: peer.executablePath)
        sendResponse(response, to: clientFD)
    }

    private func handleAuthenticatedRequest(
        _ request: SelfGuardProtocol.IPCRequest,
        peerPID: Int32,
        peerPIDVersion: UInt32,
        peerExecPath: String
    ) -> SelfGuardProtocol.IPCResponse {
        switch request.command {
        case .status:
            return currentStatusResponse(ok: true)

        case .register:
            pendingUpdateRecoveryWork?.cancel()
            pendingUpdateRecoveryWork = nil
            pendingRelaunchWork?.cancel()
            pendingRelaunchWork = nil

            if let candidateAppPath = request.appPath, !candidateAppPath.isEmpty {
                let resolved = resolveBundleRoot(from: candidateAppPath, fallbackExecPath: peerExecPath)
                let verify = GuardSecurity.verifyBundleOnDisk(
                    atPath: resolved,
                    allowTestModeUnsigned: paths.isTestMode,
                    pinnedDebugCDHash: state.pinnedDebugCDHash
                )
                if verify.valid {
                    let pathChanged = (state.monitoredAppPath != resolved)
                    state.monitoredAppPath = resolved
                    // Refresh root-owned backup if missing or after an app update / path move
                    if pathChanged || !FileManager.default.fileExists(atPath: paths.backupAppPath) {
                        _ = SecureFS.stageAndRefreshBackup(
                            from: resolved,
                            paths: paths,
                            pinnedDebugCDHash: state.pinnedDebugCDHash
                        )
                    } else if updateLeaseDeadline > Date() {
                        _ = SecureFS.stageAndRefreshBackup(
                            from: resolved,
                            paths: paths,
                            pinnedDebugCDHash: state.pinnedDebugCDHash
                        )
                    }
                }
            }

            state.pausedUntilNextLaunch = false
            state.pausedBootTimeSec = nil
            sawConsoleLogoutWhilePaused = false
            quitLeasePID = 0
            quitLeaseDeadline = .distantPast
            updateLeaseDeadline = .distantPast
            saveState()

            attachProcessMonitor(pid: peerPID, pidVersion: peerPIDVersion)
            return currentStatusResponse(ok: true)

        case .prepareQuit:
            guard peerPID == monitoredPID,
                  (monitoredPIDVersion == 0 || peerPIDVersion == monitoredPIDVersion) else {
                return currentStatusResponse(ok: false, error: "not_active_monitored_instance")
            }
            quitLeasePID = peerPID
            quitLeasePIDVersion = peerPIDVersion
            quitLeaseDeadline = Date().addingTimeInterval(20.0)
            state.pausedUntilNextLaunch = true
            state.pausedBootTimeSec = SelfGuardProtocol.currentSystemBootTimeSeconds()
            sawConsoleLogoutWhilePaused = false
            saveState()
            return currentStatusResponse(ok: true)

        case .prepareUpdate:
            guard peerPID == monitoredPID,
                  (monitoredPIDVersion == 0 || peerPIDVersion == monitoredPIDVersion) else {
                return currentStatusResponse(ok: false, error: "not_active_monitored_instance")
            }
            updateLeaseDeadline = Date().addingTimeInterval(45.0)
            return currentStatusResponse(ok: true)

        case .ackUnexpectedExit:
            state.lastUnexpectedExit = nil
            saveState()
            return currentStatusResponse(ok: true)
        }
    }

    private func resolveBundleRoot(from requestedPath: String, fallbackExecPath: String) -> String {
        var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
        if Darwin.realpath(requestedPath, &buf) != nil {
            let real = String(cString: buf)
            if paths.isTestMode || real.hasSuffix(".app") {
                return real
            }
        }
        if let range = fallbackExecPath.range(of: ".app/Contents/", options: .backwards) {
            return String(fallbackExecPath[..<range.lowerBound]) + ".app"
        }
        return requestedPath
    }

    private func attachProcessMonitor(pid: Int32, pidVersion: UInt32) {
        if monitoredPID == pid && processSource != nil {
            if pidVersion != 0 { monitoredPIDVersion = pidVersion }
            return
        }
        processSource?.cancel()
        processSource = nil
        monitoredPID = pid
        monitoredPIDVersion = pidVersion

        let src = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: queue)
        src.setEventHandler { [weak self] in
            self?.handleMonitoredProcessExited(exitedPID: pid)
        }
        processSource = src
        src.resume()

        // Guard against race where `pid` exited right before `makeProcessSource` attached
        if kill(pid, 0) == -1 && errno == ESRCH {
            handleMonitoredProcessExited(exitedPID: pid)
        }
    }

    private func handleMonitoredProcessExited(exitedPID: Int32) {
        guard monitoredPID == exitedPID else { return }
        processSource?.cancel()
        processSource = nil
        let exitedVersion = monitoredPIDVersion
        monitoredPID = 0
        monitoredPIDVersion = 0

        let now = Date()

        // 1. Authorized in-app Quit lease?
        if quitLeasePID == exitedPID,
           (exitedVersion == 0 || quitLeasePIDVersion == exitedVersion),
           now <= quitLeaseDeadline {
            quitLeasePID = 0
            quitLeaseDeadline = .distantPast
            return
        }
        if state.pausedUntilNextLaunch {
            return
        }

        // 2. Verified Auto-Update handover lease?
        if now <= updateLeaseDeadline {
            pendingUpdateRecoveryWork?.cancel()
            let recovery = DispatchWorkItem { [weak self] in
                guard let self, self.monitoredPID == 0, !self.state.pausedUntilNextLaunch else { return }
                self.relaunchProtectedApplication(exitedPID: exitedPID, reasonSummary: "Update relaunch timeout")
            }
            pendingUpdateRecoveryWork = recovery
            queue.asyncAfter(deadline: .now() + .seconds(20), execute: recovery)
            return
        }

        // 3. Unexpected termination (SIGKILL, SIGSEGV, crash, external force-quit)!
        recentCrashTimestamps.removeAll { now.timeIntervalSince($0) > 20.0 }
        recentCrashTimestamps.append(now)

        // Instant relaunch (<120ms) on kill -9; gentle backoff only if crashing repeatedly in a tight loop.
        let delayMs: Int
        if recentCrashTimestamps.count <= 2 {
            delayMs = 100
        } else if recentCrashTimestamps.count <= 5 {
            delayMs = 1200
        } else {
            delayMs = 4000
        }

        scheduleRelaunch(delayMilliseconds: delayMs, unexpectedExitPID: exitedPID)
    }

    private func scheduleRelaunch(delayMilliseconds: Int, unexpectedExitPID: Int32? = nil) {
        pendingRelaunchWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.monitoredPID == 0, !self.state.pausedUntilNextLaunch else { return }
            if let alreadyRunning = self.findAlreadyRunningVerifiedInstance() {
                self.attachProcessMonitor(pid: alreadyRunning, pidVersion: 0)
                return
            }
            self.relaunchProtectedApplication(
                exitedPID: unexpectedExitPID,
                reasonSummary: "Unexpected external termination or crash"
            )
        }
        pendingRelaunchWork = work
        queue.asyncAfter(deadline: .now() + .milliseconds(delayMilliseconds), execute: work)
    }

    private func relaunchProtectedApplication(exitedPID: Int32?, reasonSummary: String) {
        guard isTargetUserOnConsole() else { return }

        var restoredBackup = false
        let appPath = state.monitoredAppPath
        let diskVerify = GuardSecurity.verifyBundleOnDisk(
            atPath: appPath,
            allowTestModeUnsigned: paths.isTestMode,
            pinnedDebugCDHash: state.pinnedDebugCDHash
        )
        if !diskVerify.valid {
            NSLog("[thieftblock-guardd] Monitored bundle missing or tampered at %@; restoring verified backup", appPath)
            guard SecureFS.restoreFromVerifiedBackup(
                to: appPath,
                consoleUID: state.consoleUID,
                paths: paths,
                pinnedDebugCDHash: state.pinnedDebugCDHash
            ) else {
                NSLog("[thieftblock-guardd] Cannot relaunch: verified backup restore failed")
                return
            }
            restoredBackup = true
        }

        if let pid = exitedPID, pid > 0 {
            state.lastUnexpectedExit = SelfGuardProtocol.UnexpectedExitRecord(
                pid: pid,
                timestamp: Date(),
                exitSummary: reasonSummary,
                restoredFromBackup: restoredBackup
            )
            saveState()
        }

        if paths.isTestMode {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: appPath)
            proc.arguments = [paths.socketPath]
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = FileHandle.nullDevice
            do {
                try proc.run()
                attachProcessMonitor(pid: proc.processIdentifier, pidVersion: 0)
            } catch {
                NSLog("[thieftblock-guardd] Test relaunch failed: %@", error.localizedDescription)
            }
            return
        }

        // Launch strictly inside the unprivileged console user's Aqua session (never as root!).
        let uidStr = "\(state.consoleUID)"
        let launcher = Process()
        launcher.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        launcher.arguments = [
            "asuser", uidStr,
            "/usr/bin/sudo", "-u", "#\(uidStr)",
            "/usr/bin/open", "-g", appPath
        ]
        launcher.standardInput = FileHandle.nullDevice
        launcher.standardOutput = FileHandle.nullDevice
        launcher.standardError = FileHandle.nullDevice
        do {
            try launcher.run()
            launcher.waitUntilExit()
        } catch {
            NSLog("[thieftblock-guardd] launchctl asuser relaunch failed: %@", error.localizedDescription)
        }

        // If the relaunched instance does not self-register over the socket within 3s, check proc table / retry gently
        queue.asyncAfter(deadline: .now() + .seconds(3)) { [weak self] in
            guard let self, self.monitoredPID == 0, !self.state.pausedUntilNextLaunch else { return }
            if let pid = self.findAlreadyRunningVerifiedInstance() {
                self.attachProcessMonitor(pid: pid, pidVersion: 0)
            }
        }
    }

    private func isTargetUserOnConsole() -> Bool {
        if paths.isTestMode { return true }
        var st = stat()
        guard stat("/dev/console", &st) == 0 else { return false }
        return st.st_uid == uid_t(state.consoleUID) && st.st_uid >= 501
    }

    private func currentStatusResponse(ok: Bool, error: String? = nil) -> SelfGuardProtocol.IPCResponse {
        let hasBackup = FileManager.default.fileExists(atPath: paths.backupAppPath)
        return SelfGuardProtocol.IPCResponse(
            ok: ok,
            error: error,
            monitoring: monitoredPID > 1 && !state.pausedUntilNextLaunch,
            pausedUntilNextLaunch: state.pausedUntilNextLaunch,
            monitoredPID: monitoredPID,
            monitoredAppPath: state.monitoredAppPath,
            hasVerifiedBackup: hasBackup,
            lastUnexpectedExit: state.lastUnexpectedExit
        )
    }

    private func readLineFrame(from fd: Int32) -> Data? {
        var buffer = Data()
        buffer.reserveCapacity(256)
        var chunk = [UInt8](repeating: 0, count: 512)
        while buffer.count < SelfGuardProtocol.maxFrameBytes {
            let n = read(fd, &chunk, chunk.count)
            if n > 0 {
                if let nlIndex = chunk[0..<n].firstIndex(of: UInt8(ascii: "\n")) {
                    buffer.append(contentsOf: chunk[0..<nlIndex])
                    return buffer
                }
                buffer.append(contentsOf: chunk[0..<n])
            } else if n == 0 {
                return buffer.isEmpty ? nil : buffer
            } else {
                if errno == EINTR { continue }
                return nil
            }
        }
        return nil
    }

    private func sendResponse(_ response: SelfGuardProtocol.IPCResponse, to fd: Int32) {
        let encoder = JSONEncoder()
        guard var data = try? encoder.encode(response) else { return }
        data.append(UInt8(ascii: "\n"))
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var sent = 0
            while sent < rawBuf.count {
                let n = write(fd, base.advanced(by: sent), rawBuf.count - sent)
                if n > 0 {
                    sent += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }
    }

    private func saveState() {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(state) else { return }
        let url = URL(fileURLWithPath: paths.stateFilePath)
        try? data.write(to: url, options: .atomic)
        _ = chmod(paths.stateFilePath, 0o600)
        if !paths.isTestMode {
            _ = chown(paths.stateFilePath, 0, 0)
        }
    }
}

// MARK: - Privileged CLI Entrypoint (`--install-daemon` / `--uninstall-daemon` / `--daemon` / `--test-root`)

private enum GuardCLI {
    static func run() -> Int32 {
        let args = CommandLine.arguments
        if args.contains("--install-daemon") {
            return installDaemon(args: args)
        }
        if args.contains("--uninstall-daemon") {
            return uninstallDaemon()
        }
        #if DEBUG
        if let testRootIdx = args.firstIndex(of: "--test-root"), testRootIdx + 1 < args.count {
            return runTestDaemon(args: args, testRoot: args[testRootIdx + 1])
        }
        #endif
        return runProductionDaemon()
    }

    private static func argumentValue(_ flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return args[idx + 1]
    }

    private static func installDaemon(args: [String]) -> Int32 {
        guard geteuid() == 0 else {
            fputs("thieftblock-guardd --install-daemon requires root privileges.\n", stderr)
            return 1
        }
        guard let rawAppPath = argumentValue("--app-bundle", in: args),
              let uidStr = argumentValue("--console-uid", in: args),
              let consoleUID = UInt32(uidStr),
              consoleUID >= 501 else {
            fputs("Usage: thieftblock-guardd --install-daemon --app-bundle <ThieftBlock.app> --console-uid <uid>\n", stderr)
            return 2
        }

        var realBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
        guard Darwin.realpath(rawAppPath, &realBuf) != nil else {
            fputs("Could not resolve realpath of application bundle.\n", stderr)
            return 3
        }
        let appBundlePath = String(cString: realBuf)
        guard appBundlePath.hasSuffix(".app"),
              !appBundlePath.hasPrefix("/tmp/"),
              !appBundlePath.hasPrefix("/private/tmp/"),
              !appBundlePath.hasPrefix("/var/tmp/"),
              !appBundlePath.hasPrefix("/private/var/tmp/") else {
            fputs("Application bundle must be a valid permanent .app path (not in /tmp).\n", stderr)
            return 4
        }

        let verify = GuardSecurity.verifyBundleOnDisk(
            atPath: appBundlePath,
            allowTestModeUnsigned: false,
            pinnedDebugCDHash: nil
        )
        guard verify.valid else {
            fputs("ThieftBlock.app failed cryptographic signature verification.\n", stderr)
            return 5
        }

        let pinnedDebugHash: String? = {
            #if DEBUG
            return GuardSecurity.isSelfSignedWithAppleTeam() ? nil : verify.cdHash
            #else
            return nil
            #endif
        }()

        let fm = FileManager.default
        let paths = RuntimePaths.production

        do {
            try SecureFS.ensureSafeDirectory("/Library/Application Support/ThieftBlock", mode: 0o755, requireRootOwnership: true)
            try SecureFS.ensureSafeDirectory(paths.rootDir, mode: 0o755, requireRootOwnership: true)
            try SecureFS.ensureSafeDirectory(paths.backupDir, mode: 0o700, requireRootOwnership: true)

            // Install verified daemon binary to root-owned `/Library/Application Support/ThieftBlock/SelfGuard/thieftblock-guardd`
            var selfPathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            var selfPathSize = UInt32(selfPathBuf.count)
            guard _NSGetExecutablePath(&selfPathBuf, &selfPathSize) == 0 else {
                fputs("Could not resolve helper executable path.\n", stderr)
                return 6
            }
            var realSelfBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
            let selfExecPath = Darwin.realpath(selfPathBuf, &realSelfBuf) != nil
                ? String(cString: realSelfBuf)
                : String(cString: selfPathBuf)

            let stagedBinary = SelfGuardProtocol.installedDaemonBinaryPath + ".tmp"
            try? fm.removeItem(atPath: stagedBinary)
            try fm.copyItem(atPath: selfExecPath, toPath: stagedBinary)
            _ = chown(stagedBinary, 0, 0)
            _ = chmod(stagedBinary, 0o755)
            if fm.fileExists(atPath: SelfGuardProtocol.installedDaemonBinaryPath) {
                try? fm.removeItem(atPath: SelfGuardProtocol.installedDaemonBinaryPath)
            }
            try fm.moveItem(atPath: stagedBinary, toPath: SelfGuardProtocol.installedDaemonBinaryPath)
            _ = chown(SelfGuardProtocol.installedDaemonBinaryPath, 0, 0)
            _ = chmod(SelfGuardProtocol.installedDaemonBinaryPath, 0o755)

            // Stage & verify root-owned backup copy of `ThieftBlock.app`
            guard SecureFS.stageAndRefreshBackup(
                from: appBundlePath,
                paths: paths,
                pinnedDebugCDHash: pinnedDebugHash
            ) else {
                fputs("Failed to stage verified backup copy of ThieftBlock.app.\n", stderr)
                return 7
            }

            // Write initial daemon state (`0600`, `root:wheel`)
            let state = SelfGuardProtocol.PersistedDaemonState(
                monitoredAppPath: appBundlePath,
                consoleUID: consoleUID,
                pausedUntilNextLaunch: false,
                pausedBootTimeSec: nil,
                pinnedDebugCDHash: pinnedDebugHash,
                lastUnexpectedExit: nil
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let stateData = try encoder.encode(state)
            try stateData.write(to: URL(fileURLWithPath: paths.stateFilePath), options: .atomic)
            _ = chown(paths.stateFilePath, 0, 0)
            _ = chmod(paths.stateFilePath, 0o600)

            // Write `/Library/LaunchDaemons/pro.thieftblock.selfguard.plist` (`0644`, `root:wheel`)
            var plistStat = stat()
            if lstat(SelfGuardProtocol.daemonPlistPath, &plistStat) == 0,
               (plistStat.st_mode & S_IFMT) == S_IFLNK {
                unlink(SelfGuardProtocol.daemonPlistPath)
            }
            let plistDict: [String: Any] = [
                "Label": SelfGuardProtocol.daemonLabel,
                "ProgramArguments": [SelfGuardProtocol.installedDaemonBinaryPath, "--daemon"],
                "RunAtLoad": true,
                "KeepAlive": true,
                "ProcessType": "Adaptive"
            ]
            let plistData = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .xml, options: 0)
            try plistData.write(to: URL(fileURLWithPath: SelfGuardProtocol.daemonPlistPath), options: .atomic)
            _ = chown(SelfGuardProtocol.daemonPlistPath, 0, 0)
            _ = chmod(SelfGuardProtocol.daemonPlistPath, 0o644)

            // Reload system LaunchDaemon
            _ = runLaunchctl(["bootout", "system/\(SelfGuardProtocol.daemonLabel)"])
            usleep(80_000)
            let bootStatus = runLaunchctl(["bootstrap", "system", SelfGuardProtocol.daemonPlistPath])
            if bootStatus != 0 {
                // Fallback for older launchd state where service was disabled
                _ = runLaunchctl(["enable", "system/\(SelfGuardProtocol.daemonLabel)"])
                let retry = runLaunchctl(["bootstrap", "system", SelfGuardProtocol.daemonPlistPath])
                if retry != 0 {
                    fputs("launchctl bootstrap returned status \(retry).\n", stderr)
                    return 8
                }
            }
            _ = runLaunchctl(["kickstart", "-k", "system/\(SelfGuardProtocol.daemonLabel)"])
            return 0
        } catch {
            fputs("Install failed: \(error.localizedDescription)\n", stderr)
            return 9
        }
    }

    private static func uninstallDaemon() -> Int32 {
        guard geteuid() == 0 else {
            fputs("thieftblock-guardd --uninstall-daemon requires root privileges.\n", stderr)
            return 1
        }
        _ = runLaunchctl(["bootout", "system/\(SelfGuardProtocol.daemonLabel)"])
        let fm = FileManager.default
        try? fm.removeItem(atPath: SelfGuardProtocol.daemonPlistPath)
        unlink(SelfGuardProtocol.productionSocketPath)
        try? fm.removeItem(atPath: SelfGuardProtocol.rootDirectoryPath)
        return 0
    }

    @discardableResult
    private static func runLaunchctl(_ arguments: [String]) -> Int32 {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        proc.arguments = arguments
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus
        } catch {
            return -1
        }
    }

    private static func runProductionDaemon() -> Int32 {
        guard geteuid() == 0 else {
            fputs("thieftblock-guardd --daemon must run as root.\n", stderr)
            return 1
        }
        let paths = RuntimePaths.production
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: paths.stateFilePath)),
              let state = try? JSONDecoder().decode(SelfGuardProtocol.PersistedDaemonState.self, from: data) else {
            fputs("thieftblock-guardd: missing or unreadable state.json.\n", stderr)
            return 2
        }
        let daemon = SelfGuardDaemon(paths: paths, initialState: state)
        do {
            try daemon.start()
            dispatchMain()
        } catch {
            fputs("thieftblock-guardd startup error: \(error.localizedDescription)\n", stderr)
            return 3
        }
    }

    #if DEBUG
    /// Hermetic unprivileged mode used strictly by `ThieftBlockTests` (`geteuid() != 0` enforced and compiled out in Release!).
    private static func runTestDaemon(args: [String], testRoot: String) -> Int32 {
        guard geteuid() != 0 else {
            fputs("--test-root is forbidden when running as root.\n", stderr)
            return 1
        }
        guard let socketPath = argumentValue("--socket", in: args),
              let appPath = argumentValue("--app-bundle", in: args) else {
            fputs("Usage: thieftblock-guardd --test-root <dir> --socket <sock> --app-bundle <exec> [--allow-client <exec>]\n", stderr)
            return 2
        }
        var allowedExecs = Set<String>()
        var realAppBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
        let canonicalApp = Darwin.realpath(appPath, &realAppBuf) != nil ? String(cString: realAppBuf) : appPath
        allowedExecs.insert(canonicalApp)
        for (idx, tok) in args.enumerated() where tok == "--allow-client" && idx + 1 < args.count {
            var cBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
            let raw = args[idx + 1]
            let resolved = Darwin.realpath(raw, &cBuf) != nil ? String(cString: cBuf) : raw
            allowedExecs.insert(resolved)
        }

        let backupDir = (testRoot as NSString).appendingPathComponent("Backup")
        let paths = RuntimePaths(
            rootDir: testRoot,
            backupDir: backupDir,
            backupAppPath: (backupDir as NSString).appendingPathComponent("TargetBin"),
            stateFilePath: (testRoot as NSString).appendingPathComponent("state.json"),
            socketPath: socketPath,
            isTestMode: true,
            allowedTestExecPaths: allowedExecs
        )
        try? FileManager.default.createDirectory(atPath: testRoot, withIntermediateDirectories: true)
        _ = SecureFS.stageAndRefreshBackup(from: canonicalApp, paths: paths, pinnedDebugCDHash: nil)

        let initialState: SelfGuardProtocol.PersistedDaemonState
        if let existing = try? Data(contentsOf: URL(fileURLWithPath: paths.stateFilePath)),
           let decoded = try? JSONDecoder().decode(SelfGuardProtocol.PersistedDaemonState.self, from: existing) {
            initialState = decoded
        } else {
            initialState = SelfGuardProtocol.PersistedDaemonState(
                monitoredAppPath: canonicalApp,
                consoleUID: UInt32(getuid())
            )
        }

        let daemon = SelfGuardDaemon(paths: paths, initialState: initialState)
        do {
            try daemon.start()
            dispatchMain()
        } catch {
            fputs("thieftblock-guardd test startup error: \(error.localizedDescription)\n", stderr)
            return 3
        }
    }
    #endif
}

exit(GuardCLI.run())
