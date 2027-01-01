import CryptoKit
import Darwin
import Foundation
import Security
import SystemConfiguration

// MARK: - Minimal Privileged Watchdog (`thieftblock-guardd`)
//
// Hardened Security Invariants:
// - `CWE-269` / `CWE-59` / `CWE-367`: Never runs `ThieftBlock.app` as root and never writes or `chown`s inside user-writable
//   directories as root. Bundle verification happens inside a `0700` `root:wheel` staging directory (`SelfGuard/.staging`),
//   while bundle restoration (`--restore-as-user`) and GUI relaunch (`--exec-open-as-user`) drop POSIX `gid` + `uid`
//   irrevocably to `consoleUID` (`getuid() == consoleUID && geteuid() != 0`) before touching user paths or calling `/usr/bin/open`.
//   If the user directory is unwritable (`chmod 000` DoS), launches directly from the immutable `root:wheel` `Backup/ThieftBlock.app`.
// - `CWE-377` / `CWE-732`: Sets `umask(0o077)` on entry so atomic temp files and `state.json` are born `0600`/`0700`.
// - `CWE-693`: Monitors both `EVFILT_PROC` (`NOTE_EXIT`) AND BSD `SSTOP` (`pbi_status == 4`) so an attacker sending `SIGSTOP`
//   (`kill -STOP`) to freeze `ThieftBlock` without killing it is immediately unfrozen via `SIGCONT` and logged as tamper evidence.
// - `CWE-400`: Pre-filters `LOCAL_PEERTOKEN` (`euid` + `proc_pidpath_audittoken`) in microseconds before `SecCode` evaluation
//   and bounds concurrent IPC socket workers (`maxConcurrentClients = 4`) off the main watchdog queue so local connection
//   or slowloris floods can never stall process supervision.
// - `CWE-20` / `CWE-73`: Derives/validates `.register` bundle paths strictly against the kernel-verified `peer.executablePath`.

private struct RuntimePaths {
    let rootDir: String
    let stagingDir: String
    let backupDir: String
    let backupAppPath: String
    let stateFilePath: String
    let socketPath: String
    let helperBinaryPath: String
    let isTestMode: Bool
    let allowTestHelperSelfUpgrade: Bool
    let exitOnSelfUpgradeInTestMode: Bool
    let allowedTestExecPaths: Set<String>
    let testObserverExecPaths: Set<String>

    static let production = RuntimePaths(
        rootDir: SelfGuardProtocol.rootDirectoryPath,
        stagingDir: SelfGuardProtocol.stagingDirectoryPath,
        backupDir: SelfGuardProtocol.backupDirectoryPath,
        backupAppPath: SelfGuardProtocol.backupAppBundlePath,
        stateFilePath: SelfGuardProtocol.stateFilePath,
        socketPath: SelfGuardProtocol.productionSocketPath,
        helperBinaryPath: SelfGuardProtocol.installedDaemonBinaryPath,
        isTestMode: false,
        allowTestHelperSelfUpgrade: false,
        exitOnSelfUpgradeInTestMode: false,
        allowedTestExecPaths: [],
        testObserverExecPaths: []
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

    /// Compiled Apple-anchored Team ID requirement for the embedded `thieftblock-guardd` executable (`pro.thieftblock.selfguard`).
    private static let helperRequirement: SecRequirement? = {
        let reqStr = """
        identifier "\(SelfGuardProtocol.daemonLabel)" \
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
              let code = selfCode else {
            return false
        }
        let teamReqStr = "anchor apple generic and certificate leaf[subject.OU] = \"\(SelfGuardProtocol.expectedTeamID)\""
        var daemonReq: SecRequirement?
        guard SecRequirementCreateWithString(teamReqStr as CFString, [], &daemonReq) == errSecSuccess,
              let dReq = daemonReq else {
            return false
        }
        return SecCodeCheckValidity(code, [], dReq) == errSecSuccess
    }

    static func isPermittedPermanentBundlePath(_ path: String, isTestMode: Bool) -> Bool {
        if isTestMode {
            return !path.isEmpty && path.hasPrefix("/") && !path.contains("/../")
        }
        guard path.hasSuffix(".app"),
              path.hasPrefix("/"),
              !path.contains("/../"),
              !path.contains("/.Trash/"),
              !path.hasPrefix("/Volumes/"),
              !path.hasPrefix("/tmp/"),
              !path.hasPrefix("/private/tmp/"),
              !path.hasPrefix("/var/tmp/"),
              !path.hasPrefix("/private/var/tmp/") else {
            return false
        }
        return true
    }

    /// Verifies an on-disk `thieftblock-guardd` executable (`S_IFREG`, non-symlink, executable, and Apple Team signed).
    static func verifyHelperBinaryOnDisk(atPath path: String, allowTestModeUnsigned: Bool) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              access(path, X_OK) == 0 else {
            return false
        }
        if allowTestModeUnsigned {
            #if DEBUG
            return true
            #else
            return false
            #endif
        }

        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &staticCode) == errSecSuccess,
              let code = staticCode else {
            return false
        }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate)
        if let req = helperRequirement,
           SecStaticCodeCheckValidityWithErrors(code, flags, req, nil) == errSecSuccess {
            return true
        }
        #if DEBUG
        if !isSelfSignedWithAppleTeam(),
           SecStaticCodeCheckValidityWithErrors(code, [], nil, nil) == errSecSuccess {
            return true
        }
        #endif
        return false
    }

    static func signedHelperVersion(_ path: String) -> SelfGuardProtocol.GuardBundleVersion? {
        var code: SecStaticCode?
        guard verifyHelperBinaryOnDisk(atPath: path, allowTestModeUnsigned: false),
              SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess,
              let code else { return nil }
        return extractCDHashAndVersion(from: code, fallbackBundlePath: nil).version
    }

    static func hasEmbeddedSelfGuardHelper(atBundlePath bundlePath: String, allowTestModeUnsigned: Bool) -> Bool {
        let contentsDir = (bundlePath as NSString).appendingPathComponent("Contents")
        let macOSDir = (contentsDir as NSString).appendingPathComponent("MacOS")
        var cStat = stat()
        var mStat = stat()
        guard lstat(contentsDir, &cStat) == 0, (cStat.st_mode & S_IFMT) == S_IFDIR,
              lstat(macOSDir, &mStat) == 0, (mStat.st_mode & S_IFMT) == S_IFDIR else {
            return false
        }
        let helperPath = (macOSDir as NSString).appendingPathComponent(SelfGuardProtocol.embeddedHelperExecutableName)
        return verifyHelperBinaryOnDisk(atPath: helperPath, allowTestModeUnsigned: allowTestModeUnsigned)
    }

    private static func readBundleInfoPlistOnDisk(atBundlePath bundlePath: String) -> [String: Any]? {
        let contentsDir = (bundlePath as NSString).appendingPathComponent("Contents")
        let plistPath = (contentsDir as NSString).appendingPathComponent("Info.plist")
        var cStat = stat()
        var pStat = stat()
        guard lstat(contentsDir, &cStat) == 0, (cStat.st_mode & S_IFMT) == S_IFDIR,
              lstat(plistPath, &pStat) == 0, (pStat.st_mode & S_IFMT) == S_IFREG,
              let data = try? Data(contentsOf: URL(fileURLWithPath: plistPath)),
              let dict = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any] else {
            return nil
        }
        return dict
    }

    /// Validates an on-disk `.app` bundle (or executable in `--test-root` mode), enforcing:
    /// 1) Apple Team ID signature (`74K56878JF`),
    /// 2) Embedded `Contents/MacOS/thieftblock-guardd` presence & signature (blocking pre-`v1.7.1` `BYOVB` downgrades),
    /// 3) `CFBundleShortVersionString` / `CFBundleVersion` >= `minimumVersion` (`CWE-494` anti-downgrade floor).
    static func verifyBundleOnDisk(
        atPath path: String,
        allowTestModeUnsigned: Bool,
        pinnedDebugCDHash: String?,
        minimumVersion: SelfGuardProtocol.GuardBundleVersion? = nil
    ) -> (valid: Bool, cdHash: String?, version: SelfGuardProtocol.GuardBundleVersion?) {
        var st = stat()
        guard lstat(path, &st) == 0 else { return (false, nil, nil) }
        if (st.st_mode & S_IFMT) == S_IFLNK {
            return (false, nil, nil)
        }

        if allowTestModeUnsigned {
            #if DEBUG
            if path.hasSuffix(".app") {
                guard (st.st_mode & S_IFMT) == S_IFDIR,
                      hasEmbeddedSelfGuardHelper(atBundlePath: path, allowTestModeUnsigned: true),
                      let plist = readBundleInfoPlistOnDisk(atBundlePath: path),
                      let ver = SelfGuardProtocol.GuardBundleVersion(infoPlist: plist) else {
                    return (false, nil, nil)
                }
                if let floor = minimumVersion, ver < floor {
                    return (false, nil, ver)
                }
                let mainExec = (path as NSString).appendingPathComponent("Contents/MacOS/ThieftBlock")
                let helperExec = (path as NSString).appendingPathComponent("Contents/MacOS/\(SelfGuardProtocol.embeddedHelperExecutableName)")
                let plistPath = (path as NSString).appendingPathComponent("Contents/Info.plist")
                guard let mainSHA = SecureFS.sha256Hex(forFileAt: mainExec),
                      let helperSHA = SecureFS.sha256Hex(forFileAt: helperExec),
                      let plistSHA = SecureFS.sha256Hex(forFileAt: plistPath) else {
                    return (false, nil, ver)
                }
                let combined = Data("\(mainSHA):\(helperSHA):\(plistSHA)".utf8)
                let digest = SHA256.hash(data: combined).map { String(format: "%02x", $0) }.joined()
                return (true, digest, ver)
            }
            guard (st.st_mode & S_IFMT) == S_IFREG,
                  let hash = SecureFS.sha256Hex(forFileAt: path) else {
                return (false, nil, nil)
            }
            return (true, hash, nil)
            #else
            return (false, nil, nil)
            #endif
        }

        guard path.hasSuffix(".app"),
              (st.st_mode & S_IFMT) == S_IFDIR,
              hasEmbeddedSelfGuardHelper(atBundlePath: path, allowTestModeUnsigned: false) else {
            return (false, nil, nil)
        }

        let url = URL(fileURLWithPath: path)
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess,
              let code = staticCode else {
            return (false, nil, nil)
        }

        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate)
        if let req = teamRequirement,
           SecStaticCodeCheckValidityWithErrors(code, flags, req, nil) == errSecSuccess {
            let meta = extractCDHashAndVersion(from: code, fallbackBundlePath: nil)
            let helper = path + "/Contents/MacOS/" + SelfGuardProtocol.embeddedHelperExecutableName
            guard let hash = meta.cdHash, let ver = meta.version, ver.build > 0,
                  signedHelperVersion(helper) == ver,
                  let expected = meta.helperDigest,
                  let digest = SecureFS.sha256Hex(forFileAt: helper), expected == digest else {
                return (false, nil, nil)
            }
            if let floor = minimumVersion, ver < floor {
                NSLog("[thieftblock-guardd] Rejected signed downgrade at %@ (%@ < floor %@)", path, ver.description, floor.description)
                return (false, nil, ver)
            }
            return (true, hash, ver)
        }

        #if DEBUG
        if !isSelfSignedWithAppleTeam(),
           SecStaticCodeCheckValidityWithErrors(code, SecCSFlags(rawValue: kSecCSCheckNestedCode), nil, nil) == errSecSuccess {
            let meta = extractCDHashAndVersion(from: code, fallbackBundlePath: path)
            guard let hash = meta.cdHash, let ver = meta.version else {
                return (false, nil, nil)
            }
            if let expected = pinnedDebugCDHash, !expected.isEmpty, hash != expected {
                return (false, hash, ver)
            }
            if let floor = minimumVersion, ver < floor {
                return (false, hash, ver)
            }
            return (true, hash, ver)
        }
        #endif

        return (false, nil, nil)
    }

    /// Validates a connecting UNIX socket client directly from its kernel-stamped `LOCAL_PEERTOKEN` (`audit_token_t`).
    /// Performs `< 2 µs` `euid` and `proc_pidpath_audittoken` pre-filtering BEFORE invoking `SecCode` so flood connections
    /// from arbitrary local binaries (`nc`, `python3`, `socat`) cannot burn `SecCode` CPU (`CWE-400`), and enforces
    /// the anti-downgrade version floor (`CWE-494`).
    static func verifySocketPeer(
        auditToken: audit_token_t,
        expectedConsoleUID: uid_t,
        allowTestModeUnsigned: Bool,
        allowedTestExecPaths: Set<String>,
        testObserverExecPaths: Set<String> = [],
        pinnedDebugCDHash: String?,
        minimumVersion: SelfGuardProtocol.GuardBundleVersion? = nil
    ) -> (valid: Bool, pid: Int32, pidVersion: UInt32, euid: uid_t, executablePath: String) {
        let pid = Int32(bitPattern: auditToken.val.5)
        let euid = uid_t(auditToken.val.1)
        let pidVersion = auditToken.val.7
        guard pid > 1, (euid == expectedConsoleUID || euid == 0) else {
            return (false, pid, pidVersion, euid, "")
        }

        var tokenCopy = auditToken
        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let pathLen = proc_pidpath_audittoken(&tokenCopy, &pathBuf, UInt32(pathBuf.count))
        let execPath = pathLen > 0 ? String(cString: pathBuf) : ""
        guard !execPath.isEmpty else {
            return (false, pid, pidVersion, euid, "")
        }

        if allowTestModeUnsigned {
            #if DEBUG
            guard allowedTestExecPaths.isEmpty || allowedTestExecPaths.contains(execPath) else {
                return (false, pid, pidVersion, euid, execPath)
            }
            if !testObserverExecPaths.contains(execPath),
               let range = execPath.range(of: ".app/Contents/MacOS/", options: .backwards) {
                let bundlePath = String(execPath[..<range.lowerBound]) + ".app"
                guard hasEmbeddedSelfGuardHelper(atBundlePath: bundlePath, allowTestModeUnsigned: true),
                      let plist = readBundleInfoPlistOnDisk(atBundlePath: bundlePath),
                      let ver = SelfGuardProtocol.GuardBundleVersion(infoPlist: plist) else {
                    return (false, pid, pidVersion, euid, execPath)
                }
                if let floor = minimumVersion, ver < floor {
                    return (false, pid, pidVersion, euid, execPath)
                }
            }
            return (true, pid, pidVersion, euid, execPath)
            #else
            return (false, pid, pidVersion, euid, execPath)
            #endif
        }

        // Fast-path basename filter before invoking `SecCodeCopyGuestWithAttributes`
        guard let appRange = execPath.range(of: ".app/Contents/MacOS/ThieftBlock", options: [.backwards, .anchored]) else {
            return (false, pid, pidVersion, euid, execPath)
        }
        let peerBundlePath = String(execPath[..<appRange.lowerBound]) + ".app"
        guard hasEmbeddedSelfGuardHelper(atBundlePath: peerBundlePath, allowTestModeUnsigned: false) else {
            return (false, pid, pidVersion, euid, execPath)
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

        let peerVersion: SelfGuardProtocol.GuardBundleVersion? = {
            if let plist = dict[kSecCodeInfoPList as String] as? [String: Any],
               let v = SelfGuardProtocol.GuardBundleVersion(infoPlist: plist) {
                return v
            }
            #if DEBUG
            if let plist = readBundleInfoPlistOnDisk(atBundlePath: peerBundlePath) {
                return SelfGuardProtocol.GuardBundleVersion(infoPlist: plist)
            }
            #endif
            return nil
        }()
        guard let verifiedPeerVersion = peerVersion else {
            return (false, pid, pidVersion, euid, execPath)
        }
        if let floor = minimumVersion, verifiedPeerVersion < floor {
            return (false, pid, pidVersion, euid, execPath)
        }

        let csFlags = (dict[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        if let req = teamRequirement,
           SecCodeCheckValidity(liveGuest, [], req) == errSecSuccess {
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
           extractCDHashAndVersion(from: staticView, fallbackBundlePath: peerBundlePath).cdHash == expectedHash {
            return (true, pid, pidVersion, euid, execPath)
        }
        #endif

        return (false, pid, pidVersion, euid, execPath)
    }

    /// Discovery has no socket peer. Acquire a kernel token before verifying the process.
    static func processToken(_ pid: pid_t) -> audit_token_t? {
        var task: mach_port_t = 0
        guard pid > 1, task_name_for_pid(mach_task_self_, pid, &task) == KERN_SUCCESS else { return nil }
        defer { mach_port_deallocate(mach_task_self_, task) }
        var token = audit_token_t()
        let capacity = MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size
        var count = mach_msg_type_number_t(capacity)
        let result = withUnsafeMutablePointer(to: &token) {
            $0.withMemoryRebound(to: integer_t.self, capacity: capacity) {
                task_info(task, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        guard result == KERN_SUCCESS, count == capacity, token.val.5 == UInt32(pid) else { return nil }
        return token
    }

    private static func extractCDHashAndVersion(
        from code: SecStaticCode,
        fallbackBundlePath: String?
    ) -> (cdHash: String?, version: SelfGuardProtocol.GuardBundleVersion?, helperDigest: String?) {
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
              let dict = infoRef as? [String: Any],
              let data = dict[kSecCodeInfoUnique as String] as? Data,
              !data.isEmpty else {
            return (nil, nil, nil)
        }
        let cdHash = data.map { String(format: "%02x", $0) }.joined()
        var version: SelfGuardProtocol.GuardBundleVersion?
        if let plist = dict[kSecCodeInfoPList as String] as? [String: Any] {
            version = SelfGuardProtocol.GuardBundleVersion(infoPlist: plist)
        }
        if version == nil, let fb = fallbackBundlePath, let plist = readBundleInfoPlistOnDisk(atBundlePath: fb) {
            version = SelfGuardProtocol.GuardBundleVersion(infoPlist: plist)
        }
        let plist = dict[kSecCodeInfoPList as String] as? [String: Any]
        return (cdHash, version, plist?["ThieftBlockGuardSHA256"] as? String)
    }
}

// MARK: - Irrevocable POSIX Privilege Drop & Bounded Process Execution

private enum PrivilegeDrop {
    /// Irrevocably drops root privileges (`initgroups` + `setgid` + `setuid`) to `targetUID`,
    /// terminating immediately if any privilege-drop syscall fails or if `uid`/`euid` remains `0` (`CWE-269` / `CWE-273`).
    static func dropIrrevocably(to targetUID: UInt32) -> (home: String, user: String)? {
        guard targetUID >= 501 else { return nil }
        guard let pwPtr = getpwuid(uid_t(targetUID)) else { return nil }
        let gid = pwPtr.pointee.pw_gid
        let userName = String(cString: pwPtr.pointee.pw_name)
        let homeDir = String(cString: pwPtr.pointee.pw_dir)

        if geteuid() == 0 {
            guard initgroups(pwPtr.pointee.pw_name, Int32(gid)) == 0,
                  setgid(gid) == 0,
                  setuid(uid_t(targetUID)) == 0 else {
                return nil
            }
        }
        guard getuid() == uid_t(targetUID),
              geteuid() == uid_t(targetUID),
              getuid() != 0,
              geteuid() != 0,
              setuid(0) != 0 else {
            return nil
        }
        return (homeDir, userName)
    }

    static func sanitizedEnvironment(home: String, user: String) -> [String: String] {
        [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": home,
            "USER": user,
            "LOGNAME": user
        ]
    }

    @discardableResult
    static func runProcessWithTimeout(
        executable: String,
        arguments: [String],
        environment: [String: String]? = nil,
        timeoutSeconds: Double = 8.0
    ) -> Int32 {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        if let environment {
            proc.environment = environment
        }
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            return -1
        }
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while proc.isRunning && Date() < deadline {
            usleep(15_000)
        }
        if proc.isRunning {
            _ = kill(proc.processIdentifier, SIGKILL)
            for _ in 0..<40 where proc.isRunning {
                usleep(5_000)
            }
            return -2
        }
        return proc.terminationStatus
    }
}

// MARK: - Secure Root Filesystem Helpers

private enum SecureFS {
    /// Creates or validates a directory owned by `root:wheel` (in production), failing closed if any path component
    /// is a symbolic link (`CWE-59`).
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
            } else {
                guard errno == ENOENT, mkdir(current, mode) == 0 else {
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
            }
            if requireRootOwnership && current == path {
                try secureItem(current, mode: mode, directory: true)
            }
        }
    }

    /// The caller holds a private staging directory. Never follow links or touch device nodes.
    static func secureItem(_ path: String, mode: mode_t, directory: Bool = false, asRoot: Bool = true) throws {
        let flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW_ANY | (directory ? O_DIRECTORY : 0)
        let fd = open(path, flags)
        guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0,
              directory ? (st.st_mode & S_IFMT) == S_IFDIR : ((st.st_mode & S_IFMT) == S_IFREG && st.st_nlink == 1),
              let empty = acl_init(0) else { throw CocoaError(.fileWriteNoPermission) }
        defer { acl_free(UnsafeMutableRawPointer(empty)) }
        guard (!asRoot || fchown(fd, 0, 0) == 0),
              acl_set_fd(fd, empty) == 0,
              fchmod(fd, mode) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
    }

    /// The distributed bundle contains only regular files and directories.
    /// Normalize every entry before validation and publication, including inherited ACLs.
    static func secureStagedTree(_ path: String, asRoot: Bool) throws {
        var pending = [path]
        while let item = pending.popLast() {
            var st = stat()
            guard lstat(item, &st) == 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
            let kind = st.st_mode & S_IFMT
            guard kind == S_IFREG || kind == S_IFDIR else { throw CocoaError(.fileWriteNoPermission) }
            let directory = kind == S_IFDIR
            let mode: mode_t = directory || st.st_mode & 0o111 != 0 ? 0o755 : 0o644
            try secureItem(item, mode: mode, directory: directory, asRoot: asRoot)
            if directory {
                for name in try FileManager.default.contentsOfDirectory(atPath: item) {
                    pending.append((item as NSString).appendingPathComponent(name))
                }
            }
        }
    }

    static func sha256Hex(forFileAt path: String) -> String? {
        var st = stat()
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            return nil
        }
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var fst = stat()
        guard fstat(fd, &fst) == 0,
              fst.st_dev == st.st_dev,
              fst.st_ino == st.st_ino,
              (fst.st_mode & S_IFMT) == S_IFREG else {
            return nil
        }

        var hasher = SHA256()
        var buf = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = read(fd, &buf, buf.count)
            if n > 0 {
                buf.withUnsafeBytes { raw in
                    hasher.update(bufferPointer: UnsafeRawBufferPointer(start: raw.baseAddress, count: n))
                }
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    static func copyBundleWithDitto(from src: String, to dst: String, timeoutSeconds: Double = 15.0) throws {
        let status = PrivilegeDrop.runProcessWithTimeout(
            executable: "/usr/bin/ditto",
            arguments: ["--noacl", src, dst],
            environment: ["PATH": "/usr/bin:/bin"],
            timeoutSeconds: timeoutSeconds
        )
        guard status == 0 else {
            throw NSError(
                domain: "pro.thieftblock.selfguard",
                code: 11,
                userInfo: [NSLocalizedDescriptionKey: "ditto copy failed (\(status))"]
            )
        }
    }

    /// Stages `appPath` into a `0700` `root:wheel` staging directory inaccessible to unprivileged processes, verifies its
    /// code signature, embedded helper, and anti-downgrade floor inside staging (`CWE-367` + `CWE-494` defense), sets
    /// world-readable/root-only-writable permissions (`0755`), and atomically swaps it into `paths.backupAppPath`.
    @discardableResult
    static func stageAndRefreshBackup(
        from appPath: String,
        paths: RuntimePaths,
        pinnedDebugCDHash: String?,
        minimumVersion: SelfGuardProtocol.GuardBundleVersion? = nil
    ) -> (succeeded: Bool, cdHash: String?, version: SelfGuardProtocol.GuardBundleVersion?) {
        let fm = FileManager.default
        do {
            try ensureSafeDirectory(paths.stagingDir, mode: 0o700, requireRootOwnership: !paths.isTestMode)
            try ensureSafeDirectory(paths.backupDir, mode: 0o755, requireRootOwnership: !paths.isTestMode)
            let suffix = appPath.hasSuffix(".app") ? ".app" : ""
            let stagingPath = (paths.stagingDir as NSString).appendingPathComponent("stage-\(UUID().uuidString.prefix(8))\(suffix)")
            defer { try? fm.removeItem(atPath: stagingPath) }

            if paths.isTestMode {
                try fm.copyItem(atPath: appPath, toPath: stagingPath)
            } else {
                try copyBundleWithDitto(from: appPath, to: stagingPath)
            }
            var parent = [CChar](repeating: 0, count: Int(PATH_MAX))
            guard Darwin.realpath(paths.stagingDir, &parent) != nil else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            let canonicalStage = (String(cString: parent) as NSString)
                .appendingPathComponent((stagingPath as NSString).lastPathComponent)
            try secureStagedTree(canonicalStage, asRoot: !paths.isTestMode)

            let check = GuardSecurity.verifyBundleOnDisk(
                atPath: stagingPath,
                allowTestModeUnsigned: paths.isTestMode,
                pinnedDebugCDHash: pinnedDebugCDHash,
                minimumVersion: minimumVersion
            )
            guard check.valid else {
                return (false, nil, check.version)
            }

            if fm.fileExists(atPath: paths.backupAppPath) {
                if renamex_np(stagingPath, paths.backupAppPath, UInt32(RENAME_SWAP)) == 0 {
                    try? fm.removeItem(atPath: stagingPath)
                    return (true, check.cdHash, check.version)
                }
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            try fm.moveItem(atPath: stagingPath, toPath: paths.backupAppPath)
            return (true, check.cdHash, check.version)
        } catch {
            NSLog("[thieftblock-guardd] Failed to refresh backup bundle: %@", error.localizedDescription)
            return (false, nil, nil)
        }
    }

    /// Zero-prompt root daemon self-upgrade:
    /// After `Backup/ThieftBlock.app` has been cryptographically verified in `0700` `.staging` and swapped into `root:wheel`
    /// `Backup/ThieftBlock.app`, checks whether `Backup/ThieftBlock.app/Contents/MacOS/thieftblock-guardd` differs from
    /// the installed `paths.helperBinaryPath`. If newer/different, stages a copy into `0700` `.staging`, re-verifies its
    /// `pro.thieftblock.selfguard` Team `74K56878JF` signature, and atomically `rename`s it into place.
    static func upgradeInstalledDaemonBinaryIfChanged(
        paths: RuntimePaths, release: SelfGuardProtocol.GuardBundleVersion?
    ) throws -> Bool {
        guard !paths.isTestMode || paths.allowTestHelperSelfUpgrade else {
            return false
        }
        guard paths.backupAppPath.hasSuffix(".app"), !paths.helperBinaryPath.isEmpty else {
            throw CocoaError(.fileWriteNoPermission)
        }

        let candidateHelper = (paths.backupAppPath as NSString)
            .appendingPathComponent("Contents/MacOS/\(SelfGuardProtocol.embeddedHelperExecutableName)")
        guard candidateHelper != paths.helperBinaryPath else {
            throw CocoaError(.fileWriteNoPermission)
        }

        var st = stat()
        guard lstat(candidateHelper, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw CocoaError(.fileWriteNoPermission)
        }
        if !paths.isTestMode {
            // Candidate MUST reside inside root:wheel-owned immutable Backup/ with no group/world write bits
            guard st.st_uid == 0, st.st_gid == 0, (st.st_mode & 0o022) == 0 else {
                throw CocoaError(.fileWriteNoPermission)
            }
        }

        guard let candidateSHA = sha256Hex(forFileAt: candidateHelper) else {
            throw CocoaError(.fileWriteNoPermission)
        }
        if let installedSHA = sha256Hex(forFileAt: paths.helperBinaryPath),
           installedSHA == candidateSHA {
            return false
        }

        let fm = FileManager.default
        if !paths.isTestMode {
            guard let release, let candidate = GuardSecurity.signedHelperVersion(candidateHelper),
                  let installed = GuardSecurity.signedHelperVersion(paths.helperBinaryPath),
                  SelfGuardProtocol.permitsHelper(candidate, release: release, installed: installed, bytesChanged: true)
            else { throw CocoaError(.fileWriteNoPermission) }
        }
        try ensureSafeDirectory(paths.stagingDir, mode: 0o700, requireRootOwnership: !paths.isTestMode)
        let stagedHelper = (paths.stagingDir as NSString).appendingPathComponent("guardd-up-\(UUID().uuidString.prefix(8))")
        defer { try? fm.removeItem(atPath: stagedHelper) }

        try fm.copyItem(atPath: candidateHelper, toPath: stagedHelper)
        if !paths.isTestMode {
            try secureItem(stagedHelper, mode: 0o755)
        }

        guard sha256Hex(forFileAt: stagedHelper) == candidateSHA,
              GuardSecurity.verifyHelperBinaryOnDisk(
                  atPath: stagedHelper,
                  allowTestModeUnsigned: paths.isTestMode
              ) else {
            throw CocoaError(.fileWriteNoPermission)
        }

        guard Darwin.rename(stagedHelper, paths.helperBinaryPath) == 0 else {
            throw CocoaError(.fileWriteNoPermission)
        }
        NSLog("[thieftblock-guardd] Upgraded installed daemon binary to SHA-256 %@", String(candidateSHA.prefix(12)))
        return true
    }

    /// Restores `targetAppPath` from the immutable `root:wheel` backup **strictly after dropping privileges to `consoleUID`**
    /// (`--restore-as-user`), so `root` never writes into or `chown`s inside a user-writable directory (`CWE-59` / `CWE-269`).
    static func restoreFromVerifiedBackup(
        to targetAppPath: String,
        consoleUID: UInt32,
        paths: RuntimePaths,
        pinnedDebugCDHash: String?,
        minimumVersion: SelfGuardProtocol.GuardBundleVersion?
    ) -> Bool {
        guard GuardSecurity.isPermittedPermanentBundlePath(targetAppPath, isTestMode: paths.isTestMode),
              GuardSecurity.verifyBundleOnDisk(
                  atPath: paths.backupAppPath,
                  allowTestModeUnsigned: paths.isTestMode,
                  pinnedDebugCDHash: pinnedDebugCDHash,
                  minimumVersion: minimumVersion
              ).valid else {
            NSLog("[thieftblock-guardd] Backup bundle missing or failed signature verification")
            return false
        }

        if paths.isTestMode {
            return performUnprivilegedBundleRestore(from: paths.backupAppPath, to: targetAppPath, isTestMode: true)
                && GuardSecurity.verifyBundleOnDisk(
                    atPath: targetAppPath,
                    allowTestModeUnsigned: true,
                    pinnedDebugCDHash: pinnedDebugCDHash,
                    minimumVersion: minimumVersion
                ).valid
        }

        // Spawn self with `--restore-as-user <consoleUID> <backupAppPath> <targetAppPath>` so all writes execute as `consoleUID`.
        let status = PrivilegeDrop.runProcessWithTimeout(
            executable: paths.helperBinaryPath,
            arguments: ["--restore-as-user", "\(consoleUID)", paths.backupAppPath, targetAppPath],
            environment: ["PATH": "/usr/bin:/bin"],
            timeoutSeconds: 15.0
        )
        guard status == 0 else {
            NSLog("[thieftblock-guardd] Unprivileged restore to %@ exited with %d; will fall back to immutable backup launch", targetAppPath, status)
            return false
        }
        return GuardSecurity.verifyBundleOnDisk(
            atPath: targetAppPath,
            allowTestModeUnsigned: false,
            pinnedDebugCDHash: pinnedDebugCDHash,
            minimumVersion: minimumVersion
        ).valid
    }

    static func performUnprivilegedBundleRestore(from backupPath: String, to targetAppPath: String, isTestMode: Bool) -> Bool {
        let fm = FileManager.default
        let parentDir = (targetAppPath as NSString).deletingLastPathComponent
        var parentStat = stat()
        guard lstat(parentDir, &parentStat) == 0, (parentStat.st_mode & S_IFMT) == S_IFDIR else {
            return false
        }

        let tempRestore = (parentDir as NSString).appendingPathComponent(".ThieftBlock-restore-\(UUID().uuidString.prefix(8)).app")
        defer { try? fm.removeItem(atPath: tempRestore) }

        do {
            if isTestMode {
                try fm.copyItem(atPath: backupPath, toPath: tempRestore)
            } else {
                try copyBundleWithDitto(from: backupPath, to: tempRestore)
            }

            var targetStat = stat()
            if lstat(targetAppPath, &targetStat) == 0 {
                if (targetStat.st_mode & S_IFMT) == S_IFLNK {
                    unlink(targetAppPath)
                } else if renamex_np(tempRestore, targetAppPath, UInt32(RENAME_SWAP)) == 0 {
                    try? fm.removeItem(atPath: tempRestore)
                    return true
                } else {
                    try? fm.removeItem(atPath: targetAppPath)
                }
            }
            try fm.moveItem(atPath: tempRestore, toPath: targetAppPath)
            return true
        } catch {
            return false
        }
    }
}

// MARK: - Watchdog Daemon Core

private final class SelfGuardDaemon {
    private static let maxConcurrentClients = 4
    private static let bsdStoppedStatus: UInt32 = 4 // SSTOP in <sys/proc.h>

    private let paths: RuntimePaths
    private let queue = DispatchQueue(label: "pro.thieftblock.selfguard.daemon")
    private let ipcWorkerQueue = DispatchQueue(label: "pro.thieftblock.selfguard.ipc", qos: .userInitiated, attributes: .concurrent)
    private let clientCounterLock = NSLock()
    private let backupRefreshLock = NSLock()
    private var activeClientCount = 0

    private var state: SelfGuardProtocol.PersistedDaemonState
    private var cachedBackupCDHash: String?
    private var verifiedBackupSnapshot: VerifiedBackupSnapshot?
    private var backupRefreshFailed = false

    private struct BackupEntry: Equatable {
        let device: dev_t
        let inode: ino_t
        let mode: mode_t
        let size: off_t
        let ctimeSec: Int
        let ctimeNsec: Int
        let mtimeSec: Int
        let mtimeNsec: Int

        init(_ st: stat) {
            self.device = st.st_dev
            self.inode = st.st_ino
            self.mode = st.st_mode
            self.size = st.st_size
            self.ctimeSec = st.st_ctimespec.tv_sec
            self.ctimeNsec = st.st_ctimespec.tv_nsec
            self.mtimeSec = st.st_mtimespec.tv_sec
            self.mtimeNsec = st.st_mtimespec.tv_nsec
        }
    }

    private struct VerifiedBackupNode {
        let cPath: [CChar]
        let stamp: BackupEntry
    }

    private struct VerifiedBackupSnapshot {
        let sentinelNodes: [VerifiedBackupNode]
        let leafResourceNodes: [VerifiedBackupNode]
        var lastFullLeafCheckUptimeNS: UInt64
    }

    private static let backupLeafRecheckIntervalNS: UInt64 = 30_000_000_000

    private static func isCriticalBackupSentinelFile(_ path: String) -> Bool {
        path.hasSuffix("/Contents/Info.plist")
            || path.hasSuffix("/Contents/PkgInfo")
            || path.hasSuffix("/Contents/_CodeSignature/CodeResources")
            || path.contains("/Contents/MacOS/")
            || path.contains("/Contents/Frameworks/")
            || path.contains("/Contents/XPCServices/")
            || path.contains("/Contents/PlugIns/")
            || path.contains("/Contents/Helpers/")
            || path.contains("/Contents/Library/")
    }

    /// Captures a zero-ObjC-allocation POSIX `opendir`/`readdir`/`lstat` snapshot of the verified `Backup/ThieftBlock.app` tree.
    /// Every directory `ctime`/`mtime` (covering any added, deleted, or renamed entry) plus critical sealed code/plist sentinels
    /// are checked on every `.status` poll via direct C `lstat` (~9 syscalls, zero directory enumerations), while static
    /// leaf resource assets are re-statted periodically.
    private func captureVerifiedBackupSnapshot() -> VerifiedBackupSnapshot? {
        var sentinels: [VerifiedBackupNode] = []
        var leaves: [VerifiedBackupNode] = []
        var pending = [paths.backupAppPath]

        while let path = pending.popLast() {
            let cPath = path.utf8CString
            var st = stat()
            let ok = cPath.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return false }
                return lstat(base, &st) == 0
            }
            guard ok,
                  paths.isTestMode || (st.st_uid == 0 && st.st_gid == 0 && (st.st_mode & 0o022) == 0) else {
                return nil
            }
            let kind = st.st_mode & S_IFMT
            guard kind == S_IFREG || kind == S_IFDIR else { return nil }
            let node = VerifiedBackupNode(cPath: Array(cPath), stamp: BackupEntry(st))

            if kind == S_IFDIR {
                sentinels.append(node)
                let dirPtr = cPath.withUnsafeBufferPointer { buf -> UnsafeMutablePointer<DIR>? in
                    guard let base = buf.baseAddress else { return nil }
                    return opendir(base)
                }
                guard let dir = dirPtr else { return nil }
                defer { closedir(dir) }
                while let ent = readdir(dir) {
                    let name = withUnsafePointer(to: ent.pointee.d_name) { ptr in
                        ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) {
                            String(cString: $0)
                        }
                    }
                    if name == "." || name == ".." { continue }
                    pending.append(path + "/" + name)
                }
            } else if Self.isCriticalBackupSentinelFile(path) {
                sentinels.append(node)
            } else {
                leaves.append(node)
            }
        }
        return VerifiedBackupSnapshot(
            sentinelNodes: sentinels,
            leafResourceNodes: leaves,
            lastFullLeafCheckUptimeNS: DispatchTime.now().uptimeNanoseconds
        )
    }

    private func verifyBackupNodesUnchanged(_ nodes: [VerifiedBackupNode]) -> Bool {
        var st = stat()
        for node in nodes {
            let ok = node.cPath.withUnsafeBufferPointer { buf -> Bool in
                guard let base = buf.baseAddress else { return false }
                return lstat(base, &st) == 0
            }
            guard ok,
                  paths.isTestMode || (st.st_uid == 0 && st.st_gid == 0 && (st.st_mode & 0o022) == 0),
                  BackupEntry(st) == node.stamp else {
                return false
            }
        }
        return true
    }

    private func backupStillVerified(forceFullLeafCheck: Bool = false) -> Bool {
        guard var snapshot = verifiedBackupSnapshot,
              verifyBackupNodesUnchanged(snapshot.sentinelNodes) else {
            verifiedBackupSnapshot = nil
            cachedBackupCDHash = nil
            return false
        }
        let nowNS = DispatchTime.now().uptimeNanoseconds
        if !snapshot.leafResourceNodes.isEmpty,
           (forceFullLeafCheck
            || (nowNS >= snapshot.lastFullLeafCheckUptimeNS
                && (nowNS - snapshot.lastFullLeafCheckUptimeNS) >= Self.backupLeafRecheckIntervalNS)) {
            guard verifyBackupNodesUnchanged(snapshot.leafResourceNodes) else {
                verifiedBackupSnapshot = nil
                cachedBackupCDHash = nil
                return false
            }
            snapshot.lastFullLeafCheckUptimeNS = nowNS
            verifiedBackupSnapshot = snapshot
        }
        return true
    }
    private var selfUpgradeExitScheduled = false
    private var helperUpgradeFailed = false
    private var listenFD: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private var processSource: DispatchSourceProcess?
    private var freezeWatchTimer: DispatchSourceTimer?
    private var dynamicStore: SCDynamicStore?

    private var monitoredPID: Int32 = 0
    private var monitoredPIDVersion: UInt32 = 0
    private var monitoredToken: audit_token_t?
    private var quitLeasePID: Int32 = 0
    private var quitLeasePIDVersion: UInt32 = 0
    private var quitLeaseDeadline: Date = .distantPast
    private var updateLeaseDeadline: Date = .distantPast
    private var pendingUpdateRecoveryWork: DispatchWorkItem?
    private var pendingRelaunchWork: DispatchWorkItem?
    private var launchGeneration = UUID()
    private var recoveryAttempts = 0
    private var recentCrashTimestamps: [Date] = []
    private var sawConsoleLogoutWhilePaused = false

    init(paths: RuntimePaths, initialState: SelfGuardProtocol.PersistedDaemonState) {
        self.paths = paths
        self.state = initialState
    }

    func start() throws {
        signal(SIGPIPE, SIG_IGN)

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
        startAntiFreezeWatchdogTimer()
        if !paths.isTestMode {
            startConsoleSessionObserver()
        }

        queue.async { [weak self] in
            self?.initializeBackupBaseline()
            self?.bootstrapInitialSupervision()
        }
    }

    private func initializeBackupBaseline() {
        let backupCheck = GuardSecurity.verifyBundleOnDisk(
            atPath: paths.backupAppPath,
            allowTestModeUnsigned: paths.isTestMode,
            pinnedDebugCDHash: state.pinnedDebugCDHash,
            minimumVersion: state.minimumAllowedVersion
        )
        guard backupCheck.valid, let snapshot = captureVerifiedBackupSnapshot() else { return }
        verifiedBackupSnapshot = snapshot
        if !paths.isTestMode {
            let helper = paths.backupAppPath + "/Contents/MacOS/" + SelfGuardProtocol.embeddedHelperExecutableName
            helperUpgradeFailed = SecureFS.sha256Hex(forFileAt: helper) != SecureFS.sha256Hex(forFileAt: paths.helperBinaryPath)
        }
        cachedBackupCDHash = backupCheck.cdHash
        if let backupVer = backupCheck.version {
            if let existingFloor = state.minimumAllowedVersion {
                if backupVer > existingFloor {
                    state.minimumAllowedVersion = backupVer
                    saveState()
                }
            } else {
                state.minimumAllowedVersion = backupVer
                saveState()
            }
        }
    }

    private func startSocketListener() throws {
        let sockPath = paths.socketPath
        var st = stat()
        if lstat(sockPath, &st) == 0 {
            // Never unlink a regular file or directory if placed at socketPath; only unlink an existing socket
            guard (st.st_mode & S_IFMT) == S_IFSOCK else {
                throw NSError(
                    domain: "pro.thieftblock.selfguard",
                    code: 13,
                    userInfo: [NSLocalizedDescriptionKey: "Refusing to unlink non-socket at \(sockPath)"]
                )
            }
            unlink(sockPath)
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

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

        guard chmod(sockPath, paths.isTestMode ? 0o600 : 0o666) == 0, listen(fd, 16) == 0 else {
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

    /// Lightweight anti-`SIGSTOP` heartbeat (`< 1 µs` `PROC_PIDTBSDINFO` check):
    /// If an external process sends uncaught `SIGSTOP` (`kill -STOP`) to freeze `ThieftBlock` without triggering `NOTE_EXIT`,
    /// immediately unfreezes `ThieftBlock` via `SIGCONT` and records the tamper attempt (`CWE-693`).
    private func startAntiFreezeWatchdogTimer() {
        let intervalMs = paths.isTestMode ? 120 : 1200
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(intervalMs), repeating: .milliseconds(intervalMs), leeway: .milliseconds(200))
        timer.setEventHandler { [weak self] in
            self?.checkAndUnfreezeMonitoredProcessIfStopped()
        }
        self.freezeWatchTimer = timer
        timer.resume()
    }

    private func checkAndUnfreezeMonitoredProcessIfStopped() {
        guard monitoredPID > 1, !state.pausedUntilNextLaunch else { return }
        var bsd = proc_bsdinfo()
        let sz = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(monitoredPID, PROC_PIDTBSDINFO, 0, &bsd, sz) == sz else {
            return
        }
        guard bsd.pbi_status == Self.bsdStoppedStatus else {
            return
        }
        // Respect an actively attached Xcode debugger (`P_TRACED`) during development
        if Self.isPIDTracedByDebugger(monitoredPID) {
            return
        }
        guard var token = monitoredToken,
              token.val.5 == UInt32(monitoredPID), token.val.7 == monitoredPIDVersion,
              token.val.1 == state.consoleUID, bsd.pbi_uid == state.consoleUID else { return }
        // The kernel checks the process generation at signal delivery, including across exec.
        if proc_signal_with_audittoken(&token, SIGCONT) == 0 {
            state.unfrozenStopAttempts = (state.unfrozenStopAttempts ?? 0) + 1
            saveState()
            NSLog("[thieftblock-guardd] Unfroze SIGSTOP-suspended ThieftBlock PID %d via SIGCONT", monitoredPID)
        }
    }

    private static func isPIDTracedByDebugger(_ pid: Int32) -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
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
                recoveryAttempts = 0
                scheduleRelaunch(delayMilliseconds: 600)
            }
        }
    }

    private func bootstrapInitialSupervision() {
        guard !state.pausedUntilNextLaunch else { return }
        if let existingPID = findAlreadyRunningVerifiedInstance() {
            attachProcessMonitor(token: existingPID)
            return
        }
        if isTargetUserOnConsole() {
            scheduleRelaunch(delayMilliseconds: 250)
        }
    }

    private func findAlreadyRunningVerifiedInstance() -> audit_token_t? {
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

        let targets = [state.monitoredAppPath, paths.backupAppPath].map {
            $0.hasSuffix(".app") ? $0 + "/Contents/MacOS/ThieftBlock" : $0
        }
        for pid in pids.prefix(total) where pid > 1 && pid != selfPID {
            var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            guard proc_pidpath(pid, &path, UInt32(path.count)) > 0,
                  targets.contains(String(cString: path)),
                  let token = GuardSecurity.processToken(pid), token.val.1 == state.consoleUID else { continue }
            let peer = GuardSecurity.verifySocketPeer(
                auditToken: token, expectedConsoleUID: state.consoleUID,
                allowTestModeUnsigned: paths.isTestMode, allowedTestExecPaths: paths.allowedTestExecPaths,
                pinnedDebugCDHash: state.pinnedDebugCDHash, minimumVersion: state.minimumAllowedVersion
            )
            if peer.valid && targets.contains(peer.executablePath) { return token }
        }
        return nil
    }

    private func acceptPendingClients() {
        while true {
            var clientAddr = sockaddr_un()
            var addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    accept(listenFD, sa, &addrLen)
                }
            }
            guard clientFD >= 0 else { break }

            // Restore blocking mode on accepted client socket (inherits O_NONBLOCK from listenFD on BSD/Darwin)
            let fl = fcntl(clientFD, F_GETFL, 0)
            if fl >= 0 {
                _ = fcntl(clientFD, F_SETFL, fl & ~O_NONBLOCK)
            }
            _ = fcntl(clientFD, F_SETFD, FD_CLOEXEC)

            clientCounterLock.lock()
            if activeClientCount >= Self.maxConcurrentClients {
                clientCounterLock.unlock()
                close(clientFD)
                continue
            }
            activeClientCount += 1
            clientCounterLock.unlock()

            // `acceptPendingClients()` executes directly on `self.queue` (`acceptSource` target queue)
            let snapshot = (
                uid: uid_t(state.consoleUID),
                pinned: state.pinnedDebugCDHash,
                floor: state.minimumAllowedVersion
            )
            ipcWorkerQueue.async { [weak self] in
                defer {
                    close(clientFD)
                    if let self {
                        self.clientCounterLock.lock()
                        self.activeClientCount = max(0, self.activeClientCount - 1)
                        self.clientCounterLock.unlock()
                    }
                }
                self?.handleAcceptedClientOffQueue(
                    clientFD: clientFD,
                    expectedConsoleUID: snapshot.uid,
                    pinnedDebugCDHash: snapshot.pinned,
                    minimumVersion: snapshot.floor
                )
            }
        }
    }

    private func handleAcceptedClientOffQueue(
        clientFD: Int32,
        expectedConsoleUID: uid_t,
        pinnedDebugCDHash: String?,
        minimumVersion: SelfGuardProtocol.GuardBundleVersion?
    ) {
        var noSigPipe: Int32 = 1
        _ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 1, tv_usec: 200_000)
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
            expectedConsoleUID: expectedConsoleUID,
            allowTestModeUnsigned: paths.isTestMode,
            allowedTestExecPaths: paths.allowedTestExecPaths,
            testObserverExecPaths: paths.testObserverExecPaths,
            pinnedDebugCDHash: pinnedDebugCDHash,
            minimumVersion: minimumVersion
        )
        guard peer.valid else {
            sendResponse(SelfGuardProtocol.IPCResponse(ok: false, error: "unauthorized_peer"), to: clientFD)
            return
        }

        guard let requestData = readLineFrame(from: clientFD),
              let request = try? JSONDecoder().decode(SelfGuardProtocol.IPCRequest.self, from: requestData) else {
            sendResponse(SelfGuardProtocol.IPCResponse(ok: false, error: "invalid_request"), to: clientFD)
            return
        }

        let result: (response: SelfGuardProtocol.IPCResponse, backupRefreshTarget: String?) = queue.sync {
            self.handleAuthenticatedRequestOnQueue(
                request,
                token: peerToken,
                peerExecPath: peer.executablePath
            )
        }
        sendResponse(result.response, to: clientFD)

        if let refreshTarget = result.backupRefreshTarget {
            refreshBackupAndSelfUpgradeDaemonIfNeeded(from: refreshTarget)
        }
    }

    private func refreshBackupAndSelfUpgradeDaemonIfNeeded(from refreshTarget: String) {
        backupRefreshLock.lock()
        defer { backupRefreshLock.unlock() }

        let policy: (pinned: String?, floor: SelfGuardProtocol.GuardBundleVersion?) = queue.sync {
            (self.state.pinnedDebugCDHash, self.state.minimumAllowedVersion)
        }
        let staged = SecureFS.stageAndRefreshBackup(
            from: refreshTarget,
            paths: paths,
            pinnedDebugCDHash: policy.pinned,
            minimumVersion: policy.floor
        )
        guard staged.succeeded else {
            queue.sync { self.backupRefreshFailed = true }
            return
        }

        let didUpgradeDaemonBinary: Bool
        do {
            didUpgradeDaemonBinary = try SecureFS.upgradeInstalledDaemonBinaryIfChanged(paths: paths, release: staged.version)
            queue.sync { self.helperUpgradeFailed = false }
        } catch {
            NSLog("[thieftblock-guardd] Daemon upgrade rejected or failed: %@", error.localizedDescription)
            queue.sync { self.helperUpgradeFailed = true }
            didUpgradeDaemonBinary = false
        }

        queue.sync {
            self.verifiedBackupSnapshot = self.captureVerifiedBackupSnapshot()
            self.backupRefreshFailed = self.verifiedBackupSnapshot == nil
            self.cachedBackupCDHash = staged.cdHash
            if let newVer = staged.version {
                if let existingFloor = self.state.minimumAllowedVersion {
                    if newVer > existingFloor {
                        self.state.minimumAllowedVersion = newVer
                    }
                } else {
                    self.state.minimumAllowedVersion = newVer
                }
            }
            self.saveState()

            if didUpgradeDaemonBinary,
               (!self.paths.isTestMode || self.paths.exitOnSelfUpgradeInTestMode),
               !self.selfUpgradeExitScheduled {
                self.selfUpgradeExitScheduled = true
                let handoverDelayMs = self.paths.isTestMode ? 120 : 450
                self.queue.asyncAfter(deadline: .now() + .milliseconds(handoverDelayMs)) { [weak self] in
                    guard let self else { Darwin.exit(0) }
                    self.saveState()
                    self.acceptSource?.cancel()
                    var st = stat()
                    if lstat(self.paths.socketPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK {
                        unlink(self.paths.socketPath)
                    }
                    Darwin.exit(0)
                }
            }
        }
    }

    private func handleAuthenticatedRequestOnQueue(
        _ request: SelfGuardProtocol.IPCRequest,
        token: audit_token_t,
        peerExecPath: String
    ) -> (response: SelfGuardProtocol.IPCResponse, backupRefreshTarget: String?) {
        let peerPID = Int32(bitPattern: token.val.5)
        let peerPIDVersion = token.val.7
        switch request.command {
        case .status:
            return (currentStatusResponse(ok: true), nil)

        case .register:
            guard token.val.1 == state.consoleUID,
                  let verifiedBundlePath = resolveVerifiedRegistrationBundlePath(
                    requestedPath: request.appPath, peerExecPath: peerExecPath
                  ) ?? (paths.isTestMode ? state.monitoredAppPath : nil) else {
                return (currentStatusResponse(ok: false, error: "invalid_registration"), nil)
            }

            var backupTargetToRefresh: String?
            if !paths.isTestMode || verifiedBundlePath.hasSuffix(".app") {
                let verify = GuardSecurity.verifyBundleOnDisk(
                    atPath: verifiedBundlePath,
                    allowTestModeUnsigned: paths.isTestMode,
                    pinnedDebugCDHash: state.pinnedDebugCDHash,
                    minimumVersion: state.minimumAllowedVersion
                )
                guard verify.valid else {
                    return (currentStatusResponse(ok: false, error: "bundle_verification_or_downgrade_rejected"), nil)
                }
                if verifiedBundlePath != paths.backupAppPath {
                    let pathChanged = (state.monitoredAppPath != verifiedBundlePath)
                    let backupMissing = !backupStillVerified(forceFullLeafCheck: true) || backupRefreshFailed
                    let cdHashChanged: Bool = {
                        guard let liveHash = verify.cdHash, !liveHash.isEmpty else { return true }
                        guard let backupHash = self.cachedBackupCDHash, !backupHash.isEmpty else { return true }
                        return liveHash != backupHash
                    }()
                    state.monitoredAppPath = verifiedBundlePath
                    if pathChanged || backupMissing || cdHashChanged || helperUpgradeFailed || updateLeaseDeadline > Date() {
                        backupTargetToRefresh = verifiedBundlePath
                    }
                }
            }

            state.lastRecoveryFailure = nil
            pendingUpdateRecoveryWork?.cancel()
            pendingUpdateRecoveryWork = nil
            pendingRelaunchWork?.cancel()
            pendingRelaunchWork = nil
            state.pausedUntilNextLaunch = false
            state.pausedBootTimeSec = nil
            sawConsoleLogoutWhilePaused = false
            quitLeasePID = 0
            quitLeaseDeadline = .distantPast
            updateLeaseDeadline = .distantPast
            saveState()

            attachProcessMonitor(token: token)
            return (currentStatusResponse(ok: true), backupTargetToRefresh)

        case .prepareQuit:
            guard peerPID == monitoredPID,
                  (monitoredPIDVersion == 0 || peerPIDVersion == monitoredPIDVersion) else {
                return (currentStatusResponse(ok: false, error: "not_active_monitored_instance"), nil)
            }
            quitLeasePID = peerPID
            quitLeasePIDVersion = peerPIDVersion
            quitLeaseDeadline = Date().addingTimeInterval(20.0)
            state.pausedUntilNextLaunch = true
            state.pausedBootTimeSec = SelfGuardProtocol.currentSystemBootTimeSeconds()
            sawConsoleLogoutWhilePaused = false
            saveState()
            return (currentStatusResponse(ok: true), nil)

        case .prepareUpdate:
            guard peerPID == monitoredPID,
                  (monitoredPIDVersion == 0 || peerPIDVersion == monitoredPIDVersion) else {
                return (currentStatusResponse(ok: false, error: "not_active_monitored_instance"), nil)
            }
            updateLeaseDeadline = Date().addingTimeInterval(45.0)
            return (currentStatusResponse(ok: true), nil)

        case .ackUnexpectedExit:
            state.lastUnexpectedExit = nil
            state.unfrozenStopAttempts = nil
            saveState()
            return (currentStatusResponse(ok: true), nil)
        }
    }

    /// Derives the `.app` bundle path strictly from the kernel-verified `peerExecPath` (`proc_pidpath_audittoken`) in production,
    /// rejecting any mismatched client-supplied path or ephemeral `/tmp` / `/Volumes` / `/.Trash` paths (`CWE-20` / `CWE-73`).
    private func resolveVerifiedRegistrationBundlePath(requestedPath: String?, peerExecPath: String) -> String? {
        if paths.isTestMode {
            if let raw = requestedPath, !raw.isEmpty {
                var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
                let resolved = Darwin.realpath(raw, &buf) != nil ? String(cString: buf) : raw
                return GuardSecurity.isPermittedPermanentBundlePath(resolved, isTestMode: true) ? resolved : nil
            }
            if let range = peerExecPath.range(of: ".app/Contents/MacOS/", options: .backwards) {
                let derived = String(peerExecPath[..<range.lowerBound]) + ".app"
                var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
                let resolved = Darwin.realpath(derived, &buf) != nil ? String(cString: buf) : derived
                return GuardSecurity.isPermittedPermanentBundlePath(resolved, isTestMode: true) ? resolved : nil
            }
            return nil
        }

        guard let range = peerExecPath.range(of: ".app/Contents/MacOS/", options: .backwards) else {
            return nil
        }
        let kernelDerivedBundle = String(peerExecPath[..<range.lowerBound]) + ".app"
        var kernelBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
        let canonicalKernelBundle = Darwin.realpath(kernelDerivedBundle, &kernelBuf) != nil
            ? String(cString: kernelBuf)
            : kernelDerivedBundle

        guard GuardSecurity.isPermittedPermanentBundlePath(canonicalKernelBundle, isTestMode: false) else {
            return nil
        }
        if let req = requestedPath, !req.isEmpty {
            var reqBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
            let canonicalReq = Darwin.realpath(req, &reqBuf) != nil ? String(cString: reqBuf) : req
            if canonicalReq != canonicalKernelBundle {
                return nil
            }
        }
        return canonicalKernelBundle
    }

    private func attachProcessMonitor(token: audit_token_t) {
        let pid = Int32(bitPattern: token.val.5)
        let pidVersion = token.val.7
        launchGeneration = UUID()
        recoveryAttempts = 0
        pendingRelaunchWork?.cancel()
        pendingRelaunchWork = nil
        if monitoredPID == pid && monitoredPIDVersion == pidVersion && processSource != nil { return }
        monitoredToken = token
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
        monitoredToken = nil

        let now = Date()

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

        // Keep the original observation across backoff and failed launch attempts.
        state.lastUnexpectedExit = SelfGuardProtocol.UnexpectedExitRecord(
            pid: exitedPID, timestamp: now, exitSummary: "Unexpected external termination or crash",
            restoredFromBackup: false
        )
        state.lastUnexpectedExit?.exitObservedAt = now
        saveState()

        recentCrashTimestamps.removeAll { now.timeIntervalSince($0) > 20.0 }
        recentCrashTimestamps.append(now)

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

    private func retryRecovery(reason: String, exitedPID: Int32?, summary: String) {
        guard monitoredPID == 0, !state.pausedUntilNextLaunch, isTargetUserOnConsole() else { return }
        state.lastRecoveryFailure = reason
        saveState()
        guard recoveryAttempts < 5 else {
            NSLog("[thieftblock-guardd] Recovery retries exhausted: %@", reason)
            return
        }
        let delay = (paths.isTestMode ? 150 : 1000) << recoveryAttempts
        recoveryAttempts += 1
        NSLog("[thieftblock-guardd] Recovery failed (%@), retry %d in %d ms", reason, recoveryAttempts, delay)
        scheduleRelaunch(delayMilliseconds: delay, unexpectedExitPID: exitedPID, summary: summary)
    }

    private func scheduleRelaunch(delayMilliseconds: Int, unexpectedExitPID: Int32? = nil,
                                  summary: String = "Unexpected external termination or crash") {
        pendingRelaunchWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.monitoredPID == 0, !self.state.pausedUntilNextLaunch else { return }
            if let alreadyRunning = self.findAlreadyRunningVerifiedInstance() {
                self.attachProcessMonitor(token: alreadyRunning)
                return
            }
            self.relaunchProtectedApplication(
                exitedPID: unexpectedExitPID,
                reasonSummary: summary
            )
        }
        pendingRelaunchWork = work
        queue.asyncAfter(deadline: .now() + .milliseconds(delayMilliseconds), execute: work)
    }

    private func relaunchProtectedApplication(exitedPID: Int32?, reasonSummary: String) {
        guard isTargetUserOnConsole() else { return }
        let generation = UUID()
        launchGeneration = generation

        var restoredBackup = false
        var effectiveLaunchPath = state.monitoredAppPath
        let diskVerify = GuardSecurity.verifyBundleOnDisk(
            atPath: effectiveLaunchPath,
            allowTestModeUnsigned: paths.isTestMode,
            pinnedDebugCDHash: state.pinnedDebugCDHash,
            minimumVersion: state.minimumAllowedVersion
        )
        if !diskVerify.valid {
            NSLog("[thieftblock-guardd] Monitored bundle missing, tampered, or downgraded at %@; restoring verified backup", effectiveLaunchPath)
            // An unverified process may be unrelated. Never terminate it based on its path.
            // Request a new LaunchServices instance after restoring instead.
            if SecureFS.restoreFromVerifiedBackup(
                to: effectiveLaunchPath,
                consoleUID: state.consoleUID,
                paths: paths,
                pinnedDebugCDHash: state.pinnedDebugCDHash,
                minimumVersion: state.minimumAllowedVersion
            ) {
                restoredBackup = true
            } else if GuardSecurity.verifyBundleOnDisk(
                atPath: paths.backupAppPath,
                allowTestModeUnsigned: paths.isTestMode,
                pinnedDebugCDHash: state.pinnedDebugCDHash,
                minimumVersion: state.minimumAllowedVersion
            ).valid {
                // Fallback if user parent directory was chmod 000'd (`CWE-400` restore-block DoS):
                // launch directly from the immutable `root:wheel` `Backup/ThieftBlock.app`!
                effectiveLaunchPath = paths.backupAppPath
                restoredBackup = true
            } else {
                retryRecovery(reason: "backup_unavailable", exitedPID: exitedPID, summary: reasonSummary)
                return
            }
        }

        // If a prior launch of `state.monitoredAppPath` failed (e.g. an attacker in a writable parent directory is
        // winning a post-restore TOCTOU race between `restoreFromVerifiedBackup` and `/usr/bin/open` — `CWE-367`),
        // fall back directly to launching the immutable `root:wheel` `Backup/ThieftBlock.app` on retry attempts.
        if recoveryAttempts >= 1,
           effectiveLaunchPath != paths.backupAppPath,
           GuardSecurity.verifyBundleOnDisk(
               atPath: paths.backupAppPath,
               allowTestModeUnsigned: paths.isTestMode,
               pinnedDebugCDHash: state.pinnedDebugCDHash,
               minimumVersion: state.minimumAllowedVersion
           ).valid {
            effectiveLaunchPath = paths.backupAppPath
            restoredBackup = true
        }

        if let pid = exitedPID, pid > 0 {
            let previous = state.lastUnexpectedExit
            state.lastUnexpectedExit = SelfGuardProtocol.UnexpectedExitRecord(
                pid: pid,
                timestamp: Date(),
                exitSummary: reasonSummary,
                restoredFromBackup: restoredBackup
            )
            if previous?.pid == pid, previous?.exitSummary == reasonSummary {
                state.lastUnexpectedExit?.exitObservedAt = previous?.exitObservedAt
                state.lastUnexpectedExit?.restoredFromBackup = restoredBackup || previous?.restoredFromBackup == true
            }
            saveState()
        }

        if paths.isTestMode {
            let execToRun = effectiveLaunchPath.hasSuffix(".app")
                ? (effectiveLaunchPath as NSString).appendingPathComponent("Contents/MacOS/ThieftBlock")
                : effectiveLaunchPath
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: execToRun)
            proc.arguments = [paths.socketPath]
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = FileHandle.nullDevice
            do {
                try proc.run()
                if let token = GuardSecurity.processToken(proc.processIdentifier) {
                    attachProcessMonitor(token: token)
                }
            } catch {
                retryRecovery(reason: "launch_failed", exitedPID: exitedPID, summary: reasonSummary)
            }
            return
        }

        // Launch off-queue via `launchctl asuser <uid>` + `--exec-open-as-user` (irrevocable POSIX privilege drop, zero `sudo` dependency)
        let uidStr = "\(state.consoleUID)"
        let helperBin = paths.helperBinaryPath
        let targetToOpen = effectiveLaunchPath
        let openOptions = restoredBackup ? ["--new-instance"] : []
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let status = PrivilegeDrop.runProcessWithTimeout(
                executable: "/bin/launchctl",
                arguments: ["asuser", uidStr, helperBin, "--exec-open-as-user", uidStr, targetToOpen] + openOptions,
                environment: ["PATH": "/usr/bin:/bin"],
                timeoutSeconds: 6.0
            )
            // Registration invalidates this generation. Late completions must not start another app.
            let grace = status == 0 ? 3 : 0
            self?.queue.asyncAfter(deadline: .now() + .seconds(grace)) { [weak self] in
                guard let self, self.launchGeneration == generation, self.monitoredPID == 0,
                      !self.state.pausedUntilNextLaunch, self.isTargetUserOnConsole() else { return }
                let reason = status == 0 ? "registration_timeout" : "launcher_status_\(status)"
                self.retryRecovery(reason: reason, exitedPID: exitedPID, summary: reasonSummary)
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
        let hasBackup = backupStillVerified() && !backupRefreshFailed
        return SelfGuardProtocol.IPCResponse(
            ok: ok,
            error: error ?? state.lastRecoveryFailure ?? (helperUpgradeFailed ? "helper_upgrade_failed" : nil),
            monitoring: monitoredPID > 1 && !state.pausedUntilNextLaunch,
            pausedUntilNextLaunch: state.pausedUntilNextLaunch,
            monitoredPID: monitoredPID,
            monitoredAppPath: state.monitoredAppPath,
            hasVerifiedBackup: hasBackup,
            lastUnexpectedExit: state.lastUnexpectedExit,
            unfrozenStopAttempts: state.unfrozenStopAttempts ?? 0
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
        do {
            try data.write(to: url, options: .atomic)
            if !paths.isTestMode {
                try SecureFS.secureItem(paths.stateFilePath, mode: 0o600)
            }
        } catch {
            NSLog("[thieftblock-guardd] Could not persist guard state: %@", error.localizedDescription)
        }
    }
}

// MARK: - Privileged & Unprivileged Helper CLI Entrypoints

private enum GuardCLI {
    static func run() -> Int32 {
        _ = umask(0o077)
        let args = CommandLine.arguments

        if let idx = args.firstIndex(of: "--restore-as-user"), idx + 3 < args.count {
            return restoreAsUser(uidStr: args[idx + 1], backupPath: args[idx + 2], targetPath: args[idx + 3])
        }
        if let idx = args.firstIndex(of: "--exec-open-as-user"), idx + 2 < args.count {
            return execOpenAsUser(uidStr: args[idx + 1], appPath: args[idx + 2], newInstance: args.contains("--new-instance"))
        }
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

    /// Drops privileges irrevocably to `uidStr` before touching `targetPath`, eliminating root `chown`/symlink races (`CWE-59`/`CWE-269`).
    private static func restoreAsUser(uidStr: String, backupPath: String, targetPath: String) -> Int32 {
        guard let targetUID = UInt32(uidStr),
              PrivilegeDrop.dropIrrevocably(to: targetUID) != nil else {
            return 1
        }
        _ = umask(0o022)
        guard GuardSecurity.isPermittedPermanentBundlePath(targetPath, isTestMode: false) else {
            return 2
        }
        return SecureFS.performUnprivilegedBundleRestore(from: backupPath, to: targetPath, isTestMode: false) ? 0 : 3
    }

    /// Drops privileges irrevocably to `uidStr` inside the `launchctl asuser` Aqua domain and invokes `/usr/bin/open -g -- <appPath>`.
    private static func execOpenAsUser(uidStr: String, appPath: String, newInstance: Bool) -> Int32 {
        guard let targetUID = UInt32(uidStr),
              let account = PrivilegeDrop.dropIrrevocably(to: targetUID),
              GuardSecurity.isPermittedPermanentBundlePath(appPath, isTestMode: false) else {
            return 1
        }
        let env = PrivilegeDrop.sanitizedEnvironment(home: account.home, user: account.user)
        return PrivilegeDrop.runProcessWithTimeout(
            executable: "/usr/bin/open",
            arguments: (newInstance ? ["-n"] : []) + ["-g", "--", appPath],
            environment: env,
            timeoutSeconds: 5.0
        )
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
        #if !DEBUG
        guard GuardSecurity.isSelfSignedWithAppleTeam() else {
            fputs("thieftblock-guardd self-signature failed Apple Team verification.\n", stderr)
            return 10
        }
        #endif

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
        guard GuardSecurity.isPermittedPermanentBundlePath(appBundlePath, isTestMode: false) else {
            fputs("Application bundle must be a valid permanent .app path (not in /tmp, /Volumes, or Trash).\n", stderr)
            return 4
        }

        let fm = FileManager.default
        let paths = RuntimePaths.production

        do {
            try SecureFS.ensureSafeDirectory("/Library/Application Support/ThieftBlock", mode: 0o755, requireRootOwnership: true)
            try SecureFS.ensureSafeDirectory(paths.rootDir, mode: 0o755, requireRootOwnership: true)
            try SecureFS.ensureSafeDirectory(paths.stagingDir, mode: 0o700, requireRootOwnership: true)
            try SecureFS.ensureSafeDirectory(paths.backupDir, mode: 0o755, requireRootOwnership: true)

            // Repair must never lower a floor recorded by the running service.
            let previousFloor: SelfGuardProtocol.GuardBundleVersion?
            if fm.fileExists(atPath: paths.stateFilePath) {
                let data = try Data(contentsOf: URL(fileURLWithPath: paths.stateFilePath))
                previousFloor = try JSONDecoder().decode(SelfGuardProtocol.PersistedDaemonState.self, from: data).minimumAllowedVersion
            } else {
                previousFloor = nil
            }
            let backupFloor = GuardSecurity.verifyBundleOnDisk(
                atPath: paths.backupAppPath, allowTestModeUnsigned: false, pinnedDebugCDHash: nil
            )
            let installedVersion = GuardSecurity.signedHelperVersion(paths.helperBinaryPath)
            let floor = [previousFloor, backupFloor.valid ? backupFloor.version : nil, installedVersion].compactMap { $0 }.max()

            // Stage & verify root-owned backup copy of `ThieftBlock.app` inside `0700` `.staging` BEFORE trusting it (`CWE-367`)
            let stagedBackup = SecureFS.stageAndRefreshBackup(
                from: appBundlePath,
                paths: paths,
                pinnedDebugCDHash: nil,
                minimumVersion: floor
            )
            guard stagedBackup.succeeded else {
                fputs("ThieftBlock.app failed cryptographic signature verification during root staging.\n", stderr)
                return 7
            }

            // Only install the helper from the verified release, never the caller's path.
            let candidate = paths.backupAppPath + "/Contents/MacOS/" + SelfGuardProtocol.embeddedHelperExecutableName
            let stagedBinary = (paths.stagingDir as NSString).appendingPathComponent("guardd-\(UUID().uuidString)")
            defer { try? fm.removeItem(atPath: stagedBinary) }
            try fm.copyItem(atPath: candidate, toPath: stagedBinary)
            try SecureFS.secureItem(stagedBinary, mode: 0o755)
            guard let digest = SecureFS.sha256Hex(forFileAt: candidate),
                  SecureFS.sha256Hex(forFileAt: stagedBinary) == digest,
                  GuardSecurity.verifyHelperBinaryOnDisk(atPath: stagedBinary, allowTestModeUnsigned: false),
                  Darwin.rename(stagedBinary, paths.helperBinaryPath) == 0 else {
                throw CocoaError(.fileWriteNoPermission)
            }

            // Extract pinned debug hash (when in `#if DEBUG`) and initial version floor strictly from the immutable root-owned backup copy!
            let backupVerify = GuardSecurity.verifyBundleOnDisk(
                atPath: paths.backupAppPath,
                allowTestModeUnsigned: false,
                pinnedDebugCDHash: nil,
                minimumVersion: floor
            )
            guard backupVerify.valid else {
                fputs("Staged backup copy failed post-swap verification.\n", stderr)
                return 7
            }

            let pinnedDebugHash: String? = {
                #if DEBUG
                return GuardSecurity.isSelfSignedWithAppleTeam() ? nil : backupVerify.cdHash
                #else
                return nil
                #endif
            }()

            let state = SelfGuardProtocol.PersistedDaemonState(
                monitoredAppPath: appBundlePath,
                consoleUID: consoleUID,
                pausedUntilNextLaunch: false,
                pausedBootTimeSec: nil,
                pinnedDebugCDHash: pinnedDebugHash,
                minimumAllowedVersion: backupVerify.version,
                lastUnexpectedExit: nil
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let stateData = try encoder.encode(state)
            try stateData.write(to: URL(fileURLWithPath: paths.stateFilePath), options: .atomic)
            try SecureFS.secureItem(paths.stateFilePath, mode: 0o600)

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
            try SecureFS.secureItem(SelfGuardProtocol.daemonPlistPath, mode: 0o644)

            _ = runLaunchctl(["bootout", "system/\(SelfGuardProtocol.daemonLabel)"])
            usleep(80_000)
            let bootStatus = runLaunchctl(["bootstrap", "system", SelfGuardProtocol.daemonPlistPath])
            if bootStatus != 0 {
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
        var plistStat = stat()
        if lstat(SelfGuardProtocol.daemonPlistPath, &plistStat) == 0 {
            unlink(SelfGuardProtocol.daemonPlistPath)
        }
        var sockStat = stat()
        if lstat(SelfGuardProtocol.productionSocketPath, &sockStat) == 0,
           (sockStat.st_mode & S_IFMT) == S_IFSOCK {
            unlink(SelfGuardProtocol.productionSocketPath)
        }
        var rootStat = stat()
        if lstat(SelfGuardProtocol.rootDirectoryPath, &rootStat) == 0,
           (rootStat.st_mode & S_IFMT) == S_IFDIR {
            try? fm.removeItem(atPath: SelfGuardProtocol.rootDirectoryPath)
        }
        return 0
    }

    @discardableResult
    private static func runLaunchctl(_ arguments: [String]) -> Int32 {
        PrivilegeDrop.runProcessWithTimeout(
            executable: "/bin/launchctl",
            arguments: arguments,
            environment: ["PATH": "/usr/bin:/bin"],
            timeoutSeconds: 8.0
        )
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
        var observerExecs = Set<String>()
        var realAppBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
        let canonicalApp = Darwin.realpath(appPath, &realAppBuf) != nil ? String(cString: realAppBuf) : appPath
        allowedExecs.insert(canonicalApp)
        for (idx, tok) in args.enumerated() where tok == "--allow-client" && idx + 1 < args.count {
            var cBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
            let raw = args[idx + 1]
            let resolved = Darwin.realpath(raw, &cBuf) != nil ? String(cString: cBuf) : raw
            allowedExecs.insert(resolved)
            observerExecs.insert(resolved)
        }

        var selfBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        var selfSize = UInt32(selfBuf.count)
        let selfPath = _NSGetExecutablePath(&selfBuf, &selfSize) == 0 ? String(cString: selfBuf) : ""

        let stagingDir = (testRoot as NSString).appendingPathComponent(".staging")
        let backupDir = (testRoot as NSString).appendingPathComponent("Backup")
        let backupAppPath = canonicalApp.hasSuffix(".app")
            ? (backupDir as NSString).appendingPathComponent("ThieftBlock.app")
            : (backupDir as NSString).appendingPathComponent("TargetBin")
        if canonicalApp.hasSuffix(".app") {
            allowedExecs.insert((canonicalApp as NSString).appendingPathComponent("Contents/MacOS/ThieftBlock"))
            allowedExecs.insert((backupAppPath as NSString).appendingPathComponent("Contents/MacOS/ThieftBlock"))
        }

        let explicitHelperPath = argumentValue("--installed-helper", in: args)
        let exitOnSelfUpgrade = args.contains("--exit-on-self-upgrade")
        let paths = RuntimePaths(
            rootDir: testRoot,
            stagingDir: stagingDir,
            backupDir: backupDir,
            backupAppPath: backupAppPath,
            stateFilePath: (testRoot as NSString).appendingPathComponent("state.json"),
            socketPath: socketPath,
            helperBinaryPath: explicitHelperPath ?? selfPath,
            isTestMode: true,
            allowTestHelperSelfUpgrade: explicitHelperPath != nil,
            exitOnSelfUpgradeInTestMode: exitOnSelfUpgrade,
            allowedTestExecPaths: allowedExecs,
            testObserverExecPaths: observerExecs
        )
        try? FileManager.default.createDirectory(atPath: testRoot, withIntermediateDirectories: true)
        let staged = SecureFS.stageAndRefreshBackup(
            from: canonicalApp,
            paths: paths,
            pinnedDebugCDHash: nil,
            minimumVersion: nil
        )

        let initialState: SelfGuardProtocol.PersistedDaemonState
        if let existing = try? Data(contentsOf: URL(fileURLWithPath: paths.stateFilePath)),
           let decoded = try? JSONDecoder().decode(SelfGuardProtocol.PersistedDaemonState.self, from: existing) {
            initialState = decoded
        } else {
            initialState = SelfGuardProtocol.PersistedDaemonState(
                monitoredAppPath: canonicalApp,
                consoleUID: UInt32(getuid()),
                minimumAllowedVersion: staged.version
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
