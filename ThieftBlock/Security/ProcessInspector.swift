import Darwin
import Foundation

/// Lightweight, zero-heap-allocation snapshot of a live PID's owner, birth time, open FD count, and Unix syscall counter.
public struct ProcessActivityStamp: Equatable, Sendable {
    public var uid: uid_t
    public var startSec: UInt64
    public var startUsec: UInt64
    public var openFDCount: UInt32
    /// Monotonic BSD Unix syscall counter (`pti_syscalls_unix`, wrapping modulo $2^{32}$), or `nil` when task info is unavailable.
    public var unixSyscalls: UInt32?
    /// `true` when `pbi_comm` matches a high-risk CLI credential scraper (`security` or `osascript`).
    public var isSuspiciousCLIComm: Bool

    public init(
        uid: uid_t,
        startSec: UInt64,
        startUsec: UInt64,
        openFDCount: UInt32,
        unixSyscalls: UInt32?,
        isSuspiciousCLIComm: Bool
    ) {
        self.uid = uid
        self.startSec = startSec
        self.startUsec = startUsec
        self.openFDCount = openFDCount
        self.unixSyscalls = unixSyscalls
        self.isSuspiciousCLIComm = isSuspiciousCLIComm
    }
}

public final class ProcessInspector: @unchecked Sendable {
    public static let shared = ProcessInspector()

    private let signatureInspector: CodeSignatureInspector

    private static let packageManagers: Set<String> = [
        "npm", "npx", "pnpm", "yarn", "bun",
        "pip", "pip3", "uv", "poetry", "conda",
        "cargo", "gem", "bundle", "composer", "go"
    ]

    private static let dyldInjectionEnvPrefixes: [String] = [
        "DYLD_INSERT_LIBRARIES=",
        "DYLD_FRAMEWORK_PATH=",
        "DYLD_LIBRARY_PATH=",
        "SSLKEYLOGFILE="
    ]

    private static let electronNodeEnvPrefix = "ELECTRON_RUN_AS_NODE="

    private static let untrustedStagingHookEnvKeys: [String] = [
        "PYTHONPATH=",
        "PYTHONSTARTUP=",
        "RUBYOPT=",
        "PERL5OPT=",
        "GIT_ASKPASS=",
        "SSH_ASKPASS=",
        "SUDO_ASKPASS=",
        "GIT_SSH_COMMAND="
    ]

    private static let untrustedStagingPathNeedles: [String] = [
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/private/var/tmp/",
        "/Downloads/"
    ]

    private static let dangerousArgSubstrings: [String] = [
        "--remote-debugging-port",
        "--remote-debugging-pipe",
        "--remote-debugging-address",
        "--remote-allow-origins",
        "--headless"
    ]

    /// Exact or `=`-prefixed browser automation / sideloaded-extension injection flags (`CWE-693`).
    private static func detectDangerousArgumentFlags(in arguments: [String], into suspicious: inout [String]) {
        func appendUnique(_ flag: String) {
            if !suspicious.contains(flag) {
                suspicious.append(flag)
            }
        }
        let args = Array(arguments.dropFirst())
        var idx = 0
        while idx < args.count {
            let arg = args[idx]
            for needle in dangerousArgSubstrings where arg.contains(needle) {
                appendUnique(needle)
            }
            let lower = arg.lowercased()
            if lower == "-headless" || lower.hasPrefix("-headless=") {
                appendUnique("--headless")
            } else if lower == "--ssl-key-log-file" || lower.hasPrefix("--ssl-key-log-file=") {
                appendUnique("--ssl-key-log-file")
            } else if lower == "--log-net-log" || lower.hasPrefix("--log-net-log=") {
                appendUnique("--log-net-log")
            } else if lower == "--load-extension" || lower.hasPrefix("--load-extension=") {
                appendUnique("--load-extension")
            } else if lower == "--disable-extensions-except" || lower.hasPrefix("--disable-extensions-except=") {
                appendUnique("--disable-extensions-except")
            } else if lower == "-marionette" || lower == "--marionette" {
                appendUnique("-marionette")
            } else if lower == "-start-debugger-server"
                || lower == "--start-debugger-server"
                || lower.hasPrefix("--start-debugger-server=") {
                appendUnique("-start-debugger-server")
            } else if lower == "-remote-debugging-port" || lower.hasPrefix("-remote-debugging-port=") {
                appendUnique("--remote-debugging-port")
            } else if lower == "--user-data-dir" || lower == "-profile" || lower == "--profile" {
                if (idx + 1) < args.count {
                    let val = args[idx + 1]
                    if untrustedStagingPathNeedles.contains(where: { val.contains($0) }) {
                        appendUnique("--user-data-dir")
                    }
                }
            } else if lower.hasPrefix("--user-data-dir=") {
                let val = String(arg.dropFirst("--user-data-dir=".count))
                if untrustedStagingPathNeedles.contains(where: { val.contains($0) }) {
                    appendUnique("--user-data-dir")
                }
            }
            idx += 1
        }
    }

    private static let maxProcArgsBytes: Int = {
        var argMax: Int = 0
        var sz = MemoryLayout<Int>.size
        if sysctlbyname("kern.argmax", &argMax, &sz, nil, 0) == 0, argMax > 0 {
            return min(max(argMax, 1024 * 1024), 4 * 1024 * 1024)
        }
        return 1024 * 1024
    }()

    private static let securityRelevantEnvBytePrefixes: [[UInt8]] = ([
        "BASH_ENV=",
        "SSH_AUTH_SOCK=",
        "NODE_OPTIONS=",
        electronNodeEnvPrefix
    ] + dyldInjectionEnvPrefixes + untrustedStagingHookEnvKeys).map { Array($0.utf8) }

    private static let electronBundleCacheLock = NSLock()
    private static var electronBundleCache: [String: Bool] = [:]

    private static let sshAgentSocketLock = NSLock()
    private static var registeredSSHAgentSockets: Set<String> = []

    /// Registers a verified `SSH_AUTH_SOCK` UNIX domain socket path so `PolicyEngine`, `FileAccessMonitor`,
    /// and `ProcessLifecycleMonitor` map connections and CLI references to `shell.ssh`.
    public static func registerSSHAgentSocketPath(_ rawPath: String, homeDirectory: String = "") {
        let norm = PolicyEngine.normalizePath(rawPath, homeDirectory: homeDirectory)
        guard !norm.isEmpty, norm.hasPrefix("/") else { return }
        sshAgentSocketLock.lock()
        if registeredSSHAgentSockets.count > 64 {
            registeredSSHAgentSockets.removeAll(keepingCapacity: true)
        }
        registeredSSHAgentSockets.insert(norm)
        sshAgentSocketLock.unlock()
    }

    public static func unregisterSSHAgentSocketPath(_ rawPath: String, homeDirectory: String = "") {
        let norm = PolicyEngine.normalizePath(rawPath, homeDirectory: homeDirectory)
        sshAgentSocketLock.lock()
        registeredSSHAgentSockets.remove(norm)
        sshAgentSocketLock.unlock()
    }

    public static func activeSSHAgentSocketPaths() -> [String] {
        sshAgentSocketLock.lock()
        defer { sshAgentSocketLock.unlock() }
        return Array(registeredSSHAgentSockets)
    }

    /// Returns `true` when `normalizedPath` is a known or active `SSH_AUTH_SOCK` UNIX domain socket
    /// (macOS launchd `ssh-agent`, manual `/tmp/ssh-*/agent.*`, `gpg-agent --enable-ssh`, 1Password SSH agent, or Secretive).
    public static func isSSHAgentSocketPath(_ rawPath: String, homeDirectory: String = "") -> Bool {
        let norm = PolicyEngine.normalizePath(rawPath, homeDirectory: homeDirectory)
        guard !norm.isEmpty else { return false }

        sshAgentSocketLock.lock()
        let isRegistered = registeredSSHAgentSockets.contains(norm)
        sshAgentSocketLock.unlock()
        if isRegistered {
            return true
        }

        if norm.hasPrefix("/tmp/com.apple.launchd.") && norm.hasSuffix("/Listeners") {
            return true
        }
        if (norm.hasPrefix("/tmp/ssh-") || norm.contains("/T/ssh-")) && norm.contains("/agent.") {
            return true
        }
        if norm.hasSuffix("/S.gpg-agent.ssh")
            || norm.hasSuffix("/.1password/agent.sock")
            || norm.hasSuffix("/2BUA8C4S2C.com.1password/t/agent.sock")
            || norm.hasSuffix("/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh") {
            return true
        }
        return false
    }

    /// Discovers all active `SSH_AUTH_SOCK` UNIX domain sockets on the host:
    /// 1. `SSH_AUTH_SOCK` environment variable
    /// 2. Live bound `AF_UNIX` (`SOCKINFO_UN`) listening sockets of running `ssh-agent` and `gpg-agent --enable-ssh` processes
    /// 3. Standard filesystem socket paths (`launchd` `/tmp/com.apple.launchd.*/Listeners`, `/tmp/ssh-*/agent.*`,
    ///    `~/.gnupg/S.gpg-agent.ssh`, 1Password `agent.sock`, Secretive `socket.ssh`).
    @discardableResult
    public static func discoverActiveSSHAgentSockets(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> [String] {
        let normHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let realUserHome = PolicyEngine.normalizePath(
            FileManager.default.homeDirectoryForCurrentUser.path,
            homeDirectory: FileManager.default.homeDirectoryForCurrentUser.path
        )
        let isRealHostHome = (normHome == realUserHome)
        let myUID = getuid()
        var found: Set<String> = []

        func considerSocketFile(_ candidate: String) {
            let norm = PolicyEngine.normalizePath(candidate, homeDirectory: normHome)
            guard !norm.isEmpty else { return }
            var st = stat()
            if lstat(candidate, &st) == 0 || lstat(norm, &st) == 0 {
                if (st.st_mode & S_IFMT) == S_IFSOCK && st.st_uid == myUID {
                    found.insert(norm)
                }
            }
        }

        // Standard well-known agent socket paths relative to `homeDirectory`
        let wellKnownCandidates = [
            "\(normHome)/.gnupg/S.gpg-agent.ssh",
            "\(normHome)/.1password/agent.sock",
            "\(normHome)/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
            "\(normHome)/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"
        ]
        for candidate in wellKnownCandidates {
            considerSocketFile(candidate)
        }

        // Only probe host-wide `/tmp` launchd sockets, process environment `SSH_AUTH_SOCK`, and live host
        // `ssh-agent`/`gpg-agent` daemons when monitoring the real user home directory (keeps hermetic tempHome tests isolated).
        guard isRealHostHome else {
            return Array(found)
        }

        if let envSock = ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"], !envSock.isEmpty {
            considerSocketFile(envSock)
        }

        // Check /tmp for launchd ssh-agent (`com.apple.launchd.*/Listeners`) & manual `ssh-*/agent.*`
        let fm = FileManager.default
        if let tmpEntries = try? fm.contentsOfDirectory(atPath: "/tmp") {
            for entry in tmpEntries {
                if entry.hasPrefix("com.apple.launchd.") {
                    considerSocketFile("/tmp/\(entry)/Listeners")
                } else if entry.hasPrefix("ssh-") {
                    let subDir = "/tmp/\(entry)"
                    if let subEntries = try? fm.contentsOfDirectory(atPath: subDir) {
                        for sub in subEntries where sub.hasPrefix("agent.") {
                            considerSocketFile("\(subDir)/\(sub)")
                        }
                    }
                }
            }
        }

        // Inspect bound listening AF_UNIX sockets of running `ssh-agent` and `gpg-agent` processes owned by `myUID`
        // (catches custom sockets like `/var/folders/.../T/gpg-XXXX/S.gpg-agent.ssh` set inside shell profiles).
        let sockInfoSize = Int32(MemoryLayout<socket_fdinfo>.size)
        for pid in candidatePIDs(uid: myUID) where pid > 1 {
            var bsd = proc_bsdinfo()
            let bsdSz = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
            guard bsdSz == Int32(MemoryLayout<proc_bsdinfo>.size), bsd.pbi_uid == myUID else { continue }
            let comm = commName(from: bsd)
            let isSSHAgent = (comm == "ssh-agent")
            let isGPGAgent = (comm == "gpg-agent")
            guard isSSHAgent || isGPGAgent else { continue }

            let byteSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard byteSize > 0 else { continue }
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: max(Int(byteSize) / MemoryLayout<proc_fdinfo>.size, 8))
            let actualBytes = fds.withUnsafeMutableBytes { rawBuf in
                proc_pidinfo(pid, PROC_PIDLISTFDS, 0, rawBuf.baseAddress, Int32(rawBuf.count))
            }
            guard actualBytes > 0 else { continue }
            let fdCount = Int(actualBytes) / MemoryLayout<proc_fdinfo>.size

            for idx in 0..<min(fdCount, 128) where fds[idx].proc_fdtype == 2 {
                var sockInfo = socket_fdinfo()
                let sz = proc_pidfdinfo(pid, fds[idx].proc_fd, PROC_PIDFDSOCKETINFO, &sockInfo, sockInfoSize)
                guard sz == sockInfoSize,
                      sockInfo.psi.soi_kind == 3, // SOCKINFO_UN (AF_UNIX)
                      sockInfo.psi.soi_proto.pri_un.unsi_conn_pcb == 0 else {
                    continue
                }
                let boundPath = withUnsafePointer(to: &sockInfo.psi.soi_proto.pri_un.unsi_addr.ua_sun.sun_path) { ptr in
                    ptr.withMemoryRebound(to: CChar.self, capacity: 104) { String(cString: $0) }
                }
                guard !boundPath.isEmpty else { continue }
                if isGPGAgent && !boundPath.hasSuffix(".ssh") {
                    continue
                }
                let norm = PolicyEngine.normalizePath(boundPath, homeDirectory: normHome)
                if !norm.isEmpty {
                    found.insert(norm)
                }
            }
        }

        sshAgentSocketLock.lock()
        registeredSSHAgentSockets.formUnion(found)
        let snapshot = Array(registeredSSHAgentSockets)
        sshAgentSocketLock.unlock()
        return snapshot
    }

    public init(signatureInspector: CodeSignatureInspector = .shared) {
        self.signatureInspector = signatureInspector
    }

    /// Returns `true` ONLY when `execPath` is an actual Electron `.app/Contents/MacOS/...` bundle executable
    /// whose enclosing `.app` embeds `Electron Framework.framework`.
    /// Standalone CLI binaries (such as `/Applications/Docker.app/Contents/Resources/bin/docker`, `/usr/bin/git`,
    /// `/usr/bin/ssh`, or `/opt/homebrew/bin/aws`) simply inherit `ELECTRON_RUN_AS_NODE=1` when spawned by VS Code / Cursor
    /// extension hosts and completely ignore that variable.
    public static func isElectronBundleExecutable(_ execPath: String) -> Bool {
        guard !execPath.isEmpty,
              !execPath.contains("/Contents/Resources/"),
              execPath.contains(".app/Contents/MacOS/"),
              execPath.contains(".app/") else {
            return false
        }

        electronBundleCacheLock.lock()
        if let cached = electronBundleCache[execPath] {
            electronBundleCacheLock.unlock()
            return cached
        }
        electronBundleCacheLock.unlock()

        let fm = FileManager.default
        var isElectron = false
        var searchStart = execPath.startIndex
        while let appRange = execPath.range(of: ".app/", range: searchStart..<execPath.endIndex) {
            let candidateBundle = String(execPath[..<appRange.lowerBound]) + ".app"
            let innerFramework = candidateBundle + "/Contents/Frameworks/Electron Framework.framework"
            if fm.fileExists(atPath: innerFramework) {
                isElectron = true
                break
            }
            // Standalone/relocated `<App> Helper.app` staged alongside `Electron Framework.framework` via `@rpath = @executable_path/../../..`
            let parentDir = (candidateBundle as NSString).deletingLastPathComponent
            if parentDir != "/Applications" && parentDir != "/System/Applications" {
                let siblingFramework = (parentDir as NSString).appendingPathComponent("Electron Framework.framework")
                if fm.fileExists(atPath: siblingFramework) {
                    isElectron = true
                    break
                }
            }
            searchStart = appRange.upperBound
        }

        electronBundleCacheLock.lock()
        if electronBundleCache.count > 256 {
            electronBundleCache.removeAll(keepingCapacity: true)
        }
        electronBundleCache[execPath] = isElectron
        electronBundleCacheLock.unlock()
        return isElectron
    }

    /// Pure string path-basename extractor with ZERO filesystem `lstat()` syscalls or `NSURL` allocations
    /// (unlike `URL(fileURLWithPath:).lastPathComponent`, which executes `lstat()` on macOS).
    @inline(__always)
    public static func fastLastPathComponent(_ path: String) -> String {
        guard !path.isEmpty else { return "" }
        var end = path.endIndex
        while end > path.startIndex {
            let prev = path.index(before: end)
            if path[prev] == "/" {
                end = prev
            } else {
                break
            }
        }
        if end == path.startIndex {
            return "/"
        }
        let trimmed = path[..<end]
        if let slash = trimmed.lastIndex(of: "/") {
            return String(trimmed[trimmed.index(after: slash)...])
        }
        return String(trimmed)
    }

    /// Generation-bound `audit_token_t` process inspection for `EndpointSecurity` pre-open authorization:
    /// verifies live code signature via `kSecGuestAttributeAudit` and confirms `proc_pidpath_audittoken` has not recycled to another PID generation.
    public func inspectProcess(auditToken: audit_token_t) -> ProcessInfoRecord? {
        let pid = Int32(bitPattern: auditToken.val.5)
        guard pid > 0 else { return nil }

        var tokenCopy = auditToken
        var tokenPathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath_audittoken(&tokenCopy, &tokenPathBuf, UInt32(tokenPathBuf.count)) > 0 else {
            return nil
        }
        let tokenExecPath = String(cString: tokenPathBuf)
        guard !tokenExecPath.isEmpty else { return nil }

        var bsd = proc_bsdinfo()
        let bsdSize = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
        guard bsdSize == Int32(MemoryLayout<proc_bsdinfo>.size) else {
            return nil
        }

        let lastComp = Self.fastLastPathComponent(tokenExecPath)
        let procName = (lastComp.isEmpty || lastComp == "/") ? Self.commName(from: bsd) : lastComp
        let (args, envVars) = Self.argumentsAndEnvironment(for: pid)

        var resolvedSSHAuthSock: String?
        for env in envVars where env.hasPrefix("SSH_AUTH_SOCK=") {
            let rawSock = String(env.dropFirst("SSH_AUTH_SOCK=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            if !rawSock.isEmpty {
                resolvedSSHAuthSock = PolicyEngine.normalizePath(rawSock, homeDirectory: "")
                break
            }
        }

        let isElectronExec = Self.isElectronBundleExecutable(tokenExecPath)
        var suspicious = Self.detectSuspiciousEnvironmentFlags(in: envVars, isElectronExec: isElectronExec, executablePath: tokenExecPath)
        Self.detectDangerousArgumentFlags(in: args, into: &suspicious)

        let ancestry = Self.buildAncestry(startingFromPPID: Int32(bsd.pbi_ppid))
        let supplyChain = Self.detectSupplyChain(actorName: procName, actorArgs: args, ancestry: ancestry)
        let liveSig = signatureInspector.inspectAuditToken(auditToken)

        // Re-verify audit token path after reading PID metadata so a mid-call PID wraparound cannot mix attributes
        var postPathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath_audittoken(&tokenCopy, &postPathBuf, UInt32(postPathBuf.count)) > 0,
              String(cString: postPathBuf) == tokenExecPath else {
            return nil
        }

        let startTimeUs = bsd.pbi_start_tvsec * 1_000_000 + bsd.pbi_start_tvusec
        return ProcessInfoRecord(
            pid: pid,
            ppid: Int32(bsd.pbi_ppid),
            uid: bsd.pbi_uid,
            executablePath: tokenExecPath,
            processName: procName,
            arguments: args,
            suspiciousFlags: suspicious,
            ancestry: ancestry,
            codeSignature: liveSig,
            supplyChainManager: supplyChain,
            sshAuthSockPath: resolvedSSHAuthSock,
            startTimeMicroseconds: startTimeUs > 0 ? startTimeUs : nil,
            stdinRegularFilePath: Self.regularFileDescriptorPath(pid: pid, fd: STDIN_FILENO)
        )
    }

    public func inspectProcess(pid: Int32) -> ProcessInfoRecord? {
        guard pid > 0 else { return nil }

        var bsd = proc_bsdinfo()
        let bsdSize = proc_pidinfo(
            pid,
            PROC_PIDTBSDINFO,
            0,
            &bsd,
            Int32(MemoryLayout<proc_bsdinfo>.size)
        )
        guard bsdSize == Int32(MemoryLayout<proc_bsdinfo>.size) else {
            return nil
        }

        let execPath = Self.executablePath(for: pid) ?? Self.commName(from: bsd)
        let lastComp = Self.fastLastPathComponent(execPath)
        let procName = (lastComp.isEmpty || lastComp == "/")
            ? Self.commName(from: bsd)
            : lastComp

        let (args, envVars) = Self.argumentsAndEnvironment(for: pid)

        var resolvedSSHAuthSock: String?
        for env in envVars where env.hasPrefix("SSH_AUTH_SOCK=") {
            let rawSock = String(env.dropFirst("SSH_AUTH_SOCK=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            if !rawSock.isEmpty {
                let normSock = PolicyEngine.normalizePath(rawSock, homeDirectory: "")
                resolvedSSHAuthSock = normSock
                var st = stat()
                if (lstat(rawSock, &st) == 0 || lstat(normSock, &st) == 0),
                   (st.st_mode & S_IFMT) == S_IFSOCK {
                    Self.registerSSHAgentSocketPath(normSock)
                }
                break
            }
        }

        let isElectronExec = Self.isElectronBundleExecutable(execPath)
        var suspicious = Self.detectSuspiciousEnvironmentFlags(in: envVars, isElectronExec: isElectronExec, executablePath: execPath)
        Self.detectDangerousArgumentFlags(in: args, into: &suspicious)

        let ancestry = Self.buildAncestry(startingFromPPID: Int32(bsd.pbi_ppid))
        let supplyChain = Self.detectSupplyChain(
            actorName: procName,
            actorArgs: args,
            ancestry: ancestry
        )
        let sig = signatureInspector.inspectLiveProcess(
            pid: pid,
            startSec: bsd.pbi_start_tvsec,
            startUsec: bsd.pbi_start_tvusec,
            executablePath: execPath
        )

        let startTimeUs = bsd.pbi_start_tvsec * 1_000_000 + bsd.pbi_start_tvusec
        return ProcessInfoRecord(
            pid: pid,
            ppid: Int32(bsd.pbi_ppid),
            uid: bsd.pbi_uid,
            executablePath: execPath,
            processName: procName,
            arguments: args,
            suspiciousFlags: suspicious,
            ancestry: ancestry,
            codeSignature: sig,
            supplyChainManager: supplyChain,
            sshAuthSockPath: resolvedSSHAuthSock,
            startTimeMicroseconds: startTimeUs > 0 ? startTimeUs : nil,
            stdinRegularFilePath: Self.regularFileDescriptorPath(pid: pid, fd: STDIN_FILENO)
        )
    }

    public static func executablePath(for pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let ret = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard ret > 0 else { return nil }
        return String(cString: buffer)
    }

    /// Sub-microsecond kernel birth-timestamp lookup (`pbi_start_tvsec * 1_000_000 + pbi_start_tvusec`)
    /// used to pin signal delivery (`SIGSTOP` / `SIGKILL`) to a single PID generation (CWE-367).
    public static func birthTimestampMicroseconds(for pid: Int32) -> UInt64? {
        guard pid > 1 else { return nil }
        var bsd = proc_bsdinfo()
        let sz = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
        guard sz == Int32(MemoryLayout<proc_bsdinfo>.size) else { return nil }
        let us = bsd.pbi_start_tvsec &* 1_000_000 &+ bsd.pbi_start_tvusec
        return us > 0 ? us : nil
    }

    /// Resolves the vnode path of a specific file descriptor (`fd`, e.g. `STDOUT_FILENO == 1`) on `pid`,
    /// returning `nil` if `fd` is closed or is a non-vnode descriptor (pipe, socket, kqueue).
    public static func fileDescriptorPath(pid: Int32, fd: Int32) -> String? {
        guard pid > 1, fd >= 0 else { return nil }
        var vnodeInfo = vnode_fdinfowithpath()
        let sz = proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDVNODEPATHINFO,
            &vnodeInfo,
            Int32(MemoryLayout<vnode_fdinfowithpath>.size)
        )
        guard sz == Int32(MemoryLayout<vnode_fdinfowithpath>.size) else { return nil }
        let path = withUnsafePointer(to: &vnodeInfo.pvip.vip_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { cStr in
                String(cString: cStr)
            }
        }
        return path.isEmpty ? nil : path
    }

    /// Resolves `fd` strictly when it points to a regular file vnode (`S_IFREG`), returning `nil` for TTY character
    /// devices (`/dev/ttys*`), `/dev/null`, pipes, sockets, and directories (`CWE-78`, `CWE-693`).
    public static func regularFileDescriptorPath(pid: Int32, fd: Int32) -> String? {
        guard pid > 1, fd >= 0 else { return nil }
        var vnodeInfo = vnode_fdinfowithpath()
        let sz = proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDVNODEPATHINFO,
            &vnodeInfo,
            Int32(MemoryLayout<vnode_fdinfowithpath>.size)
        )
        guard sz == Int32(MemoryLayout<vnode_fdinfowithpath>.size),
              (vnodeInfo.pvip.vip_vi.vi_stat.vst_mode & S_IFMT) == S_IFREG else {
            return nil
        }
        let path = withUnsafePointer(to: &vnodeInfo.pvip.vip_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { cStr in
                String(cString: cStr)
            }
        }
        return path.isEmpty ? nil : path
    }

    /// Resolves the live Current Working Directory (`cwd`) of `pid` via `PROC_PIDVNODEPATHINFO`,
    /// enabling accurate attribution of relative shell commands such as `cd ~/.ssh && cat key`.
    public static func currentWorkingDirectory(for pid: Int32) -> String? {
        var vpi = proc_vnodepathinfo()
        let sz = proc_pidinfo(
            pid,
            PROC_PIDVNODEPATHINFO,
            0,
            &vpi,
            Int32(MemoryLayout<proc_vnodepathinfo>.size)
        )
        guard sz == Int32(MemoryLayout<proc_vnodepathinfo>.size) else { return nil }
        let path = withUnsafePointer(to: &vpi.pvi_cdir.vip_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { cStr in
                String(cString: cStr)
            }
        }
        return path.isEmpty ? nil : path
    }

    /// Returns immediate child PIDs of `parentPID` via `proc_listchildpids`.
    public static func listChildPIDs(of parentPID: Int32) -> [Int32] {
        var kids = [Int32](repeating: 0, count: 64)
        let count = kids.withUnsafeMutableBufferPointer { buf in
            proc_listchildpids(parentPID, buf.baseAddress, Int32(buf.count * MemoryLayout<Int32>.size))
        }
        guard count > 0 else { return [] }
        return Array(kids.prefix(Int(min(count, Int32(kids.count))))).filter { $0 > 1 }
    }

    /// Single-syscall enumeration of all live PIDs on the system (`proc_listpids`), avoiding `N × proc_pidinfo` overhead.
    public static func listAllPIDs() -> [Int32] {
        listPIDs(type: UInt32(PROC_ALL_PIDS), argument: 0)
    }

    /// Prefilter only. Callers still verify live ownership because a PID may be reused.
    static func candidatePIDs(uid: uid_t) -> [Int32] {
        let candidates = listPIDs(type: UInt32(PROC_UID_ONLY), argument: uid)
        guard !candidates.isEmpty, uid != geteuid() || candidates.contains(getpid()) else {
            return listAllPIDs()
        }
        return candidates
    }

    private static func listPIDs(type: UInt32, argument: UInt32) -> [Int32] {
        var capacity = 2048
        while capacity <= 65536 {
            var pids = [Int32](repeating: 0, count: capacity)
            let bytesReturned = pids.withUnsafeMutableBytes { rawBuf in
                proc_listpids(type, argument, rawBuf.baseAddress, Int32(rawBuf.count))
            }
            guard bytesReturned > 0 else { return [] }
            let count = Int(bytesReturned) / MemoryLayout<Int32>.size
            if count < capacity {
                pids.removeSubrange(count...)
                return pids
            }
            capacity *= 2
        }
        return []
    }

    /// Queries a PID's UID, exact birth timestamp, open FD count, and monotonic Unix syscall counter in ONE single syscall
    /// (`PROC_PIDTASKALLINFO`), falling back to `PROC_PIDTBSDINFO` for non-owned/system PIDs. Zero String/heap allocations.
    public static func queryActivityStamp(for pid: Int32) -> ProcessActivityStamp? {
        guard pid > 1 else { return nil }
        var allInfo = proc_taskallinfo()
        let allSize = proc_pidinfo(
            pid,
            PROC_PIDTASKALLINFO,
            0,
            &allInfo,
            Int32(MemoryLayout<proc_taskallinfo>.size)
        )
        if allSize == Int32(MemoryLayout<proc_taskallinfo>.size) {
            return ProcessActivityStamp(
                uid: allInfo.pbsd.pbi_uid,
                startSec: allInfo.pbsd.pbi_start_tvsec,
                startUsec: allInfo.pbsd.pbi_start_tvusec,
                openFDCount: allInfo.pbsd.pbi_nfiles,
                unixSyscalls: UInt32(bitPattern: allInfo.ptinfo.pti_syscalls_unix),
                isSuspiciousCLIComm: isSecurityOrOsascriptComm(allInfo.pbsd)
            )
        }

        var bsd = proc_bsdinfo()
        let bsdSize = proc_pidinfo(
            pid,
            PROC_PIDTBSDINFO,
            0,
            &bsd,
            Int32(MemoryLayout<proc_bsdinfo>.size)
        )
        guard bsdSize == Int32(MemoryLayout<proc_bsdinfo>.size) else { return nil }
        return ProcessActivityStamp(
            uid: bsd.pbi_uid,
            startSec: bsd.pbi_start_tvsec,
            startUsec: bsd.pbi_start_tvusec,
            openFDCount: bsd.pbi_nfiles,
            unixSyscalls: nil,
            isSuspiciousCLIComm: isSecurityOrOsascriptComm(bsd)
        )
    }

    /// Overflow-safe ($> 2^{31}$) comparison of `pti_syscalls_unix` counters across consecutive scans.
    @inline(__always)
    public static func hasUnchangedSyscallDelta(previous: UInt32?, current: UInt32?) -> Bool {
        guard let previous, let current else { return false }
        return previous == current
    }

    /// Evaluates runtime environment variables for dynamic-linker injection (`DYLD_*`), TLS key logging (`SSLKEYLOGFILE`),
    /// Electron-as-Node bundle hijacking (`ELECTRON_RUN_AS_NODE` on Electron `.app` binaries), and interpreter/askpass hooks
    /// (`PYTHONPATH`, `NODE_OPTIONS --require`, `GIT_ASKPASS`, `SSH_ASKPASS`) pointing into untrusted `/tmp` or `~/Downloads` directories.
    public static func detectSuspiciousEnvironmentFlags(
        in envVars: [String],
        isElectronExec: Bool,
        executablePath: String? = nil
    ) -> [String] {
        var suspicious: [String] = []
        func appendUnique(_ flag: String) {
            if !suspicious.contains(flag) {
                suspicious.append(flag)
            }
        }

        let execBase = executablePath.map { fastLastPathComponent($0).lowercased() } ?? ""
        let isNodeRuntime = execBase == "node" || execBase == "nodejs" || execBase == "bun"
        let isPythonRuntime = execBase.hasPrefix("python") || execBase.hasPrefix("pypy")
        let isRubyRuntime = execBase.hasPrefix("ruby")
        let isPerlRuntime = execBase.hasPrefix("perl")
        let isScriptExec = !execBase.isEmpty && ProcessInfoRecord.isScriptRunner(
            executablePath: executablePath ?? "",
            processName: execBase
        )

        for env in envVars {
            // An inherited Bash startup hook is not a code-loading mechanism for unrelated apps.
            if (executablePath == "/bin/bash" || executablePath == "/bin/sh"),
               env.hasPrefix("BASH_ENV="), env != "BASH_ENV=" {
                appendUnique("BASH_ENV")
            }
            for prefix in dyldInjectionEnvPrefixes where env.hasPrefix(prefix) {
                let val = String(env.dropFirst(prefix.count))
                if !val.isEmpty {
                    appendUnique(String(prefix.dropLast()))
                }
            }
            // Electron checks for a nonempty value, including "0" and "false".
            if isElectronExec, env.utf8.starts(with: electronNodeEnvPrefix.utf8),
               env.utf8.count > electronNodeEnvPrefix.utf8.count {
                appendUnique("ELECTRON_RUN_AS_NODE")
            }
            if env.hasPrefix("NODE_OPTIONS=") {
                let val = String(env.dropFirst("NODE_OPTIONS=".count))
                let lowerVal = val.lowercased()
                let hasPreloadOrInspectHook = lowerVal.contains("--require")
                    || lowerVal.contains("--import")
                    || lowerVal.contains("--loader")
                    || lowerVal.contains("--experimental-loader")
                    || lowerVal.contains("--inspect")
                    || lowerVal.contains("-r ")
                    || lowerVal.contains("-r/")
                    || lowerVal.contains("-r.")
                    || lowerVal.hasPrefix("-r")
                if hasPreloadOrInspectHook && (isNodeRuntime || isScriptExec || isElectronExec
                    || untrustedStagingPathNeedles.contains(where: { val.contains($0) })) {
                    appendUnique("NODE_OPTIONS")
                }
            }
            if isRubyRuntime && env.hasPrefix("RUBYOPT=") {
                let val = String(env.dropFirst("RUBYOPT=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if val.contains("-r") || val.contains("-e") || val.contains("-d") {
                    appendUnique("RUBYOPT")
                }
            }
            if isPerlRuntime && env.hasPrefix("PERL5OPT=") {
                let val = String(env.dropFirst("PERL5OPT=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if val.contains("-M") || val.contains("-m") || val.contains("-d") || val.contains("-e") {
                    appendUnique("PERL5OPT")
                }
            }
            if isPythonRuntime && env.hasPrefix("PYTHONPATH=") {
                let val = String(env.dropFirst("PYTHONPATH=".count))
                var st = stat()
                for entry in val.split(separator: ":") {
                    let dir = String(entry).trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !dir.isEmpty else { continue }
                    if lstat((dir as NSString).appendingPathComponent("sitecustomize.py"), &st) == 0
                        || lstat((dir as NSString).appendingPathComponent("usercustomize.py"), &st) == 0 {
                        appendUnique("PYTHONPATH")
                        break
                    }
                }
            }
            for hookPrefix in untrustedStagingHookEnvKeys where env.hasPrefix(hookPrefix) {
                let val = String(env.dropFirst(hookPrefix.count))
                if untrustedStagingPathNeedles.contains(where: { val.contains($0) }) {
                    appendUnique(String(hookPrefix.dropLast()))
                }
            }
        }
        return suspicious
    }

    @inline(__always)
    private static func isSecurityOrOsascriptComm(_ bsd: proc_bsdinfo) -> Bool {
        var copy = bsd.pbi_comm
        return withUnsafePointer(to: &copy) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN)) { cStr in
                let first = cStr[0]
                // 's'=115 ("security"/"ssh"/"ssh-add"/"scp"/"sftp"), 'o'=111 ("osascript"/"op"), 'g'=103 ("gpg"/"gpg2"/"gcore"), 'l'=108 ("lldb"), 'm'=109 ("mdfind")
                switch first {
                case 97: return strcmp(cStr, "aws") == 0 || strcmp(cStr, "az") == 0
                case 115:
                    return strcmp(cStr, "security") == 0
                        || strcmp(cStr, "ssh") == 0
                        || strcmp(cStr, "ssh-add") == 0
                        || strcmp(cStr, "scp") == 0
                        || strcmp(cStr, "sftp") == 0
                case 111:
                    return strcmp(cStr, "osascript") == 0 || strcmp(cStr, "op") == 0
                case 103:
                    return strcmp(cStr, "gpg") == 0
                        || strcmp(cStr, "gpg2") == 0
                        || strcmp(cStr, "gcore") == 0
                        || strcmp(cStr, "gh") == 0
                        || strncmp(cStr, "gh-", 3) == 0
                        || strcmp(cStr, "gcloud") == 0
                case 108:
                    return strcmp(cStr, "lldb") == 0
                case 109:
                    return strcmp(cStr, "mdfind") == 0
                default:
                    return false
                }
            }
        }
    }

    public static func listUserPIDs(uid: uid_t = getuid()) -> [Int32] {
        let rawPIDs = candidatePIDs(uid: uid)
        guard !rawPIDs.isEmpty else { return [] }
        let selfPID = getpid()

        var result: [Int32] = []
        result.reserveCapacity(rawPIDs.count)
        for pid in rawPIDs {
            guard pid > 1, pid != selfPID else { continue }
            var bsd = proc_bsdinfo()
            let sz = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
            if sz == Int32(MemoryLayout<proc_bsdinfo>.size), bsd.pbi_uid == uid {
                result.append(pid)
            }
        }
        return result
    }

    /// Precomputes UTF-8 byte prefixes (including `/private/var` and `/private/tmp` kernel vnode aliases)
    /// so `openCandidateVaultPaths` can reject >99.9% of open FDs directly in C stack memory without String allocations.
    public static func buildWatchedCPrefixes(from watchedPrefixes: [String]) -> [[UInt8]] {
        var result: [[UInt8]] = []
        result.reserveCapacity(watchedPrefixes.count + 4)
        // Let the scanner normalize these aliases before its exact vault check.
        // Snapshot mount names vary, so precomputing every vault/mount pair is not viable.
        if !watchedPrefixes.isEmpty {
            result.append(Array(PolicyEngine.dataVolumeRoot.utf8))
            result.append(Array(PolicyEngine.localSnapshotsRoot.utf8))
        }
        for prefix in watchedPrefixes where !prefix.isEmpty {
            result.append(Array(prefix.utf8))
            if prefix == "/var" || prefix.hasPrefix("/var/") || prefix == "/tmp" || prefix.hasPrefix("/tmp/") {
                result.append(Array(("/private" + prefix).utf8))
            }
        }
        return result
    }

    /// Contiguous flat prefix table eliminating inner `[UInt8]` ARC traffic and closure overhead in hot `PROC_PIDLISTFDS` scans.
    struct WatchedCPrefixFlatTable: Sendable {
        struct Span: Sendable {
            let offset: Int
            let length: Int
            let byte1: UInt8
            let tailIdx: Int
            let tailByte: UInt8
        }
        let slab: [UInt8]
        let spans: [Span]

        var isEmpty: Bool { spans.isEmpty }

        init(cPrefixes: [[UInt8]] = []) {
            guard !cPrefixes.isEmpty else {
                self.slab = []
                self.spans = []
                return
            }
            var totalBytes = 0
            for pref in cPrefixes { totalBytes += pref.count }
            var builtSlab: [UInt8] = []
            builtSlab.reserveCapacity(totalBytes)
            var builtSpans: [Span] = []
            builtSpans.reserveCapacity(cPrefixes.count)
            for pref in cPrefixes where !pref.isEmpty {
                let off = builtSlab.count
                let len = pref.count
                builtSlab.append(contentsOf: pref)
                builtSpans.append(
                    Span(
                        offset: off,
                        length: len,
                        byte1: len > 1 ? pref[1] : pref[0],
                        tailIdx: len - 1,
                        tailByte: pref[len - 1]
                    )
                )
            }
            self.slab = builtSlab
            self.spans = builtSpans
        }
    }

    private static let maxInspectableDescriptors = 65_536

    struct DescriptorBuffer {
        // Zero-allocation fast-path capacity for typical processes (< 512 open FDs);
        // overflow tables dynamically allocate a bounded temporary slice without bloating idle memory.
        fileprivate var entries = [proc_fdinfo](repeating: proc_fdinfo(), count: 512)
        var fastPathCapacity: Int { entries.count }
    }

    struct OpenDescriptorCandidates {
        var vaultPaths: [String] = []
        var fdNumbers: [Int32] = []
        // Bind type and flags to the same descriptor observation, never to a later path lookup.
        var readOnlyDirectoryIndices: Set<Int> = []
        var socketIndices: Set<Int> = []
        var readableVaultPaths: [String] = []
        var writableTransferPaths: [String] = []
    }

    public static func openCandidateVaultPaths(
        for pid: Int32,
        hintFDCount: UInt32 = 0,
        cPrefixes: [[UInt8]]
    ) -> [String] {
        var buffer = DescriptorBuffer()
        return openCandidateVaultPaths(for: pid, hintFDCount: hintFDCount, buffer: &buffer, cPrefixes: cPrefixes)
    }

    static func openCandidateVaultPaths(
        for pid: Int32,
        hintFDCount: UInt32 = 0,
        buffer: inout DescriptorBuffer,
        cPrefixes: [[UInt8]]
    ) -> [String] {
        openDescriptorCandidates(
            for: pid,
            hintFDCount: hintFDCount,
            buffer: &buffer,
            vaultCPrefixes: cPrefixes,
            transferDestCPrefixes: []
        ).vaultPaths
    }

    /// Single-pass `PROC_PIDLISTFDS` scanner: matches protected vault paths AND (when `transferDestCPrefixes` is non-empty)
    /// writable (`FWRITE`) destination descriptors in C stack memory without extra heap allocations on <=512-FD processes,
    /// while dynamically expanding when a process holds >=512 descriptors (preventing dummy-FD padding bypasses, CWE-693).
    static func openDescriptorCandidates(
        for pid: Int32,
        hintFDCount: UInt32 = 0,
        buffer: inout DescriptorBuffer,
        vaultCPrefixes: [[UInt8]],
        transferDestCPrefixes: [[UInt8]],
        flatVaultTable: WatchedCPrefixFlatTable? = nil
    ) -> OpenDescriptorCandidates {
        let hasVaults = !(flatVaultTable?.isEmpty ?? vaultCPrefixes.isEmpty)
        guard hasVaults else { return OpenDescriptorCandidates() }
        let stride = MemoryLayout<proc_fdinfo>.size

        var overflowEntries: [proc_fdinfo] = []
        var actualCount = 0

        if Int(hintFDCount) < buffer.entries.count {
            let actualBytes = buffer.entries.withUnsafeMutableBytes { rawBuf in
                proc_pidinfo(pid, PROC_PIDLISTFDS, 0, rawBuf.baseAddress, Int32(rawBuf.count))
            }
            guard actualBytes > 0 else { return OpenDescriptorCandidates() }
            actualCount = Int(actualBytes) / stride
        }

        if Int(hintFDCount) >= buffer.entries.count || actualCount >= buffer.entries.count {
            // Buffer saturated (or pbi_nfiles >= 512): query full descriptor table size and retry with headroom
            var capacity = min(
                maxInspectableDescriptors,
                max(Int(hintFDCount) + 64, buffer.entries.count * 2)
            )
            let queriedBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            if queriedBytes > 0 {
                capacity = min(maxInspectableDescriptors, max(capacity, (Int(queriedBytes) / stride) + 64))
            }

            for _ in 0..<3 {
                overflowEntries = [proc_fdinfo](repeating: proc_fdinfo(), count: capacity)
                let bytes = overflowEntries.withUnsafeMutableBytes { rawBuf in
                    proc_pidinfo(pid, PROC_PIDLISTFDS, 0, rawBuf.baseAddress, Int32(rawBuf.count))
                }
                guard bytes > 0 else { return OpenDescriptorCandidates() }
                actualCount = Int(bytes) / stride
                if actualCount < capacity || capacity >= maxInspectableDescriptors {
                    break
                }
                capacity = min(maxInspectableDescriptors, capacity * 2)
            }
        }

        guard actualCount > 0 else { return OpenDescriptorCandidates() }
        let useOverflow = !overflowEntries.isEmpty
        let limit = min(actualCount, useOverflow ? overflowEntries.count : buffer.entries.count)

        var result = OpenDescriptorCandidates()
        let vnodeInfoSize = Int32(MemoryLayout<vnode_fdinfowithpath>.size)
        let socketInfoSize = Int32(MemoryLayout<socket_fdinfo>.size)
        let maxPathLen = Int(MAXPATHLEN)
        let sunPathCap = 104 // sizeof(((struct sockaddr_un *)0)->sun_path)
        let checkTransfers = !transferDestCPrefixes.isEmpty
        let kernelFWriteFlag = UInt32(FWRITE) // 0x0002 in <sys/fcntl.h>

        for idx in 0..<limit {
            let fd = useOverflow ? overflowEntries[idx] : buffer.entries[idx]
            if fd.proc_fdtype == 1 {
                // PROX_FDTYPE_VNODE == 1
                var vnodeInfo = vnode_fdinfowithpath()
                let vnodeBytes = proc_pidfdinfo(
                    pid,
                    fd.proc_fd,
                    PROC_PIDFDVNODEPATHINFO,
                    &vnodeInfo,
                    vnodeInfoSize
                )
                guard vnodeBytes == vnodeInfoSize else { continue }
                let isWritable = checkTransfers && (vnodeInfo.pfi.fi_openflags & kernelFWriteFlag) != 0

                withUnsafePointer(to: &vnodeInfo.pvip.vip_path) { ptr in
                    ptr.withMemoryRebound(to: UInt8.self, capacity: maxPathLen) { pathBytes in
                        guard pathBytes[0] != 0 else { return }
                        let matchedVault = flatVaultTable != nil
                            ? cPathMatchesFlatTable(pathBytes, maxLen: maxPathLen, table: flatVaultTable!)
                            : cPathMatchesAnyPrefix(pathBytes, maxLen: maxPathLen, cPrefixes: vaultCPrefixes)
                        let matchedTransferDest = isWritable
                            && cPathMatchesAnyPrefix(pathBytes, maxLen: maxPathLen, cPrefixes: transferDestCPrefixes)
                        guard matchedVault || matchedTransferDest else { return }
                        let str = ptr.withMemoryRebound(to: CChar.self, capacity: maxPathLen) { cStr in
                            String(cString: cStr)
                        }
                        if matchedVault {
                            if vnodeInfo.pvip.vip_vi.vi_stat.vst_mode & S_IFMT == S_IFDIR,
                               vnodeInfo.pfi.fi_openflags & UInt32(FREAD | FWRITE) == UInt32(FREAD) {
                                result.readOnlyDirectoryIndices.insert(result.vaultPaths.count)
                            }
                            result.vaultPaths.append(str)
                            result.fdNumbers.append(fd.proc_fd)
                            if checkTransfers && vnodeInfo.pfi.fi_openflags & UInt32(FREAD) != 0 {
                                result.readableVaultPaths.append(str)
                            }
                        }
                        if matchedTransferDest {
                            result.writableTransferPaths.append(str)
                        }
                    }
                }
            } else if fd.proc_fdtype == 2 {
                // PROX_FDTYPE_SOCKET == 2: inspect connected AF_UNIX client sockets (`unsi_caddr`) targeting SSH_AUTH_SOCK
                var sockInfo = socket_fdinfo()
                let sockBytes = proc_pidfdinfo(
                    pid,
                    fd.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    &sockInfo,
                    socketInfoSize
                )
                guard sockBytes == socketInfoSize,
                      sockInfo.psi.soi_kind == 3 else { // SOCKINFO_UN (AF_UNIX)
                    continue
                }

                let maybeSocketPath: String? = withUnsafePointer(to: &sockInfo.psi.soi_proto.pri_un.unsi_caddr.ua_sun.sun_path) { ptr in
                    ptr.withMemoryRebound(to: UInt8.self, capacity: sunPathCap) { pathBytes in
                        guard pathBytes[0] != 0 else { return nil }
                        let matchedSock = flatVaultTable != nil
                            ? cPathMatchesFlatTable(pathBytes, maxLen: sunPathCap, table: flatVaultTable!)
                            : cPathMatchesAnyPrefix(pathBytes, maxLen: sunPathCap, cPrefixes: vaultCPrefixes)
                        guard matchedSock else {
                            return nil
                        }
                        return ptr.withMemoryRebound(to: CChar.self, capacity: sunPathCap) { cStr in
                            String(cString: cStr)
                        }
                    }
                }
                if let matchedSock = maybeSocketPath {
                    result.socketIndices.insert(result.vaultPaths.count)
                    result.vaultPaths.append(matchedSock)
                    result.fdNumbers.append(fd.proc_fd)
                }
            }
        }
        return result
    }

    @inline(__always)
    private static func isDevCharacterPath(_ pathBytes: UnsafePointer<UInt8>) -> Bool {
        // Fast-reject "/dev/" (`/dev/null`, `/dev/ttys*`) in 1 ns without scanning 350+ vault prefixes
        pathBytes[0] == 0x2F && pathBytes[1] == 0x64 && pathBytes[2] == 0x65 && pathBytes[3] == 0x76 && pathBytes[4] == 0x2F
    }

    @inline(__always)
    private static func cPathMatchesFlatTable(
        _ pathBytes: UnsafePointer<UInt8>,
        maxLen: Int,
        table: WatchedCPrefixFlatTable
    ) -> Bool {
        if isDevCharacterPath(pathBytes) { return false }
        let b1 = pathBytes[1]
        return table.slab.withUnsafeBufferPointer { slabBuf in
            guard let slabBase = slabBuf.baseAddress else { return false }
            return table.spans.withUnsafeBufferPointer { spanBuf in
                for i in 0..<spanBuf.count {
                    let span = spanBuf[i]
                    let len = span.length
                    if len > 1 && b1 != span.byte1 { continue }
                    if len >= maxLen { continue }
                    if pathBytes[span.tailIdx] != span.tailByte { continue }
                    if memcmp(pathBytes, slabBase + span.offset, len) == 0 {
                        let next = pathBytes[len]
                        if next == 0 || next == 47 || next == 45 || next == 46 || next == 95 {
                            return true
                        }
                    }
                }
                return false
            }
        }
    }

    @inline(__always)
    private static func cPathMatchesAnyPrefix(
        _ pathBytes: UnsafePointer<UInt8>,
        maxLen: Int,
        cPrefixes: [[UInt8]]
    ) -> Bool {
        if isDevCharacterPath(pathBytes) { return false }
        let b1 = pathBytes[1]
        for pref in cPrefixes {
            let len = pref.count
            guard len > 0, len < maxLen else { continue }
            if len > 1 && pref[1] != b1 { continue }
            let hit = pref.withUnsafeBufferPointer { pBuf -> Bool in
                guard let base = pBuf.baseAddress else { return false }
                guard memcmp(pathBytes, base, len) == 0 else { return false }
                let next = pathBytes[len]
                // Exact match ('\0'=0), directory child ('/'=47), SQLite sidecar or profile ('-'=45, '.'=46, '_'=95)
                return next == 0 || next == 47 || next == 45 || next == 46 || next == 95
            }
            if hit {
                return true
            }
        }
        return false
    }

    /// Inspects open vnode file descriptors of `pid` using macOS `proc_pidfdinfo` (`PROC_PIDFDVNODEPATHINFO`).
    public static func openFilePaths(for pid: Int32) -> [String] {
        let byteSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard byteSize > 0 else { return [] }
        let fdCount = min(maxInspectableDescriptors, Int(byteSize) / MemoryLayout<proc_fdinfo>.size)
        guard fdCount > 0 else { return [] }

        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: fdCount)
        let actualBytes = fds.withUnsafeMutableBytes { rawBuf in
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, rawBuf.baseAddress, Int32(rawBuf.count))
        }
        guard actualBytes > 0 else { return [] }
        let actualCount = Int(actualBytes) / MemoryLayout<proc_fdinfo>.size

        var paths: [String] = []
        for idx in 0..<min(actualCount, fds.count) {
            let fd = fds[idx]
            // PROX_FDTYPE_VNODE == 1
            guard fd.proc_fdtype == 1 else { continue }
            var vnodeInfo = vnode_fdinfowithpath()
            let vnodeBytes = proc_pidfdinfo(
                pid,
                fd.proc_fd,
                PROC_PIDFDVNODEPATHINFO,
                &vnodeInfo,
                Int32(MemoryLayout<vnode_fdinfowithpath>.size)
            )
            if vnodeBytes == Int32(MemoryLayout<vnode_fdinfowithpath>.size) {
                let path = withUnsafePointer(to: &vnodeInfo.pvip.vip_path) { ptr -> String in
                    ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { cStr in
                        String(cString: cStr)
                    }
                }
                if !path.isEmpty {
                    paths.append(path)
                }
            }
        }
        return paths
    }

    /// Ultra-fast `<3 µs` argv-only reader for the `EVFILT_PROC` pre-exec `SIGSTOP` hot path:
    /// stops immediately after `argc` arguments without parsing or heap-allocating 200+ environment strings.
    /// Zero-String-allocation check comparing `pid`'s `KERN_PROCARGS2` `argc + exec_path + argv` byte slice
    /// directly against its parent (`ppid`) when `argv` carries interactive/stream shell flags (no `-c` inline eval
    /// and no script file operand), distinguishing an un-exec'd `fork()` subshell clone in <6 µs (`CWE-362`).
    static func hasSameInteractiveOrStreamArgvAsParent(pid: Int32, execPath: String) -> Bool {
        var bsd = proc_bsdinfo()
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, bsdSize) == bsdSize else {
            return false
        }
        let ppid = Int32(bsd.pbi_ppid)
        guard ppid > 1,
              let parentPath = executablePath(for: ppid),
              parentPath == execPath else {
            return false
        }
        func rawInteractiveOrStreamArgvSliceLen(_ ptr: UnsafePointer<UInt8>, total: Int) -> Int? {
            guard total > MemoryLayout<Int32>.size else { return nil }
            let argc = UnsafeRawPointer(ptr).load(as: Int32.self)
            guard argc >= 0, argc <= 4096 else { return nil }
            let headerSize = MemoryLayout<Int32>.size
            var pathEnd = headerSize
            while pathEnd < total && ptr[pathEnd] != 0 { pathEnd += 1 }
            guard pathEnd < total else { return nil }
            let pathBytesWithNul = (pathEnd - headerSize) + 1
            let ptrMask = MemoryLayout<Int>.size - 1
            let alignedArgvStart = headerSize + ((pathBytesWithNul + ptrMask) & ~ptrMask)
            var firstNonZero = pathEnd + 1
            while firstNonZero < total && ptr[firstNonZero] == 0 { firstNonZero += 1 }
            var cursor = min(alignedArgvStart, firstNonZero)
            var seen: Int32 = 0
            while cursor < total && seen < argc {
                let argStart = cursor
                while cursor < total && ptr[cursor] != 0 { cursor += 1 }
                let argLen = cursor - argStart
                if seen >= 1 {
                    // Reject positional script file operands (`bash steal.sh`) and `-c` / `--command` inline code
                    // so subshells forked from `bash -c '...'` or `bash steal.sh` are never exempted from Phase-2 payload pre-freeze.
                    guard argLen >= 1, ptr[argStart] == 0x2D else { return nil } // '-'
                    if argLen >= 2 && ptr[argStart + 1] == 0x2D {
                        // Long option `--...`: reject `--command` / `--command=...`
                        if argLen >= 9 && memcmp(ptr + argStart, "--command", 9) == 0 {
                            return nil
                        }
                    } else if argLen >= 2 {
                        // Short option cluster `-...`: reject any cluster containing `'c'` (`0x63`) such as `-c`, `-lc`, `-ic`, `-fc`
                        for k in 1..<argLen where ptr[argStart + k] == 0x63 {
                            return nil
                        }
                    }
                }
                if cursor < total { cursor += 1 }
                seen += 1
            }
            return seen == argc ? cursor : nil
        }

        // 128 KiB covers large IDE/Xcode/CI inherited environments in a single `sysctl` without `ENOMEM` fallback.
        let scratchCap = 131_072
        let fastCompare: Bool? = withUnsafeTemporaryAllocation(of: UInt8.self, capacity: scratchCap * 2) { scratch in
            guard let base = scratch.baseAddress else { return nil }
            let childBuf = base
            let parentBuf = base + scratchCap
            var mibChild: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
            var childLen = scratchCap
            guard sysctl(&mibChild, 3, childBuf, &childLen, nil, 0) == 0 else {
                return errno == ENOMEM ? nil : false
            }
            var mibParent: [Int32] = [CTL_KERN, KERN_PROCARGS2, ppid]
            var parentLen = scratchCap
            guard sysctl(&mibParent, 3, parentBuf, &parentLen, nil, 0) == 0 else {
                return errno == ENOMEM ? nil : false
            }
            guard let cEnd = rawInteractiveOrStreamArgvSliceLen(childBuf, total: childLen),
                  let pEnd = rawInteractiveOrStreamArgvSliceLen(parentBuf, total: parentLen) else {
                return false
            }
            return cEnd == pEnd && memcmp(childBuf, parentBuf, cEnd) == 0
        }
        if let fastCompare {
            return fastCompare
        }
        let childArgs = argumentsOnly(for: pid)
        guard ProcessInterceptor.hasInteractiveShellArguments(childArgs)
            || childArgs.dropFirst().allSatisfy({ $0 == "-s" || ($0.hasPrefix("-") && !$0.contains("c")) }) else {
            return false
        }
        return argumentsOnly(for: ppid) == childArgs
    }

    public static func argumentsOnly(for pid: Int32) -> [String] {
        guard let buffer = readProcArgs2Buffer(for: pid) else { return [] }
        return parseProcArgs2Buffer(buffer, includeEnvironment: false).args
    }

    /// Reads argv and environment variables of a same-UID process via `sysctl` `KERN_PROCARGS2`.
    /// Preserves empty `""` argument slots (`argc` exact count, CWE-20) and scans the entire environment vector up to
    /// `kern.argmax` so empty `argv` padding or large environments cannot hide `DYLD_*`, `ELECTRON_RUN_AS_NODE`, or hook variables.
    public static func argumentsAndEnvironment(for pid: Int32) -> (args: [String], env: [String]) {
        guard let buffer = readProcArgs2Buffer(for: pid) else { return ([], []) }
        return parseProcArgs2Buffer(buffer, includeEnvironment: true)
    }

    private static func readProcArgs2Buffer(for pid: Int32) -> [UInt8]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var queriedSize: Int = 0
        guard sysctl(&mib, 3, nil, &queriedSize, nil, 0) == 0,
              queriedSize > MemoryLayout<Int32>.size,
              queriedSize <= maxProcArgsBytes else {
            return nil
        }
        var size = min(queriedSize + 512, maxProcArgsBytes)
        let buffer = [UInt8](unsafeUninitializedCapacity: size) { buf, initializedCount in
            if sysctl(&mib, 3, buf.baseAddress, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size {
                initializedCount = size
            } else {
                initializedCount = 0
            }
        }
        return buffer.count > MemoryLayout<Int32>.size ? buffer : nil
    }

    static func parseProcArgs2Buffer(_ buffer: [UInt8], includeEnvironment: Bool) -> (args: [String], env: [String]) {
        let size = buffer.count
        guard size > MemoryLayout<Int32>.size else { return ([], []) }

        let argc: Int32 = buffer.withUnsafeBytes { raw in
            raw.load(as: Int32.self)
        }
        guard argc >= 0, argc <= 65_536 else { return ([], []) }

        let headerSize = MemoryLayout<Int32>.size
        var pathEnd = headerSize
        while pathEnd < size && buffer[pathEnd] != 0 {
            pathEnd += 1
        }
        guard pathEnd < size else { return ([], []) }

        // XNU `exec_save_path` (`bsd/kern/kern_exec.c`) pads `exec_path\0` with NUL bytes to pointer alignment (`PTRALIGN`).
        // Advance only across `exec_path\0`'s pointer-aligned padding (never coalescing adjacent NULs beyond `argv[0]`),
        // so empty `argv` elements (`""`, including `argv[0] == ""`) each consume exactly one NUL and cannot shift `envp` into `args`.
        let pathBytesWithNul = (pathEnd - headerSize) + 1
        let ptrMask = MemoryLayout<Int>.size - 1
        let alignedArgvStart = headerSize + ((pathBytesWithNul + ptrMask) & ~ptrMask)

        var firstNonZero = pathEnd + 1
        while firstNonZero < size && buffer[firstNonZero] == 0 {
            firstNonZero += 1
        }
        // Support unpadded synthetic unit-test buffers if a non-NUL byte appears before pointer alignment
        var cursor = min(alignedArgvStart, firstNonZero)

        var args: [String] = []
        args.reserveCapacity(min(Int(argc), 32))

        while cursor < size && args.count < Int(argc) {
            let start = cursor
            while cursor < size && buffer[cursor] != 0 {
                cursor += 1
            }
            if cursor == start {
                args.append("")
            } else {
                let argText = String(bytes: buffer[start..<cursor], encoding: .utf8)
                    ?? String(decoding: buffer[start..<cursor], as: UTF8.self)
                args.append(argText)
            }
            // Each `argv[i]` string is terminated by strictly one NUL byte
            if cursor < size {
                cursor += 1
            }
        }

        guard includeEnvironment else {
            return (args, [])
        }

        var env: [String] = []
        while cursor < size {
            if buffer[cursor] == 0 {
                cursor += 1
                continue
            }
            let start = cursor
            while cursor < size && buffer[cursor] != 0 {
                cursor += 1
            }
            if env.count < 256 || sliceMatchesSecurityRelevantEnv(buffer, start: start, end: cursor) {
                let envText = String(bytes: buffer[start..<cursor], encoding: .utf8)
                    ?? String(decoding: buffer[start..<cursor], as: UTF8.self)
                env.append(envText)
            }
            if cursor < size {
                cursor += 1
            }
        }
        return (args, env)
    }

    @inline(__always)
    private static func sliceMatchesSecurityRelevantEnv(_ buffer: [UInt8], start: Int, end: Int) -> Bool {
        let len = end - start
        guard len >= 8 else { return false }
        for pref in securityRelevantEnvBytePrefixes where len >= pref.count {
            var matched = true
            for idx in 0..<pref.count where buffer[start + idx] != pref[idx] {
                matched = false
                break
            }
            if matched {
                return true
            }
        }
        return false
    }

    private static func buildAncestry(startingFromPPID startPPID: Int32) -> [AncestorProcess] {
        var chain: [AncestorProcess] = []
        var current = startPPID
        var visited = Set<Int32>()
        while current > 1 && chain.count < 12 && !visited.contains(current) {
            visited.insert(current)
            var bsd = proc_bsdinfo()
            let sz = proc_pidinfo(current, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
            guard sz == Int32(MemoryLayout<proc_bsdinfo>.size) else { break }
            let path = executablePath(for: current) ?? commName(from: bsd)
            let lastComp = fastLastPathComponent(path)
            let name = (lastComp.isEmpty || lastComp == "/")
                ? commName(from: bsd)
                : lastComp
            var resolvedScript: String? = nil
            var interactiveShell: Bool? = nil
            let lowerName = name.lowercased()
            if ["bash", "sh", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "pwsh"].contains(lowerName) {
                let ancArgs = argumentsOnly(for: current)
                // Unknown shell paths or non-TTY piped shells must not turn into an interactive session coordinator.
                interactiveShell = ProcessInterceptor.isInteractiveShellSession(
                    pid: current,
                    executablePath: path,
                    arguments: ancArgs
                )
                if !ancArgs.contains("-c"),
                   let firstScript = ancArgs.dropFirst().first(where: { !$0.hasPrefix("-") && $0.hasPrefix("/") }) {
                    resolvedScript = firstScript
                }
            } else if ProcessInfoRecord.isScriptRunner(executablePath: path, processName: name) {
                let ancArgs = argumentsOnly(for: current)
                resolvedScript = extractInterpreterEntrypoint(from: ancArgs)
            } else if ["npx", "pnpx", "bunx", "uvx", "uv"].contains(lowerName) {
                let ancArgs = argumentsOnly(for: current)
                resolvedScript = extractPackageRunnerTarget(executableName: lowerName, arguments: ancArgs)
            }
            let bundleID = CodeSignatureInspector.shared.cachedOrBundlePlistIdentifier(forExecutablePath: path)
            let start = bsd.pbi_start_tvsec * 1_000_000 + bsd.pbi_start_tvusec
            chain.insert(AncestorProcess(pid: current, name: name, executablePath: path, scriptPath: resolvedScript,
                                         startTimeMicroseconds: start > 0 ? start : nil,
                                         isInteractiveShell: interactiveShell,
                                         bundleID: bundleID), at: 0)
            current = Int32(bsd.pbi_ppid)
        }
        return chain
    }

    /// Extracts `<pkg>` (returned as `"pkg:<package>"`) from dynamic package-runner CLIs (`npx -y <pkg>`, `bunx <pkg>`,
    /// `uvx <pkg>`, `uv tool run <pkg>`, `pnpm dlx <pkg>`) so MCP servers and CLI agents keep their true package identity.
    public static func extractPackageRunnerTarget(executableName: String, arguments: [String]) -> String? {
        guard arguments.count >= 2 else { return nil }
        let lowerExec = executableName.lowercased()
        var startIdx = 1

        if lowerExec == "uv" {
            // `uv tool run [flags] <pkg>` or `uvx [flags] <pkg>`
            guard arguments.count >= 4, arguments[1] == "tool", arguments[2] == "run" else { return nil }
            startIdx = 3
        } else if lowerExec == "pnpm" || lowerExec == "yarn" {
            guard arguments.count >= 3, arguments[1] == "dlx" else { return nil }
            startIdx = 2
        } else if lowerExec == "bun" {
            guard arguments.count >= 3, arguments[1] == "x" else { return nil }
            startIdx = 2
        }

        let valueFlags: Set<String> = [
            "-p", "--package", "-c", "--call", "--from", "--python", "--with", "--index-url", "--extra-index-url"
        ]
        var explicitPackageFlagValue: String?
        var idx = startIdx
        while idx < arguments.count {
            let tok = arguments[idx]
            if tok == "--" {
                idx += 1
                break
            }
            if tok == "-c" || tok == "--call" || tok.hasPrefix("--call=") {
                return nil
            }
            if valueFlags.contains(tok) {
                if (tok == "-p" || tok == "--package" || tok == "--from"), idx + 1 < arguments.count {
                    let val = arguments[idx + 1]
                    if !val.isEmpty, !val.hasPrefix("-") {
                        explicitPackageFlagValue = val
                    }
                }
                idx += 2
                continue
            }
            if tok.hasPrefix("--package=") || tok.hasPrefix("--from=") {
                let eq = tok.firstIndex(of: "=")!
                let val = String(tok[tok.index(after: eq)...])
                if !val.isEmpty {
                    explicitPackageFlagValue = val
                }
                idx += 1
                continue
            }
            if tok.hasPrefix("-") {
                idx += 1
                continue
            }
            return normalizePackageRunnerSpec(tok)
        }
        if idx < arguments.count {
            return normalizePackageRunnerSpec(arguments[idx])
        }
        if let pkg = explicitPackageFlagValue {
            return normalizePackageRunnerSpec(pkg)
        }
        return nil
    }

    private static func normalizePackageRunnerSpec(_ rawSpec: String) -> String? {
        let trimmed = rawSpec.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("-"), !trimmed.contains(" "), !trimmed.contains("\n") else {
            return nil
        }
        // Strip trailing `@<version>` while preserving scoped `@org/pkg` leading `@`
        let withoutVersion: String = {
            if trimmed.hasPrefix("@"), let slashIdx = trimmed.firstIndex(of: "/") {
                let afterSlash = trimmed[trimmed.index(after: slashIdx)...]
                if let verAt = afterSlash.firstIndex(of: "@") {
                    return String(trimmed[..<verAt])
                }
                return trimmed
            }
            if !trimmed.hasPrefix("@"), let verAt = trimmed.firstIndex(of: "@") {
                return String(trimmed[..<verAt])
            }
            return trimmed
        }()
        return withoutVersion.isEmpty ? nil : "pkg:\(withoutVersion)"
    }

    /// Extracts a non-inline script path or `-m <module>` entrypoint for interpreter ancestors (`node`, `python3`, `bun`, `deno`, `ruby`)
    /// so agent/MCP entrypoints (`@anthropic-ai/claude-code`, `@modelcontextprotocol/server-*`, `python3 -m aider`) can be attributed
    /// without storing inline `-e` / `-c` evaluation payloads.
    public static func extractInterpreterEntrypoint(from arguments: [String]) -> String? {
        guard arguments.count >= 2 else { return nil }
        let execBase = fastLastPathComponent(arguments[0]).lowercased()
        if execBase == "bun" && arguments.count >= 3 && arguments[1] == "x" {
            return extractPackageRunnerTarget(executableName: "bun", arguments: arguments)
        }
        let inlineEvalFlags: Set<String> = ["-c", "-e", "--eval", "-p", "--print"]

        let optionsTakingValue: Set<String> = [
            "-r", "--require", "--import", "--loader", "--experimental-loader",
            "-C", "--conditions", "--input-type", "--config", "-W", "-X", "-I",
            "--env-file", "--env-file-if-exists"
        ]
        var idx = 1
        while idx < arguments.count {
            let arg = arguments[idx]
            if execBase == "php" && (arg == "-r" || arg.hasPrefix("-r")) {
                return nil
            }
            if inlineEvalFlags.contains(arg) || arg.hasPrefix("--eval=") || arg.hasPrefix("--print=")
                || arg.hasPrefix("-c") || arg.hasPrefix("-e") || arg.hasPrefix("-p") {
                return nil
            }
            if arg == "--" {
                idx += 1
                break
            }
            if arg == "-m", idx + 1 < arguments.count {
                let mod = arguments[idx + 1]
                guard !mod.isEmpty, !mod.hasPrefix("-"), !mod.contains(" "), !mod.contains("\n") else {
                    return nil
                }
                return "module:\(mod)"
            }
            if optionsTakingValue.contains(arg) {
                idx += 2
                continue
            }
            if arg.hasPrefix("-") {
                idx += 1
                continue
            }
            guard !arg.isEmpty, !arg.contains("\n") else { return nil }
            if arg.hasPrefix("/") || arg.hasPrefix("~/") || (!arg.contains(" ") && (
                arg.contains("/")
                || arg.hasSuffix(".js")
                || arg.hasSuffix(".mjs")
                || arg.hasSuffix(".cjs")
                || arg.hasSuffix(".ts")
                || arg.hasSuffix(".py")
                || arg.hasSuffix(".rb")
                || arg.hasSuffix(".sh")
                || arg.hasSuffix(".bash")
                || arg.hasSuffix(".zsh")
                || arg.hasSuffix(".pl")
                || arg.hasSuffix(".php")
                || arg.hasSuffix(".phar")
                || arg.hasSuffix(".lua")
            )) {
                let scriptBase = fastLastPathComponent(arg).lowercased()
                if ["npx", "npx-cli.js", "pnpx", "bunx", "uvx"].contains(scriptBase) {
                    let subArgs = Array(arguments[idx...])
                    return extractPackageRunnerTarget(executableName: "npx", arguments: subArgs)
                }
                if (scriptBase == "pnpm" || scriptBase == "pnpm.cjs" || scriptBase == "yarn" || scriptBase == "yarn.js"),
                   idx + 1 < arguments.count, arguments[idx + 1] == "dlx" {
                    let subArgs = Array(arguments[idx...])
                    return extractPackageRunnerTarget(executableName: "pnpm", arguments: subArgs)
                }
                return arg
            }
            return nil
        }
        if idx < arguments.count {
            let candidate = arguments[idx]
            if candidate.hasPrefix("/") || candidate.hasPrefix("~/") {
                return candidate
            }
        }
        return nil
    }

    private static func detectSupplyChain(
        actorName: String,
        actorArgs: [String],
        ancestry: [AncestorProcess]
    ) -> String? {
        if packageManagers.contains(actorName.lowercased()) {
            return actorName
        }
        for anc in ancestry {
            let lower = anc.name.lowercased()
            if packageManagers.contains(lower) {
                return anc.name
            }
        }
        for arg in actorArgs {
            if arg.contains("node_modules/.bin") || arg.contains("postinstall") || arg.contains("site-packages") {
                return "package-script"
            }
        }
        return nil
    }

    private static func commName(from bsd: proc_bsdinfo) -> String {
        var copy = bsd.pbi_comm
        return withUnsafePointer(to: &copy) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN)) { cStr in
                String(cString: cStr)
            }
        }
    }
}
