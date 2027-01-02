import CoreGraphics
import Darwin
import Foundation

public enum InterceptOutcome: Equatable, Sendable {
    case held
    case stopped
    case resumed
    case processAlreadyExited
    case targetProcessRecycled
    case protectedSystemProcess
    case activeInputEventTap
    case permissionDenied(Int32)
}

/// Real macOS POSIX process interceptor that freezes (`SIGSTOP`), resumes (`SIGCONT`),
/// or terminates (`SIGKILL`) unauthorized processes touching protected vaults.
public final class ProcessInterceptor: @unchecked Sendable {
    public static let shared = ProcessInterceptor()
    public typealias ActiveInputTapChecker = @Sendable (Int32) -> Bool

    private struct HeldProcessIdentity: Equatable {
        let startSec: UInt64
        let startUsec: UInt64
        let executablePath: String
        var evidence: HoldEvidence?
        let recordedAt = DispatchTime.now()

        var startTimeMicroseconds: UInt64 {
            startSec &* 1_000_000 &+ startUsec
        }
    }

    private let lock = NSLock()
    private var heldProcesses: [Int32: HeldProcessIdentity] = [:]
    private let activeInputTapChecker: ActiveInputTapChecker

    /// Critical system processes that must never be signaled when running from verified macOS system locations.
    private static let protectedSystemNames: Set<String> = [
        "launchd", "WindowServer", "Finder", "Dock", "loginwindow", "SystemUIServer",
        "kernel_task", "secd", "securityd", "authd", "trustd", "ThieftBlock", "thieftblock-guardd",
        "AuthenticationServicesAgent", "PasswordBreachAgent", "SafariBookmarksSyncAgent",
        "SafariLaunchAgent", "SafariHistoryServiceAgent", "SafariNotificationAgent",
        "Passwords", "Keychain Access", "cookied", "nsurlsessiond", "cloudd",
        "accountsd", "akd", "LocalAuthenticationRemoteService",
        "networkserviceproxy", "identityservicesd", "apsd", "rapportd", "sharingd",
        "bird", "passd", "CommCenter", "airportd", "symptomsd",
        "imagent", "IMDPersistenceAgent", "IMTransferAgent", "suggestd", "sociallayerd", "Notes",
        "Mail", "maild", "EmailDaemon", "MailServiceAgent", "icloudmailagent", "recentsd",
        "messagesescrowd", "AppleIDSettings", "cfprefsd", "ssh-agent",
        "mdworker_shared", "mdworker", "mds", "mds_stores", "corespotlightd",
        "backupd", "backupd-helper", "syspolicyd"
    ]

    private static let protectedSystemPathPrefixes: [String] = [
        "/System/Library/",
        "/System/Applications/",
        "/System/Volumes/Preboot/Cryptexes/",
        "/System/Cryptexes/",
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/libexec/",
        "/bin/",
        "/sbin/"
    ]

    private static let rootManagedGPGAgentPath = "/usr/local/MacGPG2/bin/gpg-agent"

    private static let loginShellPaths: Set<String> = {
        var paths: Set<String> = [
            "/bin/zsh", "/bin/bash", "/bin/sh", "/bin/ksh", "/bin/tcsh", "/bin/csh", "/bin/dash",
            "/opt/homebrew/bin/zsh", "/opt/homebrew/bin/bash", "/opt/homebrew/bin/fish",
            "/opt/homebrew/bin/ksh", "/opt/homebrew/bin/mksh", "/opt/homebrew/bin/tcsh", "/opt/homebrew/bin/dash",
            "/usr/local/bin/zsh", "/usr/local/bin/bash", "/usr/local/bin/fish",
            "/usr/local/bin/ksh", "/usr/local/bin/mksh", "/usr/local/bin/tcsh", "/usr/local/bin/dash"
        ]
        let allowedShellNames: Set<String> = [
            "zsh", "bash", "fish", "sh", "ksh", "rksh", "mksh", "oksh", "tcsh", "csh", "dash"
        ]
        if let configured = try? String(contentsOfFile: "/etc/shells", encoding: .utf8) {
            for rawLine in configured.split(whereSeparator: \.isNewline) {
                let line = rawLine.trimmingCharacters(in: .whitespaces)
                guard line.hasPrefix("/") else { continue }
                let base = ProcessInspector.fastLastPathComponent(line)
                guard allowedShellNames.contains(base) else { continue }
                paths.insert(line)
                paths.insert(URL(fileURLWithPath: line).resolvingSymlinksInPath().path)
            }
        }
        return paths
    }()

    public init(
        activeInputTapChecker: @escaping ActiveInputTapChecker = { ProcessInterceptor.holdsActiveSystemInputEventTap(pid: $0) }
    ) {
        self.activeInputTapChecker = activeInputTapChecker
    }

    private static let tapCacheLock = NSLock()
    private static var cachedActiveTapPIDs: Set<Int32> = []
    private static var cachedTapSnapshotUptime: TimeInterval = -1000

    /// Queries WindowServer via `CGGetEventTapList` (cached for 200 ms) to detect whether `pid` owns an enabled,
    /// synchronous filtering (`kCGEventTapOptionDefault`) `CGEventTap` intercepting global or ThieftBlock HID/session input.
    /// Checked immediately *after* `SIGSTOP` so sub-millisecond `NOTE_EXEC` pre-freeze keeps zero WindowServer IPC
    /// before `kill(pid, SIGSTOP)`, while any active input tap holder is resumed via `SIGCONT` within `< 0.5 ms`.
    public static func holdsActiveSystemInputEventTap(pid: Int32) -> Bool {
        guard pid > 1 else { return false }
        let now = ProcessInfo.processInfo.systemUptime
        tapCacheLock.lock()
        if (now - cachedTapSnapshotUptime) <= 0.20 {
            let hit = cachedActiveTapPIDs.contains(pid)
            tapCacheLock.unlock()
            return hit
        }
        tapCacheLock.unlock()

        var activePIDs = Set<Int32>()
        var tapCount: UInt32 = 0
        if CGGetEventTapList(0, nil, &tapCount) == .success, tapCount > 0 {
            let capacity = min(Int(tapCount) + 8, 512)
            let buffer = UnsafeMutablePointer<CGEventTapInformation>.allocate(capacity: capacity)
            defer { buffer.deallocate() }
            var actualCount: UInt32 = 0
            if CGGetEventTapList(UInt32(capacity), buffer, &actualCount) == .success {
                let selfPID = getpid()
                for idx in 0..<min(Int(actualCount), capacity) {
                    let tap = buffer[idx]
                    if tap.tappingProcess > 1,
                       tap.enabled,
                       tap.options == .defaultTap,
                       (tap.processBeingTapped == 0 || tap.processBeingTapped == selfPID) {
                        activePIDs.insert(tap.tappingProcess)
                    }
                }
            }
        }

        tapCacheLock.lock()
        cachedActiveTapPIDs = activePIDs
        cachedTapSnapshotUptime = now
        tapCacheLock.unlock()
        return activePIDs.contains(pid)
    }

    /// Verifies that `execPath` is BOTH a protected system daemon name AND resides on a genuine macOS system path
    /// (never trusting a basename in writable locations like `/tmp/Finder`, `/Users/Shared/secd`, `/opt/homebrew/bin/gpg-agent`,
    /// or `/System/Volumes/Data/...`).
    public static func isProtectedSystemExecutable(_ execPath: String) -> Bool {
        isProtectedSystemExecutable(execPath, rootOwnershipVerifier: PolicyEngine.isRootProtectedExecutablePath)
    }

    static func isProtectedSystemExecutable(
        _ execPath: String,
        rootOwnershipVerifier: (String) -> Bool
    ) -> Bool {
        guard !execPath.isEmpty, !execPath.hasPrefix("/System/Volumes/Data/") else {
            return false
        }
        if execPath == rootManagedGPGAgentPath || execPath == SelfGuardProtocol.installedDaemonBinaryPath {
            return rootOwnershipVerifier(execPath)
        }
        let name = ProcessInspector.fastLastPathComponent(execPath)
        guard protectedSystemNames.contains(name) else {
            return false
        }
        return protectedSystemPathPrefixes.contains(where: { execPath.hasPrefix($0) })
    }

    public func isSafeToSignal(
        pid: Int32,
        processName: String = "",
        executablePath: String? = nil
    ) -> Bool {
        guard pid > 1, pid != getpid() else { return false }
        let resolvedPath: String? = {
            if let explicit = executablePath, !explicit.isEmpty {
                return explicit
            }
            return ProcessInspector.executablePath(for: pid)
        }()
        if let path = resolvedPath, !path.isEmpty {
            return !Self.isProtectedSystemExecutable(path)
        }
        if Self.protectedSystemNames.contains(processName) {
            return false
        }
        return true
    }

    public static func isKnownLoginShellPath(_ executablePath: String) -> Bool {
        loginShellPaths.contains(executablePath)
    }

    /// Returns `true` ONLY when `actor` is a genuine interactive user shell attached to a live controlling TTY
    /// (e.g. `-zsh` on `/dev/ttys001`), never a masquerading binary (`/tmp/zsh`), `-c`/`-lc` one-liner,
    /// `-s` stdin batch runner (`/bin/bash -s`), piped/redirected stdin harvester, or script file (`bash steal.sh`).
    public static func isInteractiveShellSession(_ actor: ProcessInfoRecord) -> Bool {
        isInteractiveShellSession(pid: actor.pid, executablePath: actor.executablePath, arguments: actor.arguments)
    }

    public static func isInteractiveShellSession(
        pid: Int32,
        executablePath: String,
        arguments: [String]
    ) -> Bool {
        loginShellPaths.contains(executablePath)
            && hasInteractiveShellArguments(arguments)
            && hasInteractiveTerminal(pid: pid)
    }

    // A PTY proves interactivity for attribution, not who controls the session.
    // Only the immediate host may grant the exemption, with one Apple login relay.
    static func hasTrustedTerminalHost(pid: Int32) -> Bool {
        var shell = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard pid > 1, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &shell, size) == size,
              shell.pbi_ppid > 1 else { return false }
        let trusted = isTrustedTerminalHost(parentPID: Int32(shell.pbi_ppid)) {
            ProcessInspector.shared.inspectProcess(pid: $0)
        }
        var current = proc_bsdinfo()
        return trusted && proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &current, size) == size
            && current.pbi_ppid == shell.pbi_ppid
            && current.pbi_start_tvsec == shell.pbi_start_tvsec
            && current.pbi_start_tvusec == shell.pbi_start_tvusec
    }

    static func isTrustedTerminalHost(
        parentPID: Int32, inspect: (Int32) -> ProcessInfoRecord?
    ) -> Bool {
        func verified(_ pid: Int32) -> ProcessInfoRecord? {
            guard pid > 1, let process = inspect(pid), process.pid == pid,
                  process.codeSignature.isSigned, process.codeSignature.isValid,
                  !process.codeSignature.isAdHoc, !process.hasInjectionOrDebugAbuse,
                  process.supplyChainManager == nil else { return nil }
            return process
        }
        guard var host = verified(parentPID) else { return false }
        if host.executablePath == "/usr/bin/login" {
            guard host.codeSignature.isApplePlatformBinary,
                  let launcher = verified(host.ppid) else { return false }
            host = launcher
        }
        let signature = host.codeSignature
        let path = host.executablePath

        // 1. Sealed Apple Terminal & root-owned OpenSSH session daemons
        switch path {
        case "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal":
            return signature.isApplePlatformBinary && signature.bundleID == "com.apple.Terminal"
        case "/usr/sbin/sshd", "/usr/libexec/sshd-session":
            return signature.isApplePlatformBinary && host.uid == 0
        default:
            break
        }

        // Parse `/Applications/<App>.app/Contents/<tail>` or `/Users/<user>/Applications/<App>.app/Contents/<tail>`
        guard let parsedApp = parseInstalledAppExecutablePath(path) else {
            return false
        }
        let appFolder = parsedApp.appFolder
        let innerPath = parsedApp.contentsRelativePath
        let bundleRoot = parsedApp.bundleRoot

        // 2. Standalone verified macOS terminal emulators
        if appFolder == "iTerm.app",
           ["MacOS/iTerm2", "MacOS/iTermServer", "MacOS/ShellLauncher"].contains(innerPath) {
            return signature.teamID == "H7V7XYVQ7D"
                && (signature.bundleID == "com.googlecode.iterm2"
                    || signature.bundleID?.hasPrefix("com.googlecode.iterm2.") == true
                    || signature.bundleID == "iTermServer"
                    || signature.bundleID == "ShellLauncher")
        }
        if (appFolder == "Warp.app" || appFolder == "WarpPreview.app"),
           ["MacOS/stable", "MacOS/preview", "MacOS/warp"].contains(innerPath) {
            return signature.teamID == "2BBY89MBSN"
                && signature.bundleID?.hasPrefix("dev.warp.Warp") == true
        }
        if appFolder == "Ghostty.app", innerPath == "MacOS/ghostty" {
            return signature.teamID == "24VZTF6M5V" && signature.bundleID == "com.mitchellh.ghostty"
        }
        if appFolder.caseInsensitiveCompare("kitty.app") == .orderedSame, innerPath == "MacOS/kitty" {
            return signature.teamID == "NTY7FVCEKP" && signature.bundleID == "net.kovidgoyal.kitty"
        }
        if appFolder == "WezTerm.app",
           (innerPath == "MacOS/wezterm-gui" || innerPath == "MacOS/wezterm") {
            return signature.teamID == "P4A6FU9KZ3" && signature.bundleID == "com.github.wez.wezterm"
        }

        // 3. Verified native IDEs spawning integrated PTY shells directly
        if (appFolder == "Zed.app" || appFolder == "Zed Preview.app"), innerPath == "MacOS/zed" {
            return signature.teamID == "MQ55VZLNZQ"
                && (signature.bundleID == "dev.zed.Zed" || signature.bundleID == "dev.zed.Zed-Preview")
        }
        if appFolder.hasPrefix("Xcode") && appFolder.hasSuffix(".app"),
           bundleRoot.hasPrefix("/Applications/"),
           innerPath == "MacOS/Xcode" {
            return (signature.isApplePlatformBinary || signature.teamID == "59GAB85EFG")
                && signature.bundleID == "com.apple.dt.Xcode"
        }
        if innerPath.hasPrefix("MacOS/"),
           !innerPath.dropFirst("MacOS/".count).contains("/"),
           signature.teamID == "2ZEFAR8TH3",
           signature.bundleID?.hasPrefix("com.jetbrains.") == true {
            return true
        }
        if appFolder == "Antigravity.app" {
            if innerPath == "MacOS/Antigravity" {
                return signature.teamID == "EQHXZ8M8AV" && signature.bundleID == "com.google.antigravity"
            }
            if innerPath == "Resources/bin/language_server" {
                guard signature.teamID == "EQHXZ8M8AV", let editor = verified(host.ppid) else { return false }
                return editor.executablePath == "\(bundleRoot)/Contents/MacOS/Antigravity"
                    && editor.codeSignature.teamID == "EQHXZ8M8AV"
                    && editor.codeSignature.bundleID == "com.google.antigravity"
            }
        }
        if appFolder == "Cursor.app", innerPath == "MacOS/Cursor" {
            return signature.teamID == "VDXQ22DGB9" && signature.bundleID == "com.todesktop.230313mzl4w4u92"
        }
        if appFolder == "Windsurf.app",
           (innerPath == "MacOS/Electron" || innerPath == "MacOS/Windsurf") {
            return signature.teamID == "83Z2LHX6XW" && signature.bundleID?.hasPrefix("com.exafunction.windsurf") == true
        }

        // 4. Electron IDE PTY helpers (excluding `Helper (Plugin).app` extension hosts & standalone invocations)
        if (appFolder == "Visual Studio Code.app" || appFolder == "Visual Studio Code - Insiders.app"),
           (innerPath == "Frameworks/Code Helper.app/Contents/MacOS/Code Helper"
            || innerPath == "Frameworks/Code - Insiders Helper.app/Contents/MacOS/Code - Insiders Helper") {
            guard signature.teamID == "UBF8T346G9",
                  (signature.bundleID == "com.microsoft.VSCode.helper"
                   || signature.bundleID == "com.microsoft.VSCodeInsiders.helper"),
                  let editor = verified(host.ppid) else { return false }
            let validMainPaths: Set<String> = [
                "\(bundleRoot)/Contents/MacOS/Code",
                "\(bundleRoot)/Contents/MacOS/Code - Insiders",
                "\(bundleRoot)/Contents/MacOS/Electron"
            ]
            return validMainPaths.contains(editor.executablePath)
                && editor.codeSignature.teamID == "UBF8T346G9"
                && (editor.codeSignature.bundleID == "com.microsoft.VSCode"
                    || editor.codeSignature.bundleID == "com.microsoft.VSCodeInsiders")
        }
        if appFolder == "Antigravity IDE.app",
           innerPath == "Frameworks/Antigravity IDE Helper.app/Contents/MacOS/Antigravity IDE Helper" {
            guard signature.teamID == "EQHXZ8M8AV",
                  signature.bundleID == "com.google.antigravity-ide.helper",
                  let editor = verified(host.ppid) else { return false }
            let validMainPaths: Set<String> = [
                "\(bundleRoot)/Contents/MacOS/Electron",
                "\(bundleRoot)/Contents/MacOS/Antigravity IDE"
            ]
            return validMainPaths.contains(editor.executablePath)
                && editor.codeSignature.teamID == "EQHXZ8M8AV"
                && editor.codeSignature.bundleID == "com.google.antigravity-ide"
        }
        if appFolder == "Cursor.app",
           innerPath == "Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper" {
            guard signature.teamID == "VDXQ22DGB9",
                  signature.bundleID?.hasPrefix("com.todesktop.230313mzl4w4u92") == true,
                  let editor = verified(host.ppid) else { return false }
            return editor.executablePath == "\(bundleRoot)/Contents/MacOS/Cursor"
                && editor.codeSignature.teamID == "VDXQ22DGB9"
                && editor.codeSignature.bundleID == "com.todesktop.230313mzl4w4u92"
        }
        if appFolder == "Windsurf.app",
           innerPath == "Frameworks/Windsurf Helper.app/Contents/MacOS/Windsurf Helper" {
            guard signature.teamID == "83Z2LHX6XW",
                  signature.bundleID?.hasPrefix("com.exafunction.windsurf") == true,
                  let editor = verified(host.ppid) else { return false }
            let validMainPaths: Set<String> = [
                "\(bundleRoot)/Contents/MacOS/Electron",
                "\(bundleRoot)/Contents/MacOS/Windsurf"
            ]
            return validMainPaths.contains(editor.executablePath)
                && editor.codeSignature.teamID == "83Z2LHX6XW"
                && editor.codeSignature.bundleID?.hasPrefix("com.exafunction.windsurf") == true
        }

        return false
    }

    private static func parseInstalledAppExecutablePath(
        _ path: String
    ) -> (bundleRoot: String, appFolder: String, contentsRelativePath: String)? {
        guard !path.contains("/../"), !path.hasSuffix("/..") else { return nil }
        let appsDirEnd: String.Index
        if path.hasPrefix("/Applications/") {
            appsDirEnd = path.index(path.startIndex, offsetBy: "/Applications/".count)
        } else if path.hasPrefix("/Users/") {
            let afterUsers = path.dropFirst("/Users/".count)
            guard let userSlash = afterUsers.firstIndex(of: "/") else { return nil }
            let userName = afterUsers[..<userSlash]
            guard !userName.isEmpty, userName != "Shared" else { return nil }
            let tail = afterUsers[userSlash...]
            let expected = "/Applications/"
            guard tail.hasPrefix(expected) else { return nil }
            appsDirEnd = path.index(userSlash, offsetBy: expected.count)
        } else {
            return nil
        }

        let afterApps = path[appsDirEnd...]
        guard let contentsRange = afterApps.range(of: "/Contents/") else { return nil }
        let appFolder = String(afterApps[..<contentsRange.lowerBound])
        guard appFolder.hasSuffix(".app"), !appFolder.contains("/") else { return nil }
        let bundleRoot = String(path[..<contentsRange.lowerBound])
        let innerPath = String(afterApps[contentsRange.upperBound...])
        guard !innerPath.isEmpty else { return nil }
        return (bundleRoot, appFolder, innerPath)
    }

    private static func isTrustedMultiplexerExecutablePath(_ execPath: String) -> String? {
        if execPath == "/usr/bin/screen" || execPath == "/opt/local/bin/screen"
            || execPath == "/opt/homebrew/bin/screen" || execPath == "/usr/local/bin/screen"
            || (execPath.hasPrefix("/opt/homebrew/Cellar/screen/") && execPath.hasSuffix("/bin/screen"))
            || (execPath.hasPrefix("/usr/local/Cellar/screen/") && execPath.hasSuffix("/bin/screen")) {
            return "screen"
        }
        if execPath == "/opt/local/bin/tmux"
            || execPath == "/opt/homebrew/bin/tmux" || execPath == "/usr/local/bin/tmux"
            || (execPath.hasPrefix("/opt/homebrew/Cellar/tmux/") && execPath.hasSuffix("/bin/tmux"))
            || (execPath.hasPrefix("/usr/local/Cellar/tmux/") && execPath.hasSuffix("/bin/tmux")) {
            return "tmux"
        }
        return nil
    }

    /// Recognizes `/Applications/Alacritty.app` strictly for interactive `shell.history` access (never `SIGSTOP` immunity,
    /// `CWE-290` / `CWE-345`), since upstream Alacritty does not distribute under a pinned Apple Developer Team ID.
    static func isHistoryOnlyInstalledTerminalHost(
        parentPID: Int32,
        inspect: (Int32) -> ProcessInfoRecord?
    ) -> Bool {
        guard parentPID > 1,
              let host = inspect(parentPID),
              host.pid == parentPID,
              host.executablePath == "/Applications/Alacritty.app/Contents/MacOS/alacritty",
              host.codeSignature.isSigned,
              host.codeSignature.isValid,
              host.codeSignature.bundleID == "org.alacritty",
              !host.hasInjectionOrDebugAbuse,
              host.supplyChainManager == nil else {
            return false
        }
        return true
    }

    /// Authorizes interactive `shell.history` access (never `SIGSTOP` immunity, `CWE-863`) when a shell runs either directly
    /// under a verified terminal host OR inside a `tmux`/`screen` pane while the user has an active TTY-attached `tmux`/`screen`
    /// client running inside a verified terminal host.
    static func hasTrustedTerminalOrAttachedMultiplexerHost(
        pid: Int32,
        listPIDs: () -> [Int32] = { ProcessInspector.listUserPIDs() },
        hasTTY: (Int32) -> Bool = hasInteractiveTerminal(pid:),
        inspect: (Int32) -> ProcessInfoRecord? = { ProcessInspector.shared.inspectProcess(pid: $0) }
    ) -> Bool {
        var shell = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard pid > 1, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &shell, size) == size,
              shell.pbi_ppid > 1 else { return false }
        let parentPID = Int32(shell.pbi_ppid)
        if isTrustedTerminalHost(parentPID: parentPID, inspect: inspect)
            || isHistoryOnlyInstalledTerminalHost(parentPID: parentPID, inspect: inspect) {
            var current = proc_bsdinfo()
            return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &current, size) == size
                && current.pbi_ppid == shell.pbi_ppid
                && current.pbi_start_tvsec == shell.pbi_start_tvsec
                && current.pbi_start_tvusec == shell.pbi_start_tvusec
        }
        return isVerifiedAttachedMultiplexerServer(
            serverPID: parentPID,
            listPIDs: listPIDs,
            hasTTY: hasTTY,
            inspect: inspect
        )
    }

    private static func extractMultiplexerSocketTag(kind: String, arguments: [String]) -> String {
        guard arguments.count > 1 else { return "default" }
        var idx = 1
        while idx < arguments.count {
            let arg = arguments[idx]
            if arg == "--" || !arg.hasPrefix("-") {
                break
            }
            if kind == "tmux" {
                if arg == "-S", (idx + 1) < arguments.count {
                    return "path:" + PolicyEngine.normalizePath(arguments[idx + 1], homeDirectory: "")
                }
                if arg.hasPrefix("-S"), arg.count > 2 {
                    return "path:" + PolicyEngine.normalizePath(String(arg.dropFirst(2)), homeDirectory: "")
                }
                if arg == "-L", (idx + 1) < arguments.count {
                    return "label:" + arguments[idx + 1]
                }
                if arg.hasPrefix("-L"), arg.count > 2 {
                    return "label:" + String(arg.dropFirst(2))
                }
                if ["-f", "-c", "-t", "-F"].contains(arg) {
                    idx += 2
                    continue
                }
            } else if kind == "screen" {
                if arg == "-S", (idx + 1) < arguments.count {
                    return "session:" + arguments[idx + 1]
                }
                if arg.hasPrefix("-S"), arg.count > 2 {
                    return "session:" + String(arg.dropFirst(2))
                }
            }
            idx += 1
        }
        return "default"
    }

    private static func liveUnixDomainSocketPaths(for pid: Int32) -> Set<String> {
        guard pid > 1 else { return [] }
        let byteSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard byteSize > 0 else { return [] }
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: max(Int(byteSize) / MemoryLayout<proc_fdinfo>.size, 8))
        let actualBytes = fds.withUnsafeMutableBytes { rawBuf in
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, rawBuf.baseAddress, Int32(rawBuf.count))
        }
        guard actualBytes > 0 else { return [] }
        let fdCount = Int(actualBytes) / MemoryLayout<proc_fdinfo>.size
        let sockInfoSize = Int32(MemoryLayout<socket_fdinfo>.size)
        var paths = Set<String>()

        for idx in 0..<min(fdCount, 128) where fds[idx].proc_fdtype == 2 {
            var sockInfo = socket_fdinfo()
            let sz = proc_pidfdinfo(pid, fds[idx].proc_fd, PROC_PIDFDSOCKETINFO, &sockInfo, sockInfoSize)
            guard sz == sockInfoSize, sockInfo.psi.soi_kind == 3 else { continue }
            let bound = withUnsafePointer(to: &sockInfo.psi.soi_proto.pri_un.unsi_addr.ua_sun.sun_path) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: 104) { String(cString: $0) }
            }
            let connected = withUnsafePointer(to: &sockInfo.psi.soi_proto.pri_un.unsi_caddr.ua_sun.sun_path) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: 104) { String(cString: $0) }
            }
            for raw in [bound, connected] where !raw.isEmpty {
                let norm = PolicyEngine.normalizePath(raw, homeDirectory: "")
                if !norm.isEmpty { paths.insert(norm) }
            }
        }
        return paths
    }

    private static func multiplexersShareSessionSocket(
        kind: String,
        server: ProcessInfoRecord,
        client: ProcessInfoRecord
    ) -> Bool {
        let serverSockets = liveUnixDomainSocketPaths(for: server.pid)
        let clientSockets = liveUnixDomainSocketPaths(for: client.pid)
        if !serverSockets.isEmpty && !clientSockets.isEmpty {
            return !serverSockets.isDisjoint(with: clientSockets)
        }
        return extractMultiplexerSocketTag(kind: kind, arguments: server.arguments)
            == extractMultiplexerSocketTag(kind: kind, arguments: client.arguments)
    }

    static func isVerifiedAttachedMultiplexerServer(
        serverPID: Int32,
        listPIDs: () -> [Int32] = { ProcessInspector.listUserPIDs() },
        hasTTY: (Int32) -> Bool = hasInteractiveTerminal(pid:),
        inspect: (Int32) -> ProcessInfoRecord?
    ) -> Bool {
        guard serverPID > 1,
              let server = inspect(serverPID),
              server.pid == serverPID,
              let muxKind = isTrustedMultiplexerExecutablePath(server.executablePath),
              server.codeSignature.isSigned,
              server.codeSignature.isValid,
              !server.hasInjectionOrDebugAbuse,
              server.supplyChainManager == nil else {
            return false
        }
        func isValidTerminalParent(_ pid: Int32) -> Bool {
            isTrustedTerminalHost(parentPID: pid, inspect: inspect)
                || isHistoryOnlyInstalledTerminalHost(parentPID: pid, inspect: inspect)
        }
        if server.ppid > 1 && isValidTerminalParent(server.ppid) {
            return true
        }
        // Daemonized `tmux` / `screen` server (`ppid == 1`): require at least one live TTY-attached client of the same
        // multiplexer connected to the same socket and running inside a shell/launcher parented by a verified GUI terminal host.
        for candidatePID in listPIDs() where candidatePID > 1 && candidatePID != serverPID {
            guard hasTTY(candidatePID),
                  let client = inspect(candidatePID),
                  isTrustedMultiplexerExecutablePath(client.executablePath) == muxKind,
                  client.codeSignature.isSigned,
                  client.codeSignature.isValid,
                  !client.hasInjectionOrDebugAbuse,
                  multiplexersShareSessionSocket(kind: muxKind, server: server, client: client) else {
                continue
            }
            if isValidTerminalParent(client.ppid) {
                return true
            }
            if client.ppid > 1,
               let clientParent = inspect(client.ppid),
               isKnownLoginShellPath(clientParent.executablePath),
               isValidTerminalParent(clientParent.ppid) {
                return true
            }
        }
        return false
    }

    static func isTrustedInteractiveShell(
        pid: Int32,
        executablePath: String,
        arguments: [String],
        codeSignature: CodeSignatureSummary? = nil,
        rootOwnershipVerifier: (String) -> Bool = PolicyEngine.isRootProtectedExecutablePath
    ) -> Bool {
        guard isInteractiveShellSession(pid: pid, executablePath: executablePath, arguments: arguments),
              hasTrustedTerminalHost(pid: pid),
              hasVerifiedShellBinaryIdentity(
                  pid: pid,
                  executablePath: executablePath,
                  codeSignature: codeSignature,
                  rootOwnershipVerifier: rootOwnershipVerifier
              ) else {
            return false
        }
        return true
    }

    /// Verifies that a login shell binary cannot have been planted or overwritten by a same-user process (CWE-290):
    /// requires either a valid Apple Platform signature on a sealed Apple system path (`/bin/zsh`, `/bin/bash`, `/bin/sh`)
    /// or a root-owned, non-writable executable and parent directory chain (`root:wheel`, no symlinks or `0022` write bits).
    static func hasVerifiedShellBinaryIdentity(
        pid: Int32,
        executablePath: String,
        codeSignature: CodeSignatureSummary? = nil,
        rootOwnershipVerifier: (String) -> Bool = PolicyEngine.isRootProtectedExecutablePath
    ) -> Bool {
        let shellName = ProcessInspector.fastLastPathComponent(executablePath)
        let allowedNames: Set<String> = ["zsh", "bash", "fish", "sh", "dash", "ksh", "csh", "tcsh"]
        guard allowedNames.contains(shellName) else { return false }

        if PolicyEngine.isApplePlatformInstallLocation(executablePath, processName: shellName) {
            let sig: CodeSignatureSummary = {
                if let explicit = codeSignature { return explicit }
                var bsd = proc_bsdinfo()
                let sz = Int32(MemoryLayout<proc_bsdinfo>.size)
                if pid > 1, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, sz) == sz {
                    return CodeSignatureInspector.shared.inspectLiveProcess(
                        pid: pid,
                        startSec: bsd.pbi_start_tvsec,
                        startUsec: bsd.pbi_start_tvusec,
                        executablePath: executablePath
                    )
                }
                return CodeSignatureSummary()
            }()
            return sig.isSigned && sig.isValid && !sig.isAdHoc && sig.isApplePlatformBinary
        }

        return rootOwnershipVerifier(executablePath)
    }

    static func hasInteractiveShellArguments(_ arguments: [String]) -> Bool {
        for arg in arguments.dropFirst() {
            if !arg.hasPrefix("-") || arg == "-" {
                return false
            }
            if arg == "--" {
                continue
            }
            if arg.hasPrefix("--") {
                let lower = arg.lowercased()
                if lower == "--command"
                    || lower.hasPrefix("--command=")
                    || lower == "--stdin"
                    || lower == "--rcfile"
                    || lower.hasPrefix("--rcfile=")
                    || lower == "--init-file"
                    || lower.hasPrefix("--init-file=") {
                    return false
                }
                continue
            }
            // Single-dash short-option cluster (e.g. `-c`, `-lc`, `-ic`, `-s`, `-ls`, `-is`):
            // `c` executes an inline command string and `s` reads commands from standard input.
            for ch in arg.dropFirst() {
                if ch == "c" || ch == "s" {
                    return false
                }
            }
        }
        return true
    }

    /// Verifies via kernel `proc_bsdinfo` (`PROC_FLAG_CONTROLT` + `e_tdev`) and `STDIN_FILENO` vnode inspection
    /// that `pid` has its live controlling character-device TTY attached on standard input,
    /// rejecting pipes (`bash -s`), sockets, regular files (`bash < script`), and `/dev/null`.
    static func hasInteractiveTerminal(pid: Int32) -> Bool {
        guard pid > 1 else { return false }
        var bsd = proc_bsdinfo()
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, bsdSize) == bsdSize else {
            return false
        }
        let controlTTYMask = UInt32(PROC_FLAG_CONTROLT | PROC_FLAG_CTTY)
        guard (bsd.pbi_flags & controlTTYMask) != 0, bsd.e_tdev != UInt32.max, bsd.e_tdev != 0 else {
            return false
        }

        var vnodeInfo = vnode_fdinfo()
        let vnodeSize = Int32(MemoryLayout<vnode_fdinfo>.size)
        guard proc_pidfdinfo(pid, STDIN_FILENO, PROC_PIDFDVNODEINFO, &vnodeInfo, vnodeSize) == vnodeSize else {
            return false
        }
        let mode = mode_t(vnodeInfo.pvi.vi_stat.vst_mode)
        guard (mode & S_IFMT) == S_IFCHR else {
            return false
        }
        let stdinRdev = vnodeInfo.pvi.vi_stat.vst_rdev
        return stdinRdev != 0 && stdinRdev == bsd.e_tdev
    }

    /// Returns `true` if `STDIN_FILENO` (`fd 0`) is currently open on `pid` (whether vnode, pipe, or socket).
    static func hasOpenStdinDescriptor(pid: Int32) -> Bool {
        guard pid > 1 else { return false }
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: 16)
        let bytes = fds.withUnsafeMutableBytes { rawBuf in
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, rawBuf.baseAddress, Int32(rawBuf.count))
        }
        guard bytes > 0 else { return false }
        let count = min(fds.count, Int(bytes) / MemoryLayout<proc_fdinfo>.size)
        for idx in 0..<count where fds[idx].proc_fd == STDIN_FILENO {
            return true
        }
        return false
    }

    /// Freezes the target process using `SIGSTOP` so it cannot continue exfiltrating data while awaiting user verdict,
    /// verifying both live protected-system status and process birth timestamp before and after signaling (CWE-367).
    @discardableResult
    public func holdProcess(
        pid: Int32,
        processName: String = "",
        executablePath: String? = nil,
        expectedStartTimeMicroseconds: UInt64? = nil
    ) -> InterceptOutcome {
        guard pid > 1, pid != getpid() else {
            return .permissionDenied(EPERM)
        }
        if let explicitPath = executablePath, !explicitPath.isEmpty, Self.isProtectedSystemExecutable(explicitPath) {
            return .protectedSystemProcess
        }

        // Pre-signal birth-timestamp and live executable check (CWE-367):
        // Avoids sending even a transient SIGSTOP (which triggers parent shell SIGCHLD/WIFSTOPPED or EINTR)
        // when `pid` has exited and been recycled into an unrelated process or protected system daemon.
        guard let preLive = Self.queryBirthIdentity(for: pid, fallbackPath: "") else {
            if kill(pid, 0) == -1 && errno == ESRCH {
                return .processAlreadyExited
            }
            return .permissionDenied(EPERM)
        }
        guard preLive.startSec > 0 else {
            return .permissionDenied(EPERM)
        }
        if !preLive.executablePath.isEmpty {
            if Self.isProtectedSystemExecutable(preLive.executablePath) {
                return .protectedSystemProcess
            }
        } else if Self.protectedSystemNames.contains(processName) {
            return .permissionDenied(EPERM)
        }

        if let expectedUs = expectedStartTimeMicroseconds, expectedUs > 0 {
            guard preLive.startTimeMicroseconds == expectedUs else {
                return .targetProcessRecycled
            }
        } else if let expectedPath = executablePath, !expectedPath.isEmpty, !preLive.executablePath.isEmpty {
            let normLive = PolicyEngine.normalizePath(preLive.executablePath, homeDirectory: "")
            let normExpected = PolicyEngine.normalizePath(expectedPath, homeDirectory: "")
            guard normLive == normExpected else {
                return .targetProcessRecycled
            }
        }

        if kill(pid, SIGSTOP) == 0 {
            let sentAt = HoldEvidence.nowMs
            guard var stamp = Self.queryBirthIdentity(for: pid, fallbackPath: "", stopSentAtMs: sentAt),
                  stamp.startSec > 0 else {
                if kill(pid, SIGCONT) == -1 && errno == ESRCH { return .processAlreadyExited }
                return .permissionDenied(EPERM)
            }
            let targetBirthUs = (expectedStartTimeMicroseconds ?? 0) > 0
                ? expectedStartTimeMicroseconds!
                : preLive.startTimeMicroseconds
            if (!stamp.executablePath.isEmpty && Self.isProtectedSystemExecutable(stamp.executablePath))
                || (stamp.executablePath.isEmpty && Self.protectedSystemNames.contains(processName)) {
                _ = kill(pid, SIGCONT)
                return .permissionDenied(EPERM)
            }
            guard stamp.startTimeMicroseconds == targetBirthUs else {
                _ = kill(pid, SIGCONT)
                return .targetProcessRecycled
            }
            if activeInputTapChecker(pid) {
                _ = kill(pid, SIGCONT)
                return .activeInputEventTap
            }
            // XNU `POSIX_SPAWN_SETEXEC` trampolines (e.g. `/bin/sh` -> `/bin/bash`) swap `proc->task` during
            // `exec_mach_imgact`, which can discard a `SIGSTOP` delivered to the outgoing Mach task while keeping
            // the same PID and birth timestamp. If `pbi_status` is not yet `SSTOP (4)`, perform up to 3 bounded
            // micro-confirmations (40 µs each) and re-assert `SIGSTOP` once the post-exec task settles.
            if stamp.evidence?.observedState != "SSTOP" {
                let infoSize = Int32(MemoryLayout<proc_bsdinfo>.size)
                for attempt in 0..<3 {
                    usleep(40)
                    var bsd = proc_bsdinfo()
                    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, infoSize) == infoSize else {
                        if errno == ESRCH { return .processAlreadyExited }
                        break
                    }
                    let liveBirthUs = bsd.pbi_start_tvsec &* 1_000_000 &+ bsd.pbi_start_tvusec
                    guard liveBirthUs == targetBirthUs else {
                        _ = kill(pid, SIGCONT)
                        return .targetProcessRecycled
                    }
                    if let postPath = ProcessInspector.executablePath(for: pid), !postPath.isEmpty {
                        if Self.isProtectedSystemExecutable(postPath) {
                            _ = kill(pid, SIGCONT)
                            return .protectedSystemProcess
                        }
                        if postPath != stamp.executablePath {
                            stamp = HeldProcessIdentity(
                                startSec: stamp.startSec,
                                startUsec: stamp.startUsec,
                                executablePath: postPath,
                                evidence: stamp.evidence
                            )
                        }
                    }
                    stamp.evidence?.observe(status: bsd.pbi_status)
                    if bsd.pbi_status == 4 {
                        break
                    }
                    if bsd.pbi_status == 5 {
                        return .processAlreadyExited
                    }
                    if attempt < 2 {
                        _ = kill(pid, SIGSTOP)
                    }
                }
            }
            let resolvedStamp = stamp.executablePath.isEmpty
                ? HeldProcessIdentity(
                    startSec: stamp.startSec,
                    startUsec: stamp.startUsec,
                    executablePath: executablePath ?? "",
                    evidence: stamp.evidence
                )
                : stamp
            lock.lock()
            heldProcesses[pid] = resolvedStamp
            lock.unlock()
            return .held
        }
        let err = errno
        if err == ESRCH {
            return .processAlreadyExited
        }
        return .permissionDenied(err)
    }

    /// Resumes a previously frozen (`SIGSTOP`) process with `SIGCONT` when the user clicks ALLOW,
    /// verifying the process birth timestamp `(pbi_start_tvsec, pbi_start_tvusec)` so a recycled PID is never signaled.
    @discardableResult
    public func resumeProcess(pid: Int32) -> InterceptOutcome {
        lock.lock()
        defer { lock.unlock() }
        guard let expected = heldProcesses[pid] else { return .processAlreadyExited }
        guard let current = Self.queryBirthIdentity(for: pid, fallbackPath: expected.executablePath) else {
            if kill(pid, 0) == 0 || errno != ESRCH { return .permissionDenied(EPERM) }
            heldProcesses.removeValue(forKey: pid)
            return .processAlreadyExited
        }
        guard current.startSec == expected.startSec && current.startUsec == expected.startUsec else {
            heldProcesses.removeValue(forKey: pid)
            return .targetProcessRecycled
        }

        if kill(pid, SIGCONT) == 0 {
            heldProcesses.removeValue(forKey: pid)
            return .resumed
        }
        let err = errno
        if err == ESRCH {
            heldProcesses.removeValue(forKey: pid)
            return .processAlreadyExited
        }
        return .permissionDenied(err)
    }

    /// Terminates a malicious or denied process immediately with `SIGKILL`, verifying live birth identity / executable path
    /// so neither protected system daemons nor recycled PIDs can be killed (CWE-367).
    @discardableResult
    public func terminateProcess(
        pid: Int32,
        processName: String = "",
        executablePath: String? = nil,
        expectedStartTimeMicroseconds: UInt64? = nil
    ) -> InterceptOutcome {
        lock.lock()
        defer { lock.unlock() }
        return terminateLocked(
            pid: pid,
            processName: processName,
            executablePath: executablePath,
            expectedStartTimeMicroseconds: expectedStartTimeMicroseconds
        )
    }

    func terminateHeldProcess(pid: Int32, expectedStart: UInt64? = nil) -> InterceptOutcome {
        lock.lock()
        defer { lock.unlock() }
        guard let expected = heldProcesses[pid] else { return .processAlreadyExited }
        if let expectedStart, expectedStart > 0, expectedStart != expected.startTimeMicroseconds {
            return .targetProcessRecycled
        }
        return terminateLocked(
            pid: pid,
            processName: "",
            executablePath: expected.executablePath,
            expectedStartTimeMicroseconds: expected.startTimeMicroseconds
        )
    }

    func isCurrentlyHolding(pid: Int32, expectedStart: UInt64?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let held = heldProcesses[pid] else { return false }
        if let expectedStart, expectedStart > 0, held.startTimeMicroseconds > 0 {
            return held.startTimeMicroseconds == expectedStart
        }
        return true
    }

    func holdEvidence(pid: Int32) -> HoldEvidence? {
        lock.lock()
        defer { lock.unlock() }
        return heldProcesses[pid]?.evidence
    }

    /// Serialize the status check and decision with approval, shutdown and replacement holds.
    func checkHold(pid: Int32) -> (outcome: InterceptOutcome, evidence: HoldEvidence?) {
        lock.lock()
        defer { lock.unlock() }
        guard let expected = heldProcesses[pid], var evidence = expected.evidence else { return (.processAlreadyExited, nil) }
        // A timer already running for another hold can fire before the new SIGSTOP is delivered.
        guard DispatchTime.now() >= expected.recordedAt + .milliseconds(100) else { return (.held, evidence) }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else {
            if errno != ESRCH { return (.permissionDenied(errno), evidence) }
            heldProcesses.removeValue(forKey: pid)
            return (.processAlreadyExited, evidence)
        }
        guard expected.startSec == info.pbi_start_tvsec, expected.startUsec == info.pbi_start_tvusec else {
            heldProcesses.removeValue(forKey: pid)
            return (.targetProcessRecycled, evidence)
        }
        if activeInputTapChecker(pid) {
            _ = kill(pid, SIGCONT)
            heldProcesses.removeValue(forKey: pid)
            return (.activeInputEventTap, evidence)
        }
        evidence.observe(status: info.pbi_status)
        heldProcesses[pid]?.evidence = evidence
        if info.pbi_status == 5 { // SZOMB
            heldProcesses.removeValue(forKey: pid)
            return (.processAlreadyExited, evidence)
        }
        guard info.pbi_status == 2 || info.pbi_status == 3 else { return (.held, evidence) } // SRUN or SSLEEP
        let outcome = terminateLocked(
            pid: pid,
            processName: "",
            executablePath: expected.executablePath,
            expectedStartTimeMicroseconds: expected.startTimeMicroseconds
        )
        if outcome == .stopped { evidence.killSentAtMs = HoldEvidence.nowMs }
        return (outcome, evidence)
    }

    private func terminateLocked(
        pid: Int32,
        processName: String,
        executablePath: String?,
        expectedStartTimeMicroseconds: UInt64?
    ) -> InterceptOutcome {
        let recorded = heldProcesses[pid]

        guard pid > 1, pid != getpid() else {
            return .permissionDenied(EPERM)
        }

        guard let live = Self.queryBirthIdentity(for: pid, fallbackPath: "") else {
            if kill(pid, 0) == 0 || errno != ESRCH { return .permissionDenied(EPERM) }
            heldProcesses.removeValue(forKey: pid)
            return .processAlreadyExited
        }
        if recorded != nil && live.executablePath.isEmpty { return .permissionDenied(EPERM) }
        if !live.executablePath.isEmpty && Self.isProtectedSystemExecutable(live.executablePath) {
            return .protectedSystemProcess
        }

        if let expectedUs = expectedStartTimeMicroseconds, expectedUs > 0 {
            guard live.startTimeMicroseconds == expectedUs else {
                if let rec = recorded, rec.startTimeMicroseconds != live.startTimeMicroseconds {
                    heldProcesses.removeValue(forKey: pid)
                }
                return .targetProcessRecycled
            }
        } else if let expected = recorded, expected.startSec > 0 {
            guard live.startSec == expected.startSec && live.startUsec == expected.startUsec else {
                heldProcesses.removeValue(forKey: pid)
                return .targetProcessRecycled
            }
        } else if let expectedPath = executablePath, !expectedPath.isEmpty, !live.executablePath.isEmpty {
            let normLive = PolicyEngine.normalizePath(live.executablePath, homeDirectory: "")
            let normExpected = PolicyEngine.normalizePath(expectedPath, homeDirectory: "")
            guard normLive == normExpected else {
                return .targetProcessRecycled
            }
        } else if live.executablePath.isEmpty && Self.protectedSystemNames.contains(processName) {
            return .permissionDenied(EPERM)
        }

        if kill(pid, SIGKILL) == 0 {
            heldProcesses.removeValue(forKey: pid)
            return .stopped
        }
        let err = errno
        if err == ESRCH {
            heldProcesses.removeValue(forKey: pid)
            return .processAlreadyExited
        }
        return .permissionDenied(err)
    }

    /// Returns `true` only when `pid` is currently held AND (if `expectedStartTimeMicroseconds` is provided)
    /// belongs to that exact birth generation, purging any stale entry from an exited generation whose PID wrapped.
    public func isHeldGeneration(pid: Int32, expectedStartTimeMicroseconds: UInt64?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let held = heldProcesses[pid] else { return false }
        if let expectedUs = expectedStartTimeMicroseconds, expectedUs > 0, held.startTimeMicroseconds != expectedUs {
            heldProcesses.removeValue(forKey: pid)
            return false
        }
        return true
    }

    /// Returns `true` only when `pid` is recorded in `heldProcesses` for that exact birth generation AND XNU confirms
    /// the current Mach task is actually in BSD `SSTOP (4)` (preventing `POSIX_SPAWN_SETEXEC` task-swap bypasses).
    public func isConfirmedSuspendedGeneration(pid: Int32, expectedStartTimeMicroseconds: UInt64?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard var held = heldProcesses[pid] else { return false }
        if let expectedUs = expectedStartTimeMicroseconds, expectedUs > 0, held.startTimeMicroseconds != expectedUs {
            heldProcesses.removeValue(forKey: pid)
            return false
        }
        guard Self.suspendedBirthTimestamp(pid: pid) == held.startTimeMicroseconds else {
            return false
        }
        held.evidence?.observe(status: 4)
        heldProcesses[pid] = held
        return true
    }

    /// O(1), zero-syscall snapshot of currently held PIDs (safe for the `<20 µs` `EVFILT_PROC` hot path).
    public func currentlyHeldPIDs() -> Set<Int32> {
        lock.lock()
        defer { lock.unlock() }
        return Set(heldProcesses.keys)
    }

    /// Checks BSD process status (`pbi_status == SSTOP`, value 4 on Darwin) to verify if a PID is suspended.
    public func isProcessSuspended(pid: Int32) -> Bool {
        Self.suspendedBirthTimestamp(pid: pid) != nil
    }

    /// An old alert must never purge a newer hold on the same PID. Check both
    /// the recorded generation and the kernel's current status in one snapshot.
    func canApproveHold(pid: Int32, expectedStartTimeMicroseconds: UInt64?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let held = heldProcesses[pid] else { return false }
        if let expected = expectedStartTimeMicroseconds, expected > 0,
           held.startTimeMicroseconds != expected { return false }
        return Self.suspendedBirthTimestamp(pid: pid) == held.startTimeMicroseconds
    }

    private static func suspendedBirthTimestamp(pid: Int32) -> UInt64? {
        var bsd = proc_bsdinfo()
        let sz = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
        guard sz == Int32(MemoryLayout<proc_bsdinfo>.size), bsd.pbi_status == 4 else { return nil }
        return bsd.pbi_start_tvsec &* 1_000_000 &+ bsd.pbi_start_tvusec
    }

    /// Releases any still-held processes during graceful application shutdown so processes aren't orphaned frozen.
    @discardableResult
    public func resumeAllHeldProcesses() -> [Int32: InterceptOutcome] {
        Dictionary(uniqueKeysWithValues: currentlyHeldPIDs().map { ($0, resumeProcess(pid: $0)) })
    }

    /// Safeguard: unfreezes any verified Apple system daemon (such as `AuthenticationServicesAgent`)
    /// if a previous session left it in BSD `SSTOP` state.
    public func resumeSuspendedSystemDaemons() {
        for pid in ProcessInspector.listUserPIDs() where isProcessSuspended(pid: pid) {
            if pid > 1, pid != getpid(),
               let execPath = ProcessInspector.executablePath(for: pid),
               !execPath.hasPrefix("/System/Volumes/Data/"),
               (Self.isProtectedSystemExecutable(execPath) || execPath.hasPrefix("/System/")) {
                _ = kill(pid, SIGCONT)
            }
        }
    }

    private static func queryBirthIdentity(for pid: Int32, fallbackPath: String, stopSentAtMs: Int64? = nil) -> HeldProcessIdentity? {
        var bsd = proc_bsdinfo()
        let sz = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
        guard sz == Int32(MemoryLayout<proc_bsdinfo>.size) else {
            return nil
        }
        let evidence = stopSentAtMs.map { HoldEvidence(stopSentAtMs: $0, status: bsd.pbi_status) }
        let path = ProcessInspector.executablePath(for: pid) ?? fallbackPath
        return HeldProcessIdentity(
            startSec: bsd.pbi_start_tvsec,
            startUsec: bsd.pbi_start_tvusec,
            executablePath: path,
            evidence: evidence
        )
    }
}
