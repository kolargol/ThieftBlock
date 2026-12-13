import Darwin
import Foundation

public enum InterceptOutcome: Equatable, Sendable {
    case held
    case stopped
    case resumed
    case processAlreadyExited
    case targetProcessRecycled
    case permissionDenied(Int32)
}

/// Real macOS POSIX process interceptor that freezes (`SIGSTOP`), resumes (`SIGCONT`),
/// or terminates (`SIGKILL`) unauthorized processes touching protected vaults.
public final class ProcessInterceptor: @unchecked Sendable {
    public static let shared = ProcessInterceptor()

    private struct HeldProcessIdentity: Equatable {
        let startSec: UInt64
        let startUsec: UInt64
        let executablePath: String
    }

    private let lock = NSLock()
    private var heldProcesses: [Int32: HeldProcessIdentity] = [:]

    /// Critical system processes that must never be signaled when running from verified macOS system locations.
    private static let protectedSystemNames: Set<String> = [
        "launchd", "WindowServer", "Finder", "Dock", "loginwindow", "SystemUIServer",
        "kernel_task", "secd", "securityd", "authd", "trustd", "ThieftBlock",
        "AuthenticationServicesAgent", "PasswordBreachAgent", "SafariBookmarksSyncAgent",
        "SafariLaunchAgent", "SafariHistoryServiceAgent", "SafariNotificationAgent",
        "Passwords", "Keychain Access", "cookied", "nsurlsessiond", "cloudd",
        "accountsd", "akd", "LocalAuthenticationRemoteService",
        "networkserviceproxy", "identityservicesd", "apsd", "rapportd", "sharingd",
        "bird", "passd", "CommCenter", "airportd", "symptomsd",
        "imagent", "IMDPersistenceAgent", "IMTransferAgent", "suggestd", "sociallayerd", "Notes",
        "messagesescrowd", "AppleIDSettings", "cfprefsd", "ssh-agent", "gpg-agent",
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

    private static let trustedGPGAgentPaths: Set<String> = [
        "/usr/local/MacGPG2/bin/gpg-agent",
        "/opt/homebrew/bin/gpg-agent"
    ]

    private static let loginShellPaths: Set<String> = {
        var paths: Set<String> = [
            "/bin/zsh", "/bin/bash", "/bin/sh",
            "/opt/homebrew/bin/zsh", "/opt/homebrew/bin/bash", "/opt/homebrew/bin/fish",
            "/usr/local/bin/zsh", "/usr/local/bin/bash", "/usr/local/bin/fish"
        ]
        let allowedShellNames: Set<String> = ["zsh", "bash", "fish", "sh"]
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

    public init() {}

    /// Verifies that `execPath` is BOTH a protected system daemon name AND resides on a genuine macOS system path
    /// (never trusting a basename in writable locations like `/tmp/Finder`, `/Users/Shared/secd`, or `/System/Volumes/Data/...`).
    public static func isProtectedSystemExecutable(_ execPath: String) -> Bool {
        guard !execPath.isEmpty, !execPath.hasPrefix("/System/Volumes/Data/") else {
            return false
        }
        let name = ProcessInspector.fastLastPathComponent(execPath)
        guard protectedSystemNames.contains(name) else {
            return false
        }
        if protectedSystemPathPrefixes.contains(where: { execPath.hasPrefix($0) }) {
            return true
        }
        if name == "gpg-agent" && trustedGPGAgentPaths.contains(execPath) {
            return true
        }
        return false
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

    /// Returns `true` when `actor` is a genuine interactive user login shell prompt (e.g. `-zsh` at `/bin/zsh`)
    /// rather than a masquerading binary (`/tmp/zsh`), `-c` one-liner, or script execution (`bash steal.sh`).
    public static func isInteractiveShellSession(_ actor: ProcessInfoRecord) -> Bool {
        isInteractiveShellSession(executablePath: actor.executablePath, arguments: actor.arguments)
    }

    public static func isInteractiveShellSession(executablePath: String, arguments: [String]) -> Bool {
        guard loginShellPaths.contains(executablePath) else { return false }
        if arguments.contains("-c") {
            return false
        }
        // Check if any non-flag argument after argv[0] is a script file path
        for arg in arguments.dropFirst() where !arg.hasPrefix("-") {
            return false
        }
        return true
    }

    /// Freezes the target process using `SIGSTOP` so it cannot continue exfiltrating data while awaiting user verdict.
    @discardableResult
    public func holdProcess(
        pid: Int32,
        processName: String = "",
        executablePath: String? = nil
    ) -> InterceptOutcome {
        guard isSafeToSignal(pid: pid, processName: processName, executablePath: executablePath) else {
            return .permissionDenied(EPERM)
        }
        if kill(pid, SIGSTOP) == 0 {
            let stamp = Self.queryBirthIdentity(for: pid, fallbackPath: executablePath ?? "")
            lock.lock()
            heldProcesses[pid] = stamp ?? HeldProcessIdentity(startSec: 0, startUsec: 0, executablePath: executablePath ?? "")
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
        let recorded = heldProcesses.removeValue(forKey: pid)
        lock.unlock()

        if let expected = recorded, expected.startSec > 0 {
            guard let current = Self.queryBirthIdentity(for: pid, fallbackPath: expected.executablePath) else {
                return .processAlreadyExited
            }
            guard current.startSec == expected.startSec && current.startUsec == expected.startUsec else {
                return .targetProcessRecycled
            }
        }

        if kill(pid, SIGCONT) == 0 {
            return .resumed
        }
        let err = errno
        if err == ESRCH {
            return .processAlreadyExited
        }
        return .permissionDenied(err)
    }

    /// Terminates a malicious or denied process immediately with `SIGKILL`, verifying live birth identity / executable path
    /// so neither protected system daemons nor recycled PIDs can be killed.
    @discardableResult
    public func terminateProcess(
        pid: Int32,
        processName: String = "",
        executablePath: String? = nil
    ) -> InterceptOutcome {
        lock.lock()
        let recorded = heldProcesses.removeValue(forKey: pid)
        lock.unlock()

        guard pid > 1, pid != getpid() else {
            return .permissionDenied(EPERM)
        }

        guard let live = Self.queryBirthIdentity(for: pid, fallbackPath: "") else {
            return .processAlreadyExited
        }
        if !live.executablePath.isEmpty && Self.isProtectedSystemExecutable(live.executablePath) {
            return .permissionDenied(EPERM)
        }

        if let expected = recorded, expected.startSec > 0 {
            guard live.startSec == expected.startSec && live.startUsec == expected.startUsec else {
                return .targetProcessRecycled
            }
        } else if let expectedPath = executablePath, !expectedPath.isEmpty, !live.executablePath.isEmpty {
            guard live.executablePath == expectedPath else {
                return .targetProcessRecycled
            }
        } else if live.executablePath.isEmpty && Self.protectedSystemNames.contains(processName) {
            return .permissionDenied(EPERM)
        }

        if kill(pid, SIGKILL) == 0 {
            return .stopped
        }
        let err = errno
        if err == ESRCH {
            return .processAlreadyExited
        }
        return .permissionDenied(err)
    }

    /// O(1), zero-syscall snapshot of currently held PIDs (safe for the `<20 µs` `EVFILT_PROC` hot path).
    public func currentlyHeldPIDs() -> Set<Int32> {
        lock.lock()
        defer { lock.unlock() }
        return Set(heldProcesses.keys)
    }

    /// Checks BSD process status (`pbi_status == SSTOP`, value 4 on Darwin) to verify if a PID is suspended.
    public func isProcessSuspended(pid: Int32) -> Bool {
        var bsd = proc_bsdinfo()
        let sz = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
        guard sz == Int32(MemoryLayout<proc_bsdinfo>.size) else { return false }
        // SSTOP == 4 in <sys/proc.h>
        return bsd.pbi_status == 4
    }

    /// Releases any still-held processes during graceful application shutdown so processes aren't orphaned frozen.
    public func resumeAllHeldProcesses() {
        lock.lock()
        let snapshot = heldProcesses
        heldProcesses.removeAll()
        lock.unlock()

        for (pid, expected) in snapshot {
            if expected.startSec > 0,
               let current = Self.queryBirthIdentity(for: pid, fallbackPath: expected.executablePath),
               current.startSec == expected.startSec,
               current.startUsec == expected.startUsec {
                _ = kill(pid, SIGCONT)
            } else if expected.startSec == 0 {
                _ = kill(pid, SIGCONT)
            }
        }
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

    private static func queryBirthIdentity(for pid: Int32, fallbackPath: String) -> HeldProcessIdentity? {
        var bsd = proc_bsdinfo()
        let sz = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
        guard sz == Int32(MemoryLayout<proc_bsdinfo>.size) else {
            return nil
        }
        let path = ProcessInspector.executablePath(for: pid) ?? fallbackPath
        return HeldProcessIdentity(
            startSec: bsd.pbi_start_tvsec,
            startUsec: bsd.pbi_start_tvusec,
            executablePath: path
        )
    }
}
