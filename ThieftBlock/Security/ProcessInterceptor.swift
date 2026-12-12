import Darwin
import Foundation

public enum InterceptOutcome: Equatable, Sendable {
    case held
    case stopped
    case resumed
    case processAlreadyExited
    case permissionDenied(Int32)
}

/// Real macOS POSIX process interceptor that freezes (`SIGSTOP`), resumes (`SIGCONT`),
/// or terminates (`SIGKILL`) unauthorized processes touching protected vaults.
public final class ProcessInterceptor: @unchecked Sendable {
    public static let shared = ProcessInterceptor()

    private let lock = NSLock()
    private var heldPIDs: Set<Int32> = []

    /// Critical system processes that must never be signaled even if misconfigured.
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

    public init() {}

    public func isSafeToSignal(pid: Int32, processName: String) -> Bool {
        guard pid > 1, pid != getpid() else { return false }
        if Self.protectedSystemNames.contains(processName) {
            return false
        }
        return true
    }

    /// Returns `true` when `actor` is an interactive user login shell prompt (e.g. `-zsh` inside Terminal/iTerm2)
    /// rather than a subcommand (`cat`), `-c` one-liner, or script execution (`bash steal.sh`).
    public static func isInteractiveShellSession(_ actor: ProcessInfoRecord) -> Bool {
        isInteractiveShellSession(processName: actor.processName, arguments: actor.arguments)
    }

    public static func isInteractiveShellSession(processName: String, arguments: [String]) -> Bool {
        let cleanedName = processName.trimmingCharacters(in: CharacterSet(charactersIn: "-")).lowercased()
        let shells: Set<String> = ["zsh", "bash", "fish", "sh"]
        guard shells.contains(cleanedName) else { return false }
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
    public func holdProcess(pid: Int32, processName: String) -> InterceptOutcome {
        guard isSafeToSignal(pid: pid, processName: processName) else {
            return .permissionDenied(EPERM)
        }
        if kill(pid, SIGSTOP) == 0 {
            lock.lock()
            heldPIDs.insert(pid)
            lock.unlock()
            return .held
        }
        let err = errno
        if err == ESRCH {
            return .processAlreadyExited
        }
        return .permissionDenied(err)
    }

    /// Resumes a previously frozen (`SIGSTOP`) process with `SIGCONT` when the user clicks ALLOW.
    @discardableResult
    public func resumeProcess(pid: Int32) -> InterceptOutcome {
        lock.lock()
        heldPIDs.remove(pid)
        lock.unlock()

        if kill(pid, SIGCONT) == 0 {
            return .resumed
        }
        let err = errno
        if err == ESRCH {
            return .processAlreadyExited
        }
        return .permissionDenied(err)
    }

    /// Terminates a malicious or denied process immediately with `SIGKILL`.
    @discardableResult
    public func terminateProcess(pid: Int32, processName: String) -> InterceptOutcome {
        lock.lock()
        heldPIDs.remove(pid)
        lock.unlock()

        guard isSafeToSignal(pid: pid, processName: processName) else {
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

    public func currentlyHeldPIDs() -> Set<Int32> {
        lock.lock()
        defer { lock.unlock() }
        return heldPIDs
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
        let pids = currentlyHeldPIDs()
        for pid in pids {
            _ = kill(pid, SIGCONT)
        }
        lock.lock()
        heldPIDs.removeAll()
        lock.unlock()
    }

    /// Safeguard: unfreezes any protected Apple system daemon (such as `AuthenticationServicesAgent`)
    /// if a previous session left it in BSD `SSTOP` state.
    public func resumeSuspendedSystemDaemons() {
        for pid in ProcessInspector.listUserPIDs() where isProcessSuspended(pid: pid) {
            if let execPath = ProcessInspector.executablePath(for: pid) {
                let name = ProcessInspector.fastLastPathComponent(execPath)
                if Self.protectedSystemNames.contains(name) || execPath.hasPrefix("/System/") {
                    _ = kill(pid, SIGCONT)
                }
            }
        }
    }
}
