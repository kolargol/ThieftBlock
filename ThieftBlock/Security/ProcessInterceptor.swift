import Darwin
import Foundation

public enum InterceptOutcome: Equatable, Sendable {
    case held(UUID)
    case stopped
    case resumed
    case processAlreadyExited
    case permissionDenied(Int32)
    case protectedProcess
    case identityUnavailable
    case targetChanged
    case notHeld

    var failureDescription: String? {
        switch self {
        case .held, .stopped, .resumed: return nil
        case .processAlreadyExited: return "process already exited"
        case .permissionDenied(let code): return "signal failed (errno \(code))"
        case .protectedProcess: return "protected process; no signal sent"
        case .identityUnavailable: return "could not verify live identity; no signal sent"
        case .targetChanged: return "target changed; no signal sent"
        case .notHeld: return "no matching hold; no signal sent"
        }
    }
}

/// Real macOS POSIX process interceptor that freezes (`SIGSTOP`), resumes (`SIGCONT`),
/// or terminates (`SIGKILL`) unauthorized processes touching protected vaults.
public final class ProcessInterceptor: @unchecked Sendable {
    public static let shared = ProcessInterceptor()

    private let lock = NSLock()
    private let sendSignal: (Int32, Int32) -> Int32?
    private struct Identity: Equatable {
        let path: String
        let startSeconds: UInt64
        let startMicroseconds: UInt64
    }
    private var holds: [Int32: (identity: Identity, id: UUID)] = [:]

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

    public convenience init() {
        self.init { pid, number in kill(pid, number) == 0 ? nil : errno }
    }

    init(sendSignal: @escaping (Int32, Int32) -> Int32?) {
        self.sendSignal = sendSignal
    }

    static func isProtectedExecutable(_ path: String) -> Bool {
        let name = ProcessInspector.fastLastPathComponent(path)
        guard protectedSystemNames.contains(name) else { return false }
        // Never trust a basename in a writable location (including /System/Volumes/Data).
        if isSystemExecutable(path) { return true }
        guard path == "/usr/local/MacGPG2/bin/gpg-agent" else { return false }
        var component = path
        while component != "/" {
            var info = stat()
            guard lstat(component, &info) == 0, info.st_uid == 0,
                  info.st_mode & S_IFMT != S_IFLNK, info.st_mode & 0o022 == 0 else { return false }
            component = (component as NSString).deletingLastPathComponent
        }
        return true
    }

    private static func isSystemExecutable(_ path: String) -> Bool {
        guard ["/System/Library/", "/System/Applications/", "/System/Cryptexes/",
               "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/sbin/"].contains(where: path.hasPrefix)
        else { return false }
        var fs = statfs()
        return statfs(path, &fs) == 0 && fs.f_flags & UInt32(MNT_RDONLY) != 0
    }

    private func liveIdentity(_ pid: Int32) -> Identity? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout.size(ofValue: info))
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
              let path = ProcessInspector.executablePath(for: pid) else { return nil }
        return Identity(path: path, startSeconds: info.pbi_start_tvsec, startMicroseconds: info.pbi_start_tvusec)
    }

    /// Returns `true` when `actor` is an interactive user login shell prompt (e.g. `-zsh` inside Terminal/iTerm2)
    /// rather than a subcommand (`cat`), `-c` one-liner, or script execution (`bash steal.sh`).
    static func isInteractiveShellSession(executablePath: String, arguments: [String]) -> Bool {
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

    private static let loginShellPaths: Set<String> = {
        var paths: Set<String> = ["/bin/zsh", "/bin/sh", "/bin/bash"]
        if let configured = try? String(contentsOfFile: "/etc/shells", encoding: .utf8) {
            for entry in configured.split(whereSeparator: \.isNewline) where entry.hasPrefix("/") {
                let path = String(entry)
                guard ["zsh", "bash", "fish", "sh"].contains(ProcessInspector.fastLastPathComponent(path)) else { continue }
                paths.insert(URL(fileURLWithPath: path).resolvingSymlinksInPath().path)
            }
        }
        return paths
    }()

    /// Freezes the target process using `SIGSTOP` so it cannot continue exfiltrating data while awaiting user verdict.
    @discardableResult
    public func holdProcess(pid: Int32, executablePath: String) -> InterceptOutcome {
        signal(pid: pid, number: SIGSTOP, expectedPath: executablePath)
    }

    /// Resumes a previously frozen (`SIGSTOP`) process with `SIGCONT` when the user clicks ALLOW.
    @discardableResult
    public func resumeProcess(pid: Int32, holdID: UUID) -> InterceptOutcome {
        signal(pid: pid, number: SIGCONT, holdID: holdID)
    }

    /// Terminates a malicious or denied process immediately with `SIGKILL`.
    @discardableResult
    public func terminateProcess(pid: Int32, executablePath: String, holdID: UUID? = nil) -> InterceptOutcome {
        signal(pid: pid, number: SIGKILL, expectedPath: executablePath, holdID: holdID)
    }

    private func signal(pid: Int32, number: Int32, expectedPath: String? = nil, holdID: UUID? = nil) -> InterceptOutcome {
        lock.lock()
        defer { lock.unlock() }
        guard pid > 1, pid != getpid() else { return .protectedProcess }
        if let holdID, holds[pid]?.id != holdID { return .notHeld }
        guard let identity = liveIdentity(pid) else {
            if kill(pid, 0) != 0 && errno == ESRCH {
                holds.removeValue(forKey: pid)
                return .processAlreadyExited
            }
            return .identityUnavailable
        }
        if let entry = holds[pid], entry.identity != identity {
            holds.removeValue(forKey: pid)
            if holdID != nil { return .targetChanged }
        }
        guard !Self.isProtectedExecutable(identity.path) else { return .protectedProcess }
        if let expectedPath, identity.path != expectedPath { return .targetChanged }
        if let err = sendSignal(pid, number) {
            if err == ESRCH {
                holds.removeValue(forKey: pid)
                return .processAlreadyExited
            }
            return .permissionDenied(err)
        }
        if number == SIGSTOP {
            let id = holds[pid]?.id ?? UUID()
            holds[pid] = (identity, id)
            return .held(id)
        }
        holds.removeValue(forKey: pid)
        return number == SIGCONT ? .resumed : .stopped
    }

    func holdID(for pid: Int32) -> UUID? {
        lock.lock()
        defer { lock.unlock() }
        return holds[pid]?.id
    }

    public func currentlyHeldPIDs() -> Set<Int32> {
        lock.lock()
        defer { lock.unlock() }
        var current = Set<Int32>()
        for (pid, hold) in holds {
            if let identity = liveIdentity(pid) {
                if identity == hold.identity { current.insert(pid) }
                else { holds.removeValue(forKey: pid) }
            } else if kill(pid, 0) != 0 && errno == ESRCH {
                holds.removeValue(forKey: pid)
            }
        }
        return current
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
    @discardableResult
    public func resumeAllHeldProcesses() -> [UUID: InterceptOutcome] {
        lock.lock()
        let held = holds
        lock.unlock()
        return Dictionary(uniqueKeysWithValues: held.map { pid, hold in
            (hold.id, resumeProcess(pid: pid, holdID: hold.id))
        })
    }

    /// Safeguard: unfreezes any protected Apple system daemon (such as `AuthenticationServicesAgent`)
    /// if a previous session left it in BSD `SSTOP` state.
    public func resumeSuspendedSystemDaemons() {
        for pid in ProcessInspector.listUserPIDs() where isProcessSuspended(pid: pid) {
            if let execPath = ProcessInspector.executablePath(for: pid) {
                if pid > 1, pid != getpid(), Self.isProtectedExecutable(execPath) || (execPath.hasPrefix("/System/") && Self.isSystemExecutable(execPath)) {
                    _ = kill(pid, SIGCONT)
                }
            }
        }
    }
}
