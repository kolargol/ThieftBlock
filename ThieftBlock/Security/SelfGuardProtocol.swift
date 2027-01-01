import Darwin
import Foundation

/// Shared IPC protocol and filesystem constants between `ThieftBlock.app` and the minimal `thieftblock-guardd` root watchdog.
public enum SelfGuardProtocol {
    public static let daemonLabel = "pro.thieftblock.selfguard"
    public static let daemonPlistPath = "/Library/LaunchDaemons/pro.thieftblock.selfguard.plist"
    public static let rootDirectoryPath = "/Library/Application Support/ThieftBlock/SelfGuard"
    public static let installedDaemonBinaryPath = "/Library/Application Support/ThieftBlock/SelfGuard/thieftblock-guardd"
    public static let stagingDirectoryPath = "/Library/Application Support/ThieftBlock/SelfGuard/.staging"
    public static let backupDirectoryPath = "/Library/Application Support/ThieftBlock/SelfGuard/Backup"
    public static let backupAppBundlePath = "/Library/Application Support/ThieftBlock/SelfGuard/Backup/ThieftBlock.app"
    public static let stateFilePath = "/Library/Application Support/ThieftBlock/SelfGuard/state.json"
    public static let productionSocketPath = "/var/run/pro.thieftblock.selfguard.sock"
    public static let embeddedHelperExecutableName = "thieftblock-guardd"

    public static let expectedAppBundleID = "pro.thieftblock.macos"
    public static let expectedDebugAppBundleID = "pro.thieftblock.macos.debug"
    public static let expectedTeamID = "74K56878JF"

    /// Maximum newline-delimited JSON frame accepted over the UNIX domain socket.
    public static let maxFrameBytes = 4096

    /// Semantic version (`CFBundleShortVersionString`) + build number (`CFBundleVersion`) floor used by `thieftblock-guardd`
    /// to block signed-downgrade (`BYOVB`) attacks using older pre-Self-Guard or vulnerable releases (`CWE-494`).
    public struct GuardBundleVersion: Comparable, Codable, Equatable, Sendable, CustomStringConvertible {
        public var major: Int
        public var minor: Int
        public var patch: Int
        public var build: Int

        public var shortVersionString: String { "\(major).\(minor).\(patch)" }

        public var description: String {
            build > 0 ? "\(major).\(minor).\(patch) (\(build))" : "\(major).\(minor).\(patch)"
        }

        public init(major: Int, minor: Int, patch: Int, build: Int = 0) {
            self.major = major
            self.minor = minor
            self.patch = patch
            self.build = max(0, build)
        }

        public init?(shortVersion rawVersion: String?, buildString rawBuild: String? = nil) {
            guard var cleaned = rawVersion?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !cleaned.isEmpty else {
                return nil
            }
            if cleaned.hasPrefix("v") || cleaned.hasPrefix("V") {
                cleaned.removeFirst()
            }
            if let dash = cleaned.firstIndex(of: "-") {
                cleaned = String(cleaned[..<dash])
            }
            let parts = cleaned.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count >= 2 && parts.count <= 3,
                  let maj = Int(parts[0]), maj >= 0,
                  let min = Int(parts[1]), min >= 0 else {
                return nil
            }
            let pat: Int
            if parts.count == 3 {
                guard let p = Int(parts[2]), p >= 0 else { return nil }
                pat = p
            } else {
                pat = 0
            }
            guard let trimmedBuild = rawBuild?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !trimmedBuild.isEmpty,
                  let parsedBuild = Int(trimmedBuild),
                  parsedBuild > 0 else {
                return nil
            }
            self.major = maj
            self.minor = min
            self.patch = pat
            self.build = parsedBuild
        }

        public init?(infoPlist dict: [String: Any]) {
            let shortVer = dict["CFBundleShortVersionString"] as? String
            let buildStr: String?
            if let s = dict["CFBundleVersion"] as? String {
                buildStr = s
            } else if let n = dict["CFBundleVersion"] as? NSNumber {
                buildStr = n.stringValue
            } else {
                buildStr = nil
            }
            self.init(shortVersion: shortVer, buildString: buildStr)
        }

        public static func < (lhs: GuardBundleVersion, rhs: GuardBundleVersion) -> Bool {
            if lhs.major != rhs.major { return lhs.major < rhs.major }
            if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
            if lhs.patch != rhs.patch { return lhs.patch < rhs.patch }
            return lhs.build < rhs.build
        }
    }

    /// Signed helper versions use the same release/build tuple as the containing app.
    static func permitsHelper(_ candidate: GuardBundleVersion, release: GuardBundleVersion,
                              installed: GuardBundleVersion?, bytesChanged: Bool) -> Bool {
        guard candidate.build > 0, candidate == release else { return false }
        guard let installed else { return true }
        return bytesChanged ? candidate > installed : candidate == installed
    }

    public enum Command: String, Codable, Sendable {
        case status
        case register
        case prepareQuit = "prepare_quit"
        case prepareUpdate = "prepare_update"
        case ackUnexpectedExit = "ack_unexpected_exit"
    }

    public struct UnexpectedExitRecord: Codable, Equatable, Sendable {
        public var pid: Int32
        public var timestamp: Date
        // Old daemons only timestamped the launch attempt.
        public var exitObservedAt: Date?
        public var exitSummary: String
        public var restoredFromBackup: Bool

        public init(pid: Int32, timestamp: Date, exitSummary: String, restoredFromBackup: Bool) {
            self.pid = pid
            self.timestamp = timestamp
            self.exitSummary = exitSummary
            self.restoredFromBackup = restoredFromBackup
        }
    }

    public struct IPCRequest: Codable, Sendable {
        public var command: Command
        public var appPath: String?

        public init(command: Command, appPath: String? = nil) {
            self.command = command
            self.appPath = appPath
        }
    }

    public struct IPCResponse: Codable, Equatable, Sendable {
        public var ok: Bool
        public var error: String?
        public var monitoring: Bool
        public var pausedUntilNextLaunch: Bool
        public var monitoredPID: Int32
        public var monitoredAppPath: String?
        public var hasVerifiedBackup: Bool
        public var lastUnexpectedExit: UnexpectedExitRecord?
        public var unfrozenStopAttempts: Int

        public init(
            ok: Bool,
            error: String? = nil,
            monitoring: Bool = false,
            pausedUntilNextLaunch: Bool = false,
            monitoredPID: Int32 = 0,
            monitoredAppPath: String? = nil,
            hasVerifiedBackup: Bool = false,
            lastUnexpectedExit: UnexpectedExitRecord? = nil,
            unfrozenStopAttempts: Int = 0
        ) {
            self.ok = ok
            self.error = error
            self.monitoring = monitoring
            self.pausedUntilNextLaunch = pausedUntilNextLaunch
            self.monitoredPID = monitoredPID
            self.monitoredAppPath = monitoredAppPath
            self.hasVerifiedBackup = hasVerifiedBackup
            self.lastUnexpectedExit = lastUnexpectedExit
            self.unfrozenStopAttempts = unfrozenStopAttempts
        }
    }

    public struct PersistedDaemonState: Codable, Equatable, Sendable {
        public var monitoredAppPath: String
        public var consoleUID: UInt32
        public var pausedUntilNextLaunch: Bool
        public var pausedBootTimeSec: Int64?
        public var pinnedDebugCDHash: String?
        public var minimumAllowedVersion: GuardBundleVersion?
        public var lastUnexpectedExit: UnexpectedExitRecord?
        public var unfrozenStopAttempts: Int?
        public var lastRecoveryFailure: String?

        public init(
            monitoredAppPath: String,
            consoleUID: UInt32,
            pausedUntilNextLaunch: Bool = false,
            pausedBootTimeSec: Int64? = nil,
            pinnedDebugCDHash: String? = nil,
            minimumAllowedVersion: GuardBundleVersion? = nil,
            lastUnexpectedExit: UnexpectedExitRecord? = nil,
            unfrozenStopAttempts: Int? = nil
        ) {
            self.monitoredAppPath = monitoredAppPath
            self.consoleUID = consoleUID
            self.pausedUntilNextLaunch = pausedUntilNextLaunch
            self.pausedBootTimeSec = pausedBootTimeSec
            self.pinnedDebugCDHash = pinnedDebugCDHash
            self.minimumAllowedVersion = minimumAllowedVersion
            self.lastUnexpectedExit = lastUnexpectedExit
            self.unfrozenStopAttempts = unfrozenStopAttempts
        }
    }

    /// Reads `kern.boottime` seconds since epoch so a macOS reboot automatically clears any single-session Quit pause.
    public static func currentSystemBootTimeSeconds() -> Int64 {
        var tv = timeval()
        var size = MemoryLayout<timeval>.size
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        if sysctl(&mib, 2, &tv, &size, nil, 0) == 0 {
            return Int64(tv.tv_sec)
        }
        return 0
    }
}
