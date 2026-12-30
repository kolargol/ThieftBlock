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
        public var lastUnexpectedExit: UnexpectedExitRecord?
        public var unfrozenStopAttempts: Int?

        public init(
            monitoredAppPath: String,
            consoleUID: UInt32,
            pausedUntilNextLaunch: Bool = false,
            pausedBootTimeSec: Int64? = nil,
            pinnedDebugCDHash: String? = nil,
            lastUnexpectedExit: UnexpectedExitRecord? = nil,
            unfrozenStopAttempts: Int? = nil
        ) {
            self.monitoredAppPath = monitoredAppPath
            self.consoleUID = consoleUID
            self.pausedUntilNextLaunch = pausedUntilNextLaunch
            self.pausedBootTimeSec = pausedBootTimeSec
            self.pinnedDebugCDHash = pinnedDebugCDHash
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
