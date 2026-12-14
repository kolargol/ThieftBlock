import Darwin
import Foundation
import ServiceManagement

/// Manages automatic startup of ThieftBlock when the user logs into macOS via an Aqua User `LaunchAgent`
/// (`~/Library/LaunchAgents/pro.thieftblock.macos.plist`), working reliably whether the app lives in `/Applications`
/// or a custom build directory such as `dist/ThieftBlock.app`.
public final class AutoStartManager: @unchecked Sendable {
    public static let agentLabel = "pro.thieftblock.macos"
    public static let plistFileName = "pro.thieftblock.macos.plist"

    public init() {}

    public func launchAgentPlistURL(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> URL {
        URL(fileURLWithPath: homeDirectory, isDirectory: true)
            .appendingPathComponent("Library", isDirectory: true)
            .appendingPathComponent("LaunchAgents", isDirectory: true)
            .appendingPathComponent(Self.plistFileName, isDirectory: false)
    }

    public func isEnabled(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> Bool {
        let plistURL = launchAgentPlistURL(homeDirectory: homeDirectory)
        if let data = try? Data(contentsOf: plistURL),
           let dict = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any],
           let runAtLoad = dict["RunAtLoad"] as? Bool {
            return runAtLoad
        }
        return false
    }

    public func registeredExecutablePath(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> String? {
        let plistURL = launchAgentPlistURL(homeDirectory: homeDirectory)
        guard let data = try? Data(contentsOf: plistURL),
              let dict = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any],
              let args = dict["ProgramArguments"] as? [String] else {
            return nil
        }
        return args.first
    }

    public func setEnabled(
        _ enabled: Bool,
        executablePath: String? = Bundle.main.executablePath,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) throws {
        let fm = FileManager.default
        let plistURL = launchAgentPlistURL(homeDirectory: homeDirectory)

        if enabled {
            guard let execPath = executablePath, !execPath.isEmpty else {
                throw NSError(
                    domain: "pro.thieftblock.autostart",
                    code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Could not resolve ThieftBlock executable path."]
                )
            }
            let dirURL = plistURL.deletingLastPathComponent()
            if !fm.fileExists(atPath: dirURL.path) {
                try fm.createDirectory(at: dirURL, withIntermediateDirectories: true)
            }

            let plistDict: [String: Any] = [
                "Label": Self.agentLabel,
                "ProgramArguments": [execPath],
                "RunAtLoad": true,
                "KeepAlive": false,
                "ProcessType": "Interactive",
                "LimitLoadToSessionType": "Aqua"
            ]
            let data = try PropertyListSerialization.data(
                fromPropertyList: plistDict,
                format: .xml,
                options: 0
            )
            try data.write(to: plistURL, options: .atomic)
            _ = chmod(plistURL.path, mode_t(0o644))
        } else {
            if fm.fileExists(atPath: plistURL.path) {
                try fm.removeItem(at: plistURL)
            }
            if SMAppService.mainApp.status == .enabled {
                try? SMAppService.mainApp.unregister()
            }
        }
    }

    /// Keeps the LaunchAgent `ProgramArguments` path synchronized if the user moves `ThieftBlock.app` (e.g. to `/Applications`).
    /// Returns `true` when the plist was updated on disk so Persistence Watch can synchronize its baseline hash.
    @discardableResult
    public func refreshExecutablePathIfNeeded(
        executablePath: String? = Bundle.main.executablePath,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> Bool {
        guard isEnabled(homeDirectory: homeDirectory),
              let currentExec = executablePath,
              !currentExec.isEmpty,
              registeredExecutablePath(homeDirectory: homeDirectory) != currentExec else {
            return false
        }
        do {
            try setEnabled(true, executablePath: currentExec, homeDirectory: homeDirectory)
            return true
        } catch {
            return false
        }
    }
}
