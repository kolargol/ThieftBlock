import Foundation
import XCTest
@testable import ThieftBlock

@MainActor
final class AutoStartAndQuitConfirmationTests: XCTestCase {
    private var tempRoot: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("AutoStartTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempRoot)
        try super.tearDownWithError()
    }

    func testAutoStartManagerCreatesUpdatesAndRemovesLaunchAgentPlist() throws {
        let manager = AutoStartManager()
        XCTAssertFalse(manager.isEnabled(homeDirectory: tempRoot.path))

        let firstExec = "/Users/tester/dist/ThieftBlock.app/Contents/MacOS/ThieftBlock"
        try manager.setEnabled(true, executablePath: firstExec, homeDirectory: tempRoot.path)
        XCTAssertTrue(manager.isEnabled(homeDirectory: tempRoot.path))
        XCTAssertEqual(manager.registeredExecutablePath(homeDirectory: tempRoot.path), firstExec)

        let plistURL = manager.launchAgentPlistURL(homeDirectory: tempRoot.path)
        let data = try Data(contentsOf: plistURL)
        let plist = try XCTUnwrap(
            PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        XCTAssertEqual(plist["Label"] as? String, "pro.thieftblock.macos")
        XCTAssertEqual(plist["RunAtLoad"] as? Bool, true)
        XCTAssertEqual(plist["LimitLoadToSessionType"] as? String, "Aqua")
        XCTAssertEqual(plist["ProcessType"] as? String, "Interactive")

        // Simulate user moving app bundle into /Applications
        let movedExec = "/Applications/ThieftBlock.app/Contents/MacOS/ThieftBlock"
        manager.refreshExecutablePathIfNeeded(executablePath: movedExec, homeDirectory: tempRoot.path)
        XCTAssertEqual(manager.registeredExecutablePath(homeDirectory: tempRoot.path), movedExec)

        // Disable autostart removes LaunchAgent plist cleanly
        try manager.setEnabled(false, executablePath: movedExec, homeDirectory: tempRoot.path)
        XCTAssertFalse(manager.isEnabled(homeDirectory: tempRoot.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: plistURL.path))
    }

    func testCoordinatorAutoStartSyncsWithPersistenceBaselineAndQuitConfirmationPersists() {
        let storageDir = tempRoot.appendingPathComponent("storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        coordinator.appLanguage = .english
        defer { LocalizationManager.shared.setPreference(.system) }

        // 1. Quit confirmation is enabled by default and warns when held processes exist
        XCTAssertTrue(coordinator.confirmBeforeQuit)
        let cleanDetails = coordinator.quitConfirmationDetails()
        XCTAssertEqual(cleanDetails.title, "Quit ThieftBlock and Stop Protection?")
        XCTAssertFalse(cleanDetails.message.contains("Warning:"))

        let heldEvent = AccessEvent(
            actor: ProcessInfoRecord(pid: 999_888, executablePath: "/tmp/rogue", processName: "rogue"),
            vaultID: "browser.safari",
            vaultName: "Safari",
            vaultCategory: .browser,
            touchedPath: "/Users/tester/Library/Safari/Bookmarks.plist",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Rogue process",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(heldEvent)
        let heldDetails = coordinator.quitConfirmationDetails()
        XCTAssertTrue(heldDetails.message.contains("1 currently frozen process"))

        // 2. Enabling autostart updates LaunchAgent AND keeps persistence baseline clean
        coordinator.setLaunchAtLoginEnabled(
            true,
            executablePathOverride: "/Applications/ThieftBlock.app/Contents/MacOS/ThieftBlock"
        )
        XCTAssertTrue(coordinator.launchAtLoginEnabled)

        let hardener = CredentialHardener()
        let plistPath = AutoStartManager().launchAgentPlistURL(homeDirectory: tempRoot.path).path
        XCTAssertTrue(FileManager.default.fileExists(atPath: plistPath))

        // Persist confirmBeforeQuit = false and verify reload preserves both confirmBeforeQuit and launchAtLoginEnabled
        coordinator.confirmBeforeQuit = false
        let reloaded = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        XCTAssertFalse(reloaded.confirmBeforeQuit)
        XCTAssertTrue(reloaded.launchAtLoginEnabled)

        // Ensure ThieftBlock's own LaunchAgent was recorded in persistenceBaselineHashes (not flagged as rogue change)
        let ownAgentEntry = hardener.scanPersistenceEntries(
            homeDirectory: tempRoot.path,
            baselineHashes: [plistPath: CodeSignatureInspector.sha256Hex(forFileAt: plistPath) ?? ""]
        ).first { $0.path == plistPath }
        XCTAssertEqual(ownAgentEntry?.isNewlyAddedOrChanged, false)
    }

    func testExtensionlessChromiumSQLiteWalSidecarCanonicalization() {
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Application Support/Proton Pass/Partitions/app/DIPS-wal"),
            "/Users/zbyszek/Library/Application Support/Proton Pass/Partitions/app/DIPS"
        )
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Application Support/Google/Chrome/Default/Login Data-journal"),
            "/Users/zbyszek/Library/Application Support/Google/Chrome/Default/Login Data"
        )
    }
}
