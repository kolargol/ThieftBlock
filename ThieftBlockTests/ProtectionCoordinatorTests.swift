import Foundation
import XCTest
@testable import ThieftBlock

@MainActor
final class ProtectionCoordinatorTests: XCTestCase {
    private var tempRoot: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoordinatorTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempRoot)
        try super.tearDownWithError()
    }

    func testHeldEventIngestionAllowAndDenyWorkflowAndPersistence() {
        let storageDir = tempRoot.appendingPathComponent("storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )

        var alertedEvents: [AccessEvent] = []
        coordinator.onCriticalAlert = { event in
            alertedEvents.append(event)
        }

        let rogueActor = ProcessInfoRecord(
            pid: 999_991, // Non-existent PID so signal calls safely no-op
            executablePath: "/usr/local/bin/stealer",
            processName: "stealer"
        )
        let heldEvent = AccessEvent(
            actor: rogueActor,
            vaultID: "browser.chrome",
            vaultName: "Google Chrome",
            vaultCategory: .browser,
            touchedPath: "\(tempRoot.path)/Library/Application Support/Google/Chrome/Default/Login Data",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Unauthorized access to Chrome saved passwords.",
            isProcessCurrentlyHeld: true
        )

        coordinator.ingestDetectedEvent(heldEvent)
        XCTAssertEqual(coordinator.accessLog.count, 1)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 1)
        XCTAssertEqual(alertedEvents.count, 1)
        XCTAssertEqual(coordinator.threatsBlockedTodayCount, 1)

        // A stale event with no live hold may create a future rule, but cannot claim a resume.
        coordinator.allowEvent(heldEvent, duration: .fiveMinutes, applyToAllVaults: false)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertEqual(coordinator.trustRules.count, 1)
        XCTAssertEqual(coordinator.trustRules.first?.action, .allow)
        XCTAssertEqual(coordinator.accessLog.first?.verdict, .notEnforced)
        XCTAssertTrue(coordinator.accessLog.first?.resolutionNote?.contains("no matching hold") == true)

        // Second held event -> Deny & permanently block
        let secondActor = ProcessInfoRecord(
            pid: 999_992,
            executablePath: "/tmp/dropper",
            processName: "dropper"
        )
        let secondEvent = AccessEvent(
            actor: secondActor,
            vaultID: "pm.1password",
            vaultName: "1Password",
            vaultCategory: .passwordManager,
            touchedPath: "\(tempRoot.path)/Library/Group Containers/2BUA8C4S2C.com.1password/1password.sqlite",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Unauthorized access to 1Password vault.",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(secondEvent)
        coordinator.denyAndKillEvent(secondEvent, createPermanentBlockRule: true)

        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertEqual(coordinator.accessLog.first?.verdict, .notEnforced)
        XCTAssertTrue(coordinator.accessLog.first?.resolutionNote?.contains("no matching hold") == true)
        XCTAssertTrue(coordinator.trustRules.contains { $0.processName == "dropper" && $0.action == .deny })

        // Custom vault + persistence reload check
        coordinator.addCustomVault(name: "My App .env", path: "~/myapp/.env", allowedExecutables: ["node"])
        coordinator.setVaultMode(vaultID: "shell.ssh", mode: .watchOnly)

        let reloaded = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        XCTAssertEqual(reloaded.trustRules.count, 2)
        XCTAssertTrue(reloaded.vaults.contains { $0.name == "My App .env" })
        XCTAssertEqual(reloaded.vaults.first { $0.id == "shell.ssh" }?.mode, .watchOnly)
    }

    func testSkippedFailedAndRetriedSignalsReportActualOutcomes() throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        let pid = child.processIdentifier
        defer { if child.isRunning { _ = kill(pid, SIGKILL) } }

        var denySignal = true
        let interceptor = ProcessInterceptor { target, signal in
            guard target == pid else { XCTFail("Unexpected signal target"); return EPERM }
            if denySignal { return EPERM }
            return kill(target, signal) == 0 ? nil : errno
        }
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot,
                                                interceptor: interceptor, autoStartMonitoring: false)
        var actor = ProcessInfoRecord(pid: pid, executablePath: "/bin/sleep", processName: "Finder")
        func enforce(_ verdict: AccessVerdict, kernel: Bool = false) -> AccessEvent {
            let (actual, id, note) = ProtectionCoordinator.enforce(verdict, actor: actor, kernelPreOpen: kernel,
                                                                   interceptor: interceptor)
            return AccessEvent(actor: actor, vaultID: "test", vaultName: "Test", vaultCategory: .custom,
                               touchedPath: "test", verdict: actual, threatKind: .unauthorizedVaultAccess,
                               reason: "Test decision", isProcessCurrentlyHeld: id != nil, holdID: id, resolutionNote: note)
        }
        for requested: AccessVerdict in [.held, .stopped] {
            let failed = enforce(requested)
            XCTAssertEqual(failed.verdict, .notEnforced)
            XCTAssertTrue(failed.resolutionNote?.contains("errno") == true)
            coordinator.ingestDetectedEvent(failed)
        }
        XCTAssertEqual(coordinator.threatsBlockedTodayCount, 0)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        actor.processName = "zsh"
        XCTAssertTrue(enforce(.held).resolutionNote?.contains("errno") == true)
        XCTAssertEqual(enforce(.held, kernel: true).verdict, .stopped)

        actor.processName = "Finder"
        denySignal = false
        let held = enforce(.held)
        XCTAssertEqual(held.verdict, .held, "A reported display name is not an exemption")
        coordinator.ingestDetectedEvent(held)
        denySignal = true
        coordinator.allowEvent(held, duration: .once)
        XCTAssertTrue(coordinator.trustRules.isEmpty)
        XCTAssertTrue(coordinator.pendingHeldEvents.first?.resolutionNote?.contains("Resume: signal failed") == true)
        coordinator.denyAndKillEvent(held)
        XCTAssertTrue(coordinator.pendingHeldEvents.first?.resolutionNote?.contains("Terminate: signal failed") == true)
        denySignal = false
        coordinator.denyAndKillEvent(held)
        child.waitUntilExit()
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertEqual(coordinator.accessLog.first?.verdict, .stopped)
        XCTAssertEqual(enforce(.stopped).verdict, .notEnforced)
        XCTAssertTrue(enforce(.stopped).resolutionNote?.contains("exited") == true)
    }

    func testLiveEndToEndMonitorDetectsOpenFDAndFreezesRogueProcessWithSIGSTOP() async throws {
        let storageDir = tempRoot.appendingPathComponent("live-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: true
        )
        defer {
            coordinator.stopMonitoring()
        }

        // Enable canary trap and trigger live benign attack probe (`tail -f` on decoy credentials)
        coordinator.setCanaryTrapEnabled(true)
        try await Task.sleep(nanoseconds: 350_000_000)

        coordinator.runLiveProtectionSelfTest()

        // Poll up to 3 seconds for FileAccessMonitor + libproc FD scanner to catch & SIGSTOP the probe
        var caughtEvent: AccessEvent?
        for _ in 0..<30 {
            if let hit = coordinator.pendingHeldEvents.first(where: { $0.vaultID == "canary.honeypot" }) {
                caughtEvent = hit
                break
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }

        let intercepted = try XCTUnwrap(caughtEvent, "Live FileAccessMonitor must detect and hold process opening protected canary secret.")
        XCTAssertEqual(intercepted.verdict, .held)
        XCTAssertEqual(intercepted.threatKind, .canaryTripwire)
        XCTAssertTrue(intercepted.isProcessCurrentlyHeld)
        XCTAssertTrue(ProcessInterceptor.shared.isProcessSuspended(pid: intercepted.actor.pid))

        // Terminate the frozen probe via Deny & Kill
        coordinator.denyAndKillEvent(intercepted, createPermanentBlockRule: false)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertEqual(coordinator.accessLog.first?.verdict, .stopped)
    }

    func testSQLiteSidecarCanonicalizationAndDuplicateHeldAlertSuppression() {
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Safari/History.db-wal"),
            "/Users/zbyszek/Library/Safari/History.db"
        )
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Safari/History.db-shm"),
            "/Users/zbyszek/Library/Safari/History.db"
        )
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Safari/History.db-lock"),
            "/Users/zbyszek/Library/Safari/History.db"
        )
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Keychains/keychain-2.db-shm"),
            "/Users/zbyszek/Library/Keychains/keychain-2.db"
        )

        let storageDir = tempRoot.appendingPathComponent("dedup-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )

        var alertFireCount = 0
        coordinator.onCriticalAlert = { _ in
            alertFireCount += 1
        }

        let actor = ProcessInfoRecord(pid: 888_111, executablePath: "/tmp/rogue", processName: "rogue")
        let event1 = AccessEvent(
            actor: actor,
            vaultID: "browser.safari",
            vaultName: "Safari",
            vaultCategory: .browser,
            touchedPath: "/Users/zbyszek/Library/Safari/Bookmarks.plist",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Rogue reader",
            isProcessCurrentlyHeld: true
        )
        let duplicateWhileStillHeld = AccessEvent(
            actor: actor,
            vaultID: "browser.safari",
            vaultName: "Safari",
            vaultCategory: .browser,
            touchedPath: "/Users/zbyszek/Library/Safari/Bookmarks.plist",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Rogue reader",
            isProcessCurrentlyHeld: true
        )

        coordinator.ingestDetectedEvent(event1)
        coordinator.ingestDetectedEvent(duplicateWhileStillHeld)

        XCTAssertEqual(alertFireCount, 1, "An already-held PID+vault must never fire repeated alert popups.")
        XCTAssertEqual(coordinator.accessLog.count, 1)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 1)
    }

    func testAllowedAccessFolderGroupingCollapsesAppFloodWithoutHidingThreats() {
        let now = Date()
        let protonMain = ProcessInfoRecord(pid: 20184, executablePath: "/Applications/Proton Pass.app/Contents/MacOS/Proton Pass", processName: "Proton Pass")
        let protonHelper = ProcessInfoRecord(pid: 20186, executablePath: "/Applications/Proton Pass.app/Contents/Frameworks/Proton Pass Helper", processName: "Proton Pass Helper")
        let safariMain = ProcessInfoRecord(pid: 20214, executablePath: "/Applications/Safari.app/Contents/MacOS/Safari", processName: "Safari")
        let safariSync = ProcessInfoRecord(pid: 43503, executablePath: "/System/Cryptexes/App/usr/libexec/SafariBookmarksSyncAgent", processName: "SafariBookmarksSyncAgent")
        let catRogue = ProcessInfoRecord(pid: 28932, executablePath: "/bin/cat", processName: "cat", arguments: ["cat", ".ssh/id_ed25519"])

        var feed: [AccessEvent] = []

        // 1. Recent burst of interleaved Proton Pass (4 files) and Safari (3 files) routine allowed accesses
        for file in ["000146.ldb", "000150.ldb", "QuotaManager"] {
            feed.append(AccessEvent(
                timestamp: now,
                actor: protonMain,
                vaultID: "pm.protonpass",
                vaultName: "Proton Pass",
                vaultCategory: .passwordManager,
                touchedPath: "/Users/test/Library/Application Support/Proton Pass/\(file)",
                verdict: .allowed,
                threatKind: .ownerAccess,
                reason: "Verified signed owner"
            ))
        }
        feed.append(AccessEvent(
            timestamp: now,
            actor: protonHelper,
            vaultID: "pm.protonpass",
            vaultName: "Proton Pass",
            vaultCategory: .passwordManager,
            touchedPath: "/Users/test/Library/Application Support/Proton Pass/Cookies",
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Verified signed owner"
        ))
        for file in ["Bookmarks.plist", "History.db"] {
            feed.append(AccessEvent(
                timestamp: now,
                actor: safariMain,
                vaultID: "browser.safari",
                vaultName: "Safari",
                vaultCategory: .browser,
                touchedPath: "/Users/test/Library/Safari/\(file)",
                verdict: .allowed,
                threatKind: .ownerAccess,
                reason: "Verified signed owner"
            ))
        }
        feed.append(AccessEvent(
            timestamp: now,
            actor: safariSync,
            vaultID: "browser.safari",
            vaultName: "Safari",
            vaultCategory: .browser,
            touchedPath: "/Users/test/Library/Safari/SafariTabs.db",
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Verified signed owner"
        ))

        // 2. Important security threat (`cat .ssh/id_ed25519` STOPPED)
        let stoppedCat = AccessEvent(
            timestamp: now.addingTimeInterval(-10),
            actor: catRogue,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/id_ed25519",
            verdict: .stopped,
            threatKind: .unauthorizedVaultAccess,
            reason: "zsh › cat is not an authorized owner of SSH Keys (.ssh).",
            resolutionNote: "Denied & terminated (SIGKILL)"
        )
        feed.append(stoppedCat)

        // 3. User-resolved Allow Once event (has resolutionNote != nil -> must remain ungrouped single row!)
        let userResolvedCat = AccessEvent(
            timestamp: now.addingTimeInterval(-20),
            actor: catRogue,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/id_ed25519",
            verdict: .allowed,
            threatKind: .unauthorizedVaultAccess,
            reason: "zsh › cat is not an authorized owner of SSH Keys (.ssh).",
            resolutionNote: "Allowed (Allow Once) — process resumed (SIGCONT)"
        )
        feed.append(userResolvedCat)

        let grouped = AccessLogGrouping.group(events: feed)
        // 7 routine allowed rows collapse into 2 folder rows (Proton Pass + Safari), followed by 2 ungrouped security rows = 4 items!
        XCTAssertEqual(grouped.count, 4)

        if case .allowedFolder(let protonFolder) = grouped[0] {
            XCTAssertEqual(protonFolder.primaryProcessName, "Proton Pass")
            XCTAssertEqual(protonFolder.events.count, 4)
            XCTAssertEqual(protonFolder.actorTitle, "Proton Pass +1 helper")
        } else {
            XCTFail("Expected index 0 to be a Proton Pass allowedFolder")
        }

        if case .allowedFolder(let safariFolder) = grouped[1] {
            XCTAssertEqual(safariFolder.primaryProcessName, "Safari")
            XCTAssertEqual(safariFolder.events.count, 3)
            XCTAssertEqual(safariFolder.actorTitle, "Safari +1 helper")
        } else {
            XCTFail("Expected index 1 to be a Safari allowedFolder")
        }

        if case .single(let threatRow) = grouped[2] {
            XCTAssertEqual(threatRow.id, stoppedCat.id)
        } else {
            XCTFail("Threat event must never be collapsed inside an allowed folder")
        }

        if case .single(let resolvedRow) = grouped[3] {
            XCTAssertEqual(resolvedRow.id, userResolvedCat.id)
        } else {
            XCTFail("User-resolved alert event must remain ungrouped")
        }
    }

    func testControlCenterWindowCenteringAndCustomSizePreservation() {
        let visibleScreen = NSRect(x: 0, y: 25, width: 1728, height: 1055)
        let initial = MenuBarController.centeredWindowFrame(
            size: MenuBarController.defaultWindowSize,
            in: visibleScreen
        )
        XCTAssertEqual(initial.width, 1160)
        XCTAssertEqual(initial.height, 720)
        XCTAssertEqual(initial.origin.x, round(visibleScreen.midX - 1160 / 2.0))
        XCTAssertEqual(initial.origin.y, round(visibleScreen.midY - 720 / 2.0))

        // User resizes Control Center to 1360x860 -> preserved across tabs and re-centered cleanly on active Space
        let customUserSize = NSSize(width: 1360, height: 860)
        let reopened = MenuBarController.centeredWindowFrame(size: customUserSize, in: visibleScreen)
        XCTAssertEqual(reopened.width, 1360)
        XCTAssertEqual(reopened.height, 860)
        XCTAssertEqual(reopened.origin.x, round(visibleScreen.midX - 1360 / 2.0))
        XCTAssertEqual(reopened.origin.y, round(visibleScreen.midY - 860 / 2.0))
    }

    func testAlertDetailsFocusNavigationAndForensicClipboardFormatting() {
        let storageDir = tempRoot.appendingPathComponent("focus-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        coordinator.selectedTab = .vaults

        let s3Event = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 41234,
                ppid: 27415,
                executablePath: "/opt/homebrew/Cellar/python@3.13/Frameworks/Python.framework/Resources/Python.app/Contents/MacOS/Python",
                processName: "Python",
                arguments: ["/opt/homebrew/bin/python", "/opt/homebrew/bin/s3cmd", "ls"],
                ancestry: [AncestorProcess(pid: 27415, name: "zsh", executablePath: "/bin/zsh")]
            ),
            vaultID: "shell.aws",
            vaultName: "AWS & S3 Credentials (.aws / .s3cfg)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.s3cfg",
            operation: "scripts",
            verdict: .held,
            threatKind: .shellOrScriptSecretAccess,
            reason: "Script/command executed by zsh › Python (s3cmd) targets protected secret /Users/test/.s3cfg.",
            detectionLayer: "EVFILT_PROC/Exec",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(s3Event)

        // Clicking DETAILS on the alert popup switches tab to .accessLog and focuses the exact triggering event ID
        coordinator.focusEventInAccessLog(s3Event.id)
        XCTAssertEqual(coordinator.selectedTab, .accessLog)
        XCTAssertEqual(coordinator.focusedEventID, s3Event.id)

        // Verify formatted forensic report contains paste-ready fields
        let report = s3Event.formattedForensicReport()
        XCTAssertTrue(report.contains("ThieftBlock Event Forensics"))
        XCTAssertTrue(report.contains("Python (s3cmd) tried to access"))
        XCTAssertTrue(report.contains("/Users/test/.s3cfg"))
        XCTAssertTrue(report.contains("/opt/homebrew/bin/s3cmd ls"))
        XCTAssertNotNil(s3Event.singleEventJSONString())
    }

    func testZeroAllocationPathAndSyscallDeltaFastFilterPrimitives() throws {
        // 1. Verify fastLastPathComponent matches URL(fileURLWithPath:).lastPathComponent without lstat()
        XCTAssertEqual(ProcessInspector.fastLastPathComponent(""), "")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("/"), "/")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("///"), "/")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("/usr/bin/security"), "security")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("/Users/zbyszek/.ssh/"), ".ssh")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("s3cmd"), "s3cmd")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("-zsh"), "-zsh")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("/Users/zbyszek/Library/Application Support/Google/Chrome/Default/Login Data"), "Login Data")

        // 2. Verify live PROC_PIDTASKALLINFO activity stamp increments unixSyscalls when opening a file
        let myPID = getpid()
        let stampBefore = try XCTUnwrap(ProcessInspector.queryActivityStamp(for: myPID))
        XCTAssertEqual(stampBefore.uid, getuid())
        XCTAssertGreaterThan(stampBefore.unixSyscalls, 0)

        let secretDir = tempRoot.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: secretDir, withIntermediateDirectories: true)
        let secretFile = secretDir.appendingPathComponent("id_ed25519")
        try "TEST_KEY".write(to: secretFile, atomically: true, encoding: .utf8)

        let secretFD = open(secretFile.path, O_RDONLY)
        XCTAssertGreaterThanOrEqual(secretFD, 0)
        defer { if secretFD >= 0 { close(secretFD) } }

        let unrelatedFD = open("/etc/hosts", O_RDONLY)
        defer { if unrelatedFD >= 0 { close(unrelatedFD) } }

        let stampAfter = try XCTUnwrap(ProcessInspector.queryActivityStamp(for: myPID))
        XCTAssertNotEqual(stampAfter.unixSyscalls, stampBefore.unixSyscalls)
        XCTAssertEqual(stampAfter.startSec, stampBefore.startSec)
        XCTAssertEqual(stampAfter.startUsec, stampBefore.startUsec)

        // 3. Verify C-memory watched-prefix FD pre-filter returns ONLY matching vault paths (handling /var -> /private/var)
        let normPrefix = PolicyEngine.normalizePath(secretDir.path, homeDirectory: tempRoot.path)
        let cPrefixes = ProcessInspector.buildWatchedCPrefixes(from: [normPrefix])
        let candidates = ProcessInspector.openCandidateVaultPaths(
            for: myPID,
            hintFDCount: stampAfter.openFDCount,
            cPrefixes: cPrefixes
        )
        let normalizedCandidates = candidates.map { PolicyEngine.normalizePath($0, homeDirectory: tempRoot.path) }
        XCTAssertTrue(normalizedCandidates.contains("\(normPrefix)/id_ed25519"))
        XCTAssertFalse(normalizedCandidates.contains("/etc/hosts"))
        XCTAssertFalse(normalizedCandidates.contains("/private/etc/hosts"))
    }

    func testAlwaysAllowResolvesAllQueuedMatchingHeldEventsAndPersistsApprovedFlags() throws {
        let storageDir = tempRoot.appendingPathComponent("batch-allow-storage", isDirectory: true)
        let interceptor = ProcessInterceptor()
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            interceptor: interceptor,
            autoStartMonitoring: false
        )

        let makeFlaggedDockerEvent: (Int32) -> AccessEvent = { pid in
            AccessEvent(
                actor: ProcessInfoRecord(
                    pid: pid,
                    ppid: 13427,
                    executablePath: "/bin/sleep",
                    processName: "docker",
                    arguments: ["docker", "context", "ls"],
                    suspiciousFlags: ["ELECTRON_RUN_AS_NODE"],
                    codeSignature: CodeSignatureSummary(
                        isSigned: true,
                        isValid: true,
                        bundleID: "docker",
                        teamID: "9BNSXJN65R"
                    )
                ),
                vaultID: "shell.tokens",
                vaultName: "Registry & Git Tokens (.npmrc / .netrc / gh)",
                vaultCategory: .shellCredential,
                touchedPath: "\(self.tempRoot.path)/.docker/config.json",
                operation: "reads",
                verdict: .held,
                threatKind: .codeInjectionOrFlagAbuse,
                reason: "docker carries runtime flag ELECTRON_RUN_AS_NODE",
                detectionLayer: "VNode/libproc",
                isProcessCurrentlyHeld: true
            )
        }

        var children: [Process] = []
        defer { for child in children where child.isRunning { _ = kill(child.processIdentifier, SIGKILL) } }
        func heldChild() throws -> AccessEvent {
            let child = Process()
            child.executableURL = URL(fileURLWithPath: "/bin/sleep")
            child.arguments = ["30"]
            try child.run()
            children.append(child)
            var event = makeFlaggedDockerEvent(child.processIdentifier)
            guard case .held(let id) = interceptor.holdProcess(pid: child.processIdentifier, executablePath: "/bin/sleep") else {
                throw NSError(domain: "Could not hold test child", code: 1)
            }
            event.holdID = id
            return event
        }
        let firstHeld = try heldChild()
        let secondHeld = try heldChild()
        coordinator.ingestDetectedEvent(firstHeld)
        coordinator.ingestDetectedEvent(secondHeld)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 2)

        // Approving with `.forever` must resolve BOTH queued held events immediately and persist allowedSuspiciousFlags
        coordinator.allowEvent(secondHeld, duration: .forever, applyToAllVaults: false)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty, "Approving Always Trust must clear all queued held events matching the rule.")
        XCTAssertEqual(coordinator.trustRules.count, 1)
        XCTAssertTrue(coordinator.accessLog.allSatisfy { $0.verdict == .allowed })
        XCTAssertTrue(coordinator.trustRules[0].allowedSuspiciousFlags.contains("ELECTRON_RUN_AS_NODE"))

        // Verify a 3rd invocation with the same approved flag is immediately allowed by PolicyEngine without prompting
        let thirdActor = makeFlaggedDockerEvent(70166).actor
        let decision = PolicyEngine().evaluateFileAccess(
            actor: thirdActor,
            touchedPath: "\(tempRoot.path)/.docker/config.json",
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            homeDirectory: tempRoot.path
        )
        XCTAssertEqual(decision?.verdict, .allowed)
        XCTAssertEqual(decision?.threatKind, .trustedRule)

        // Verify legacy TrustRule JSON (without `allowedSuspiciousFlags` field) decodes cleanly with `[]`
        let legacyJSON = """
        {
          "id": "E621E1F8-C36C-495A-93FC-0C247A3E6E5F",
          "executablePath": "/usr/bin/curl",
          "processName": "curl",
          "requireValidSignature": false,
          "vaultID": "shell.ssh",
          "action": "Allow",
          "createdAt": 0
        }
        """.data(using: .utf8)!
        let decodedLegacy = try JSONDecoder().decode(TrustRule.self, from: legacyJSON)
        XCTAssertTrue(decodedLegacy.allowedSuspiciousFlags.isEmpty)
    }
}
