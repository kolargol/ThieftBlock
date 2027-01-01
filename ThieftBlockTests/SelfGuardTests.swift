import AppKit
import CoreGraphics
import Darwin
import Foundation
import XCTest
@testable import ThieftBlock

final class SelfGuardTests: XCTestCase {
    private var tempRoot: URL!
    private var shortSocketURL: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("tb-selfguard-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        tempRoot = base
        shortSocketURL = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("tbsg-\(UUID().uuidString.prefix(8)).sock")
    }

    override func tearDownWithError() throws {
        if let shortSocketURL {
            unlink(shortSocketURL.path)
        }
        if let tempRoot {
            try? FileManager.default.removeItem(at: tempRoot)
        }
        try super.tearDownWithError()
    }

    // MARK: - 1. AppleScript / AppleEvent `kAEQuitApplication` Shield

    func testAppleEventQuitBlocksExternalOsascriptWhileAllowingVerifiedLoginwindowLogout() {
        let keyQuitReason: AEKeyword = 0x7768_793F // 'why?'
        let reasonShutDown: OSType = 0x7368_7574   // 'shut' (kAEShutDown)
        let reasonReallyLogOut: OSType = 0x726C_676F // 'rlgo' (kAEReallyLogOut)

        // 1. External `osascript` quit (`tell application "ThieftBlock" to quit`) -> BLOCKED
        let osascriptQuit = NSAppleEventDescriptor(
            eventClass: SelfGuardManager.aeCoreEventClass,
            eventID: SelfGuardManager.aeQuitApplicationID,
            targetDescriptor: NSAppleEventDescriptor.currentProcess(),
            returnID: Int16(kAutoGenerateReturnID),
            transactionID: Int32(kAnyTransactionID)
        )
        XCTAssertEqual(
            SelfGuardManager.evaluateQuitAppleEvent(
                osascriptQuit,
                selfPID: 1000,
                senderPIDOverride: 42_424,
                executablePathLookup: { _ in "/usr/bin/osascript" },
                signatureLookup: { _, _ in
                    CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.osascript")
                }
            ),
            .blockExternalQuit(senderPID: 42_424)
        )

        // 2. Missing senderPID (`nil`) even with `kAEShutDown` / `kAEReallyLogOut` MUST fail closed -> BLOCKED
        let unattributedShutdown = NSAppleEventDescriptor(
            eventClass: SelfGuardManager.aeCoreEventClass,
            eventID: SelfGuardManager.aeQuitApplicationID,
            targetDescriptor: NSAppleEventDescriptor.currentProcess(),
            returnID: Int16(kAutoGenerateReturnID),
            transactionID: Int32(kAnyTransactionID)
        )
        unattributedShutdown.setParam(NSAppleEventDescriptor(typeCode: reasonShutDown), forKeyword: keyQuitReason)
        XCTAssertEqual(
            SelfGuardManager.evaluateQuitAppleEvent(unattributedShutdown, selfPID: 1000),
            .blockExternalQuit(senderPID: nil)
        )

        // 3. External process spoofing `kAEReallyLogOut` from `/usr/bin/osascript` or ad-hoc `loginwindow` -> BLOCKED
        let spoofedLogout = NSAppleEventDescriptor(
            eventClass: SelfGuardManager.aeCoreEventClass,
            eventID: SelfGuardManager.aeQuitApplicationID,
            targetDescriptor: NSAppleEventDescriptor.currentProcess(),
            returnID: Int16(kAutoGenerateReturnID),
            transactionID: Int32(kAnyTransactionID)
        )
        spoofedLogout.setParam(NSAppleEventDescriptor(typeCode: reasonReallyLogOut), forKeyword: keyQuitReason)

        XCTAssertEqual(
            SelfGuardManager.evaluateQuitAppleEvent(
                spoofedLogout,
                selfPID: 1000,
                senderPIDOverride: 42_425,
                executablePathLookup: { _ in "/usr/bin/osascript" },
                signatureLookup: { _, _ in
                    CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true)
                }
            ),
            .blockExternalQuit(senderPID: 42_425)
        )
        XCTAssertEqual(
            SelfGuardManager.evaluateQuitAppleEvent(
                spoofedLogout,
                selfPID: 1000,
                senderPIDOverride: 42_425,
                executablePathLookup: { _ in "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow" },
                signatureLookup: { _, _ in
                    CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: false, isAdHoc: true)
                }
            ),
            .blockExternalQuit(senderPID: 42_425)
        )

        // 4. Verified Apple Platform `loginwindow` during macOS logout/restart/shutdown -> ALLOWED
        for systemReason in [reasonReallyLogOut, reasonShutDown] {
            let realLogout = NSAppleEventDescriptor(
                eventClass: SelfGuardManager.aeCoreEventClass,
                eventID: SelfGuardManager.aeQuitApplicationID,
                targetDescriptor: NSAppleEventDescriptor.currentProcess(),
                returnID: Int16(kAutoGenerateReturnID),
                transactionID: Int32(kAnyTransactionID)
            )
            realLogout.setParam(NSAppleEventDescriptor(typeCode: systemReason), forKeyword: keyQuitReason)
            XCTAssertEqual(
                SelfGuardManager.evaluateQuitAppleEvent(
                    realLogout,
                    selfPID: 1000,
                    senderPIDOverride: 188,
                    executablePathLookup: { _ in "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow" },
                    signatureLookup: { _, _ in
                        CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.loginwindow")
                    }
                ),
                .allowSystemLogoutOrShutdown
            )
        }

        // 5. In-process `NSApp.terminate` self-delivery -> `.inProcessQuitRequest`
        let selfQuit = NSAppleEventDescriptor(
            eventClass: SelfGuardManager.aeCoreEventClass,
            eventID: SelfGuardManager.aeQuitApplicationID,
            targetDescriptor: NSAppleEventDescriptor.currentProcess(),
            returnID: Int16(kAutoGenerateReturnID),
            transactionID: Int32(kAnyTransactionID)
        )
        XCTAssertEqual(
            SelfGuardManager.evaluateQuitAppleEvent(selfQuit, selfPID: 1000, senderPIDOverride: 1000),
            .inProcessQuitRequest
        )
    }

    @MainActor
    func testScreenSharingHintRequiresPlatformIdentityAndNeverChangesEnforcement() throws {
        var actor = ProcessInfoRecord(pid: 17, ppid: 1,
            executablePath: "/System/Library/CoreServices/RemoteManagement/ScreensharingAgent.bundle/Contents/MacOS/ScreensharingAgent",
            processName: "ScreensharingAgent", codeSignature: CodeSignatureSummary(
                isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.screensharing.agent"))
        func message(_ lang: ResolvedLanguage) -> String {
            ProtectionCoordinator.blockedInputMessage(action: "Reduce protection", actor: actor, lang: lang)
        }
        XCTAssertTrue(message(.english).contains("Screen Sharing"))
        XCTAssertTrue(message(.polish).contains("Zmniejsz ochronę"))
        actor.codeSignature.isValid = false
        XCTAssertFalse(message(.english).contains("Screen Sharing"))
        actor.codeSignature.isValid = true
        actor.executablePath = "/tmp/ScreensharingAgent"
        XCTAssertFalse(message(.english).contains("Screen Sharing"))
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot, autoStartMonitoring: false)
        coordinator.recordSelfGuardTamperEvent(.syntheticUIInteraction(action: "Reduce protection", senderPID: nil))
        let event = try XCTUnwrap(coordinator.accessLog.first)
        XCTAssertEqual(event.intervention, .terminationBlocked)
        XCTAssertFalse(event.canManageFutureAccess)
    }

    @MainActor
    func testSelfGuardNoticesCannotChangePolicyOrBeMuted() throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot,
                                                autoStartMonitoring: false)
        let rules = coordinator.trustRules
        for kind in [SelfGuardTamperKind.posixSignal("SIGTERM"),
                     .unexpectedTerminationRecovery(previousPID: 456, summary: "exit", restoredFromBackup: false)] {
            coordinator.recordSelfGuardTamperEvent(kind)
            let event = try XCTUnwrap(coordinator.accessLog.first)
            XCTAssertTrue(event.isSelfGuardNotice)
            XCTAssertFalse(AlertActionState(event: event).hasAnyAllowAction)
            XCTAssertFalse(event.canMuteAlert)
            XCTAssertNil(coordinator.muteAlert(for: event, scope: .vault))
            XCTAssertNil(coordinator.muteAlert(for: event, scope: .targetPath))
            coordinator.allowEvent(event, duration: .forever)
            coordinator.denyAndKillEvent(event, createPermanentBlockRule: true)
            XCTAssertEqual(coordinator.trustRules, rules)
            XCTAssertTrue(coordinator.mutedAlerts.isEmpty)
        }
    }

    @MainActor
    func testRecoveryNoticeDistinguishesBackupAndUnknownCause() throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot,
                                                autoStartMonitoring: false)
        for restored in [false, true] {
            coordinator.recordSelfGuardTamperEvent(.unexpectedTerminationRecovery(
                previousPID: 456, summary: "exit", restoredFromBackup: restored))
            let event = try XCTUnwrap(coordinator.accessLog.first)
            XCTAssertTrue(event.isSelfGuardRecovery)
            XCTAssertEqual(event.selfGuardRecovery?.previousPID, 456)
            XCTAssertEqual(event.actor.pid, 0)
            XCTAssertEqual(event.localizedAlertHeadline(lang: .english), "Protection was interrupted")
            XCTAssertEqual(event.selfGuardMessage(.english).contains("verified backup"), restored)
            XCTAssertTrue(event.selfGuardMessage(.polish).contains("nieznana"))
            XCTAssertTrue(event.selfGuardMessage(.english).contains("undetected"))
        }
    }

    func testRecoveryTimingRequiresConfirmedMonitoringAndObservedExit() throws {
        let now = Date()
        var snapshot = MonitorSnapshot(enabled: true, processes: .running)
        var report = SelfGuardRecovery(previousPID: 456, restoredFromBackup: false,
                                       exitObservedAt: now.addingTimeInterval(-3), checkedAt: now,
                                       monitoring: .init(snapshot, mode: .armedHold))
        XCTAssertEqual(report.monitoring, .unconfirmed)
        XCTAssertNil(report.secondsToConfirmation)
        snapshot.lastScanInstant = .now
        snapshot.processes = .unknown
        XCTAssertEqual(SelfGuardRecovery.Monitoring(snapshot, mode: .armedHold), .unconfirmed)
        snapshot.processes = .running
        report.monitoring = .init(snapshot, mode: .armedHold)
        XCTAssertEqual(report.secondsToConfirmation, 3)
        XCTAssertEqual(try JSONDecoder().decode(SelfGuardRecovery.self, from: JSONEncoder().encode(report)), report)
        XCTAssertEqual(SelfGuardRecovery.Monitoring(snapshot, mode: .disabled), .disabled)
        XCTAssertEqual(SelfGuardRecovery.Monitoring(snapshot, mode: .watchOnly), .watchOnly)
        report.exitObservedAt = now.addingTimeInterval(1)
        XCTAssertNil(report.secondsToConfirmation)
        report.exitObservedAt = nil
        XCTAssertNil(report.secondsToConfirmation)
        snapshot.unavailableWatchers = 1
        XCTAssertEqual(SelfGuardRecovery.Monitoring(snapshot, mode: .strictStop), .degraded)
        let legacy = SelfGuardProtocol.UnexpectedExitRecord(pid: 456, timestamp: now,
                                                            exitSummary: "exit", restoredFromBackup: false)
        XCTAssertNil(try JSONDecoder().decode(SelfGuardProtocol.UnexpectedExitRecord.self,
                                               from: JSONEncoder().encode(legacy)).exitObservedAt)
    }

    // MARK: - 2. Accessibility (`AXPress`) & Synthetic `CGEventPost` Shield + Touch ID Gate

    @MainActor
    func testPhysicalHIDShieldAndTouchIDGateBlockSyntheticQuitDisarmAndDisable() async throws {
        // 1. Accessibility `AXPress` (`currentEvent == nil`) is rejected
        let axCheck = SelfGuardManager.verifyPhysicalUserEvent(nil)
        XCTAssertFalse(axCheck.authentic)
        XCTAssertNil(axCheck.syntheticSenderPID)

        // 2. Synthetic user-space `CGEvent` click carries our own process PID in `.eventSourceUnixProcessID` and is rejected + attributed!
        let cgClick = try XCTUnwrap(
            CGEvent(
                mouseEventSource: nil,
                mouseType: .leftMouseUp,
                mouseCursorPosition: CGPoint(x: 40, y: 40),
                mouseButton: .left
            )
        )
        let syntheticNSEvent = try XCTUnwrap(NSEvent(cgEvent: cgClick))
        let cgCheck = SelfGuardManager.verifyPhysicalUserEvent(syntheticNSEvent)
        XCTAssertFalse(cgCheck.authentic)
        XCTAssertEqual(cgCheck.syntheticSenderPID, getpid())

        // 3. Configure coordinator with Self-Guard enabled and test Quit / Disable / Off gates
        let fakePlist = tempRoot.appendingPathComponent("pro.thieftblock.selfguard.plist")
        let fakeBundle = tempRoot.appendingPathComponent("ThieftBlock.app", isDirectory: true)
        let fakeMacOS = fakeBundle.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeMacOS, withIntermediateDirectories: true)
        let fakeHelper = fakeMacOS.appendingPathComponent("thieftblock-guardd")
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: fakeHelper.path)

        final class AuthState: @unchecked Sendable {
            var allowOwnerAuth = false
            var privilegedCalls: [[String]] = []
        }
        let authState = AuthState()

        let manager = SelfGuardManager(
            socketPath: tempRoot.appendingPathComponent("missing.sock").path,
            daemonPlistPath: fakePlist.path,
            ownerAuthenticator: { _ in
                authState.allowOwnerAuth
                    ? .success(())
                    : .failure(.authenticationFailed("Biometric check rejected"))
            },
            privilegedRunner: { argv in
                authState.privilegedCalls.append(argv)
                if argv.contains("--install-daemon") {
                    try? Data("plist".utf8).write(to: fakePlist)
                } else if argv.contains("--uninstall-daemon") {
                    try? FileManager.default.removeItem(at: fakePlist)
                }
                return .success(())
            }
        )
        defer { manager.deactivateInProcessShields() }

        let storageDir = tempRoot.appendingPathComponent("storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            selfGuardManager: manager,
            autoStartMonitoring: false
        )

        // Enable Self-Guard
        await coordinator.setSelfGuardEnabled(
            true,
            requirePhysicalHID: false,
            appBundleURL: fakeBundle,
            helperExecutableURL: fakeHelper
        )
        XCTAssertTrue(coordinator.selfGuardEnabled)
        XCTAssertTrue(manager.areInProcessShieldsActive)
        XCTAssertEqual(authState.privilegedCalls.count, 1)

        // Verify Self-Guard state persists across restart in HMAC-signed config
        let reloaded = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            selfGuardManager: manager,
            autoStartMonitoring: false
        )
        XCTAssertTrue(reloaded.selfGuardEnabled)
        XCTAssertTrue(reloaded.confirmBeforeQuit)

        // Synthetic Accessibility (`nil`) attempt to turn Self-Guard OFF -> blocked & logged!
        authState.allowOwnerAuth = true
        await coordinator.setSelfGuardEnabled(
            false,
            triggerEvent: nil,
            requirePhysicalHID: true,
            appBundleURL: fakeBundle,
            helperExecutableURL: fakeHelper
        )
        XCTAssertTrue(coordinator.selfGuardEnabled, "Accessibility AXPress (nil event) must not disable Self-Guard")
        XCTAssertTrue(coordinator.accessLog.contains {
            $0.detectionLayer == "Self-Guard" && $0.intervention == .terminationBlocked && $0.operation.contains("Disable Self-Guard")
        })

        // Synthetic `CGEvent` click attempting to Quit -> blocked & attributes sender PID (`getpid()`)!
        var didTerminate = false
        coordinator.beginInteractiveQuitFlow(
            triggerEvent: syntheticNSEvent,
            requirePhysicalHID: true,
            confirmationPrompt: { true },
            terminateHandler: { didTerminate = true }
        )
        XCTAssertFalse(didTerminate)
        XCTAssertFalse(coordinator.isAuthorizedQuitApproved)
        XCTAssertTrue(coordinator.accessLog.contains {
            $0.detectionLayer == "Self-Guard"
                && $0.intervention == .terminationBlocked
                && $0.operation.contains("Quit ThieftBlock")
                && $0.actor.pid == getpid()
        })

        // Synthetic `CGEvent` click attempting to disarm Global Mode -> Off -> blocked!
        for isTray in [false, true] {
            for mode in [VaultProtectionMode.disabled, .watchOnly] {
                coordinator.requestGlobalProtectionModeChange(mode, triggerEvent: syntheticNSEvent,
                                                               allowVerifiedMenuSession: isTray)
                XCTAssertEqual(coordinator.globalMode, .armedHold)
            }
        }
        let vault = try XCTUnwrap(coordinator.vaults.first { $0.id == "shell.ssh" })
        coordinator.setVaultMode(vaultID: vault.id, mode: .strictStop)
        for weaker in [VaultProtectionMode.armedHold, .watchOnly, .disabled] {
            coordinator.setVaultMode(vaultID: vault.id, mode: weaker, triggerEvent: syntheticNSEvent)
            XCTAssertEqual(coordinator.vaults.first { $0.id == vault.id }?.mode, .strictStop)
        }
        XCTAssertTrue(coordinator.addCustomVault(name: "Test", path: tempRoot.appendingPathComponent("protected").path,
                                                  allowedExecutables: []))
        let custom = try XCTUnwrap(coordinator.vaults.first { $0.category == .custom })
        coordinator.removeCustomVault(id: custom.id)
        XCTAssertTrue(coordinator.vaults.contains(custom))

        let request = AccessEvent(actor: ProcessInfoRecord(pid: 47001, executablePath: "/usr/bin/ssh",
            processName: "ssh", codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true)),
            vaultID: vault.id, vaultName: vault.name, vaultCategory: vault.category, touchedPath: "SSH_AUTH_SOCK",
            verdict: .held, threatKind: .sshAgentAbuse, reason: "Test", intervention: .exited)
        coordinator.ingestDetectedEvent(request)
        let before = coordinator.trustRules
        for duration in [RuleDuration.once, .fiveMinutes, .forever] {
            coordinator.allowEvent(request, duration: duration, triggerEvent: syntheticNSEvent)
            coordinator.allowEvent(request, duration: duration)
        }
        XCTAssertEqual(coordinator.trustRules, before)
        XCTAssertTrue(coordinator.accessLog.contains { $0.operation == "synthetic UI (Approve access)" })
        coordinator.testPhysicalInputVerified = true
        authState.allowOwnerAuth = false
        coordinator.allowEvent(request, duration: .forever)
        for _ in 0..<50 where coordinator.lastSelfGuardError == nil {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertNotNil(coordinator.lastSelfGuardError)
        XCTAssertEqual(coordinator.trustRules, before)
        coordinator.allowEvent(request, duration: .once)
        XCTAssertEqual(coordinator.trustRules.first?.remainingUses, 1)
        authState.allowOwnerAuth = true
        coordinator.setVaultMode(vaultID: vault.id, mode: .armedHold)
        for _ in 0..<50 where coordinator.vaults.first(where: { $0.id == vault.id })?.mode != .armedHold {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(coordinator.vaults.first { $0.id == vault.id }?.mode, .armedHold)
        authState.allowOwnerAuth = false
        coordinator.requestGlobalProtectionModeChange(.disabled)
        for _ in 0..<50 where coordinator.lastSelfGuardError == nil {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertNotNil(coordinator.lastSelfGuardError)
        XCTAssertEqual(coordinator.globalMode, .armedHold)

        // Failed Touch ID check blocks Quit even when confirmation dialog is accepted
        authState.allowOwnerAuth = false
        coordinator.beginInteractiveQuitFlow(
            triggerEvent: nil,
            requirePhysicalHID: false,
            confirmationPrompt: { true },
            terminateHandler: { didTerminate = true }
        )
        try await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertFalse(didTerminate)
        XCTAssertFalse(coordinator.isAuthorizedQuitApproved)

        // Successful Touch ID check authorizes Quit cleanly
        authState.allowOwnerAuth = true
        coordinator.beginInteractiveQuitFlow(
            triggerEvent: nil,
            requirePhysicalHID: false,
            confirmationPrompt: { true },
            terminateHandler: { didTerminate = true }
        )
        for _ in 0..<20 where !didTerminate {
            try await Task.sleep(nanoseconds: 30_000_000)
        }
        XCTAssertTrue(didTerminate)
        XCTAssertTrue(coordinator.isAuthorizedQuitApproved)

        coordinator.requestGlobalProtectionModeChange(.disabled)
        for _ in 0..<50 where coordinator.globalMode != .disabled {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(coordinator.globalMode, .disabled)

        // Authorized Disable cleanly uninstalls daemon & deactivates signal shields
        await coordinator.setSelfGuardEnabled(
            false,
            requirePhysicalHID: false,
            appBundleURL: fakeBundle,
            helperExecutableURL: fakeHelper
        )
        XCTAssertFalse(coordinator.selfGuardEnabled)
        XCTAssertFalse(manager.areInProcessShieldsActive)
        XCTAssertFalse(FileManager.default.fileExists(atPath: fakePlist.path))
    }

    // MARK: - 3. In-Process POSIX Signal Interception (`SIGHUP`, `SIGUSR1`, `SIGTSTP`) & Root Staging Script (`CWE-367`)

    func testInProcessSignalShieldInterceptsTerminationAndJobStopSignalsCWE693() async throws {
        let manager = SelfGuardManager(socketPath: tempRoot.appendingPathComponent("none.sock").path)
        defer { manager.deactivateInProcessShields() }

        let gotHup = expectation(description: "Intercepted SIGHUP")
        let gotUsr1 = expectation(description: "Intercepted SIGUSR1")
        let gotTstp = expectation(description: "Intercepted SIGTSTP")
        manager.onTamperDetected = { kind in
            switch kind {
            case .posixSignal("SIGHUP"): gotHup.fulfill()
            case .posixSignal("SIGUSR1"): gotUsr1.fulfill()
            case .posixSignal("SIGTSTP"): gotTstp.fulfill()
            default: break
            }
        }
        manager.activateInProcessShields()
        XCTAssertEqual(kill(getpid(), SIGHUP), 0)
        XCTAssertEqual(kill(getpid(), SIGUSR1), 0)
        XCTAssertEqual(kill(getpid(), SIGTSTP), 0)
        await fulfillment(of: [gotHup, gotUsr1, gotTstp], timeout: 2.0)
        XCTAssertFalse(ProcessInterceptor.shared.isProcessSuspended(pid: getpid()))
        manager.deactivateInProcessShields()
    }

    func testRootStagedInstallScriptPinsSHA256AndCodesignInsideRootDirectoryCWE367() {
        let digest = String(repeating: "a9", count: 32)
        let script = SelfGuardManager.buildRootStagedExecutionScript(
            argv: ["/Applications/ThieftBlock's Copy.app/Contents/MacOS/thieftblock-guardd", "--install-daemon", "--console-uid", "501"],
            expectedHelperSHA256: digest,
            requireAppleTeamCodesign: true
        )
        XCTAssertTrue(script.contains("umask 077"))
        XCTAssertTrue(script.contains("/bin/mkdir -m 0700 \"$STAGE\""))
        XCTAssertTrue(script.contains("/usr/sbin/chown 0:0 \"$STAGE/thieftblock-guardd\""))
        XCTAssertTrue(script.contains("[ \"$ACTUAL_HASH\" = '\(digest)' ]"))
        XCTAssertTrue(script.contains("/usr/bin/codesign --verify --strict -R="))
        XCTAssertTrue(script.contains("74K56878JF"))
        XCTAssertTrue(script.contains("\"$STAGE/thieftblock-guardd\" '--install-daemon' '--console-uid' '501'"))

        // Spoofed `/tmp/thieftblock-guardd` must never gain ProcessInterceptor signal immunity, while root-owned installed path does
        XCTAssertFalse(ProcessInterceptor.isProtectedSystemExecutable("/tmp/thieftblock-guardd", rootOwnershipVerifier: { _ in true }))
        XCTAssertTrue(
            ProcessInterceptor.isProtectedSystemExecutable(
                SelfGuardProtocol.installedDaemonBinaryPath,
                rootOwnershipVerifier: { $0 == SelfGuardProtocol.installedDaemonBinaryPath }
            )
        )
        XCTAssertFalse(
            ProcessInterceptor.isProtectedSystemExecutable(
                SelfGuardProtocol.installedDaemonBinaryPath,
                rootOwnershipVerifier: { _ in false }
            )
        )
    }

    // MARK: - 4. Live `thieftblock-guardd` Watchdog: `SIGKILL` + Deleted Binary Restore + `LOCAL_PEERTOKEN` Auth + Clean Quit

    func testLiveGuardDaemonSurvivesSIGKILLRestoresDeletedBinaryRejectsRogueSocketPeerAndHonorsAuthorizedQuit() async throws {
        let guardHelperURL = Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS/thieftblock-guardd", isDirectory: false)
        XCTAssertTrue(
            FileManager.default.isExecutableFile(atPath: guardHelperURL.path),
            "Expected embedded helper at \(guardHelperURL.path)"
        )

        // Compile a tiny C monitored target executable that registers with `thieftblock-guardd` over the UNIX socket on launch
        let targetSrc = tempRoot.appendingPathComponent("dummy_target.c")
        let targetBin = tempRoot.appendingPathComponent("dummy_target")
        try """
        #include <stdio.h>
        #include <string.h>
        #include <sys/socket.h>
        #include <sys/un.h>
        #include <unistd.h>

        int main(int argc, char **argv) {
            if (argc > 1) {
                int fd = socket(AF_UNIX, SOCK_STREAM, 0);
                if (fd >= 0) {
                    struct sockaddr_un addr;
                    memset(&addr, 0, sizeof(addr));
                    addr.sun_family = AF_UNIX;
                    strncpy(addr.sun_path, argv[1], sizeof(addr.sun_path) - 1);
                    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                        const char *msg = "{\\"command\\":\\"register\\"}\\n";
                        (void)write(fd, msg, strlen(msg));
                        char buf[512];
                        (void)read(fd, buf, sizeof(buf));
                    }
                    close(fd);
                }
            }
            sleep(30);
            return 0;
        }
        """.write(to: targetSrc, atomically: true, encoding: .utf8)

        let clang = Process()
        clang.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        clang.arguments = [targetSrc.path, "-o", targetBin.path]
        try clang.run()
        clang.waitUntilExit()
        XCTAssertEqual(clang.terminationStatus, 0)

        let daemonRoot = tempRoot.appendingPathComponent("guard_state", isDirectory: true)
        let socketPath = shortSocketURL.path
        let testHostExec = try XCTUnwrap(Bundle.main.executablePath)

        // Start real `thieftblock-guardd` watching `dummy_target` and allowing ONLY `dummy_target` + our test host executable
        let daemonProc = Process()
        daemonProc.executableURL = guardHelperURL
        daemonProc.arguments = [
            "--test-root", daemonRoot.path,
            "--socket", socketPath,
            "--app-bundle", targetBin.path,
            "--allow-client", testHostExec
        ]
        daemonProc.standardInput = FileHandle.nullDevice
        daemonProc.standardOutput = FileHandle.nullDevice
        daemonProc.standardError = FileHandle.nullDevice
        try daemonProc.run()
        let daemonPID = daemonProc.processIdentifier

        let client = SelfGuardManager(socketPath: socketPath)
        var latestSpawnedPID: Int32 = 0
        defer {
            if daemonPID > 1 {
                _ = kill(daemonPID, SIGKILL)
                for _ in 0..<40 where daemonProc.isRunning {
                    usleep(5_000)
                }
            }
            if latestSpawnedPID > 1 {
                _ = kill(latestSpawnedPID, SIGKILL)
            }
        }

        // Wait for `thieftblock-guardd` to bootstrap & launch the initial `dummy_target`
        var initialPID: Int32 = 0
        for _ in 0..<40 {
            if let resp = client.sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status)),
               resp.ok, resp.monitoring, resp.monitoredPID > 1 {
                initialPID = resp.monitoredPID
                latestSpawnedPID = initialPID
                break
            }
            try await Task.sleep(nanoseconds: 60_000_000)
        }
        XCTAssertGreaterThan(initialPID, 1, "thieftblock-guardd must launch and monitor dummy_target")

        // Attack 1: Unapproved external process (`/usr/bin/python3`) tries to spoof `prepare_quit` over the socket!
        let rogueOut = Pipe()
        let rogueProc = Process()
        rogueProc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        rogueProc.arguments = [
            "-c",
            """
            import socket, sys
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(sys.argv[1])
            s.sendall(b'{"command":"prepare_quit"}\\n')
            print(s.recv(1024).decode('utf-8'), end='')
            """,
            socketPath
        ]
        rogueProc.standardOutput = rogueOut
        try rogueProc.run()
        rogueProc.waitUntilExit()
        let rogueReply = String(data: rogueOut.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        XCTAssertTrue(
            rogueReply.contains("unauthorized_peer"),
            "Kernel LOCAL_PEERTOKEN check must reject unapproved caller /usr/bin/python3; got: \(rogueReply)"
        )

        // Attack 2: Delete `dummy_target` binary from disk AND kill -9 (`SIGKILL`) the monitored process!
        try FileManager.default.removeItem(at: targetBin)
        XCTAssertFalse(FileManager.default.fileExists(atPath: targetBin.path))
        // Simulate transient loss of the recovery volume. Wait for a recorded failure
        // before restoring it, so success requires a second recovery attempt.
        let backup = daemonRoot.appendingPathComponent("Backup/TargetBin")
        let unavailable = daemonRoot.appendingPathComponent("unavailable")
        try FileManager.default.moveItem(at: backup, to: unavailable)
        XCTAssertEqual(kill(initialPID, SIGKILL), 0)
        var sawRecoveryFailure = false
        for _ in 0..<60 {
            if let status = client.sendIPCRequest(.init(command: .status)),
               status.error == "backup_unavailable" && !status.monitoring {
                sawRecoveryFailure = true
                break
            }
            try await Task.sleep(nanoseconds: 40_000_000)
        }
        XCTAssertTrue(sawRecoveryFailure)
        try FileManager.default.moveItem(at: unavailable, to: backup)

        var relaunchedPID: Int32 = 0
        var unexpectedRecord: SelfGuardProtocol.UnexpectedExitRecord?
        for _ in 0..<50 {
            if let resp = client.sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status)),
               resp.ok, resp.monitoring, resp.monitoredPID > 1, resp.monitoredPID != initialPID {
                relaunchedPID = resp.monitoredPID
                latestSpawnedPID = relaunchedPID
                unexpectedRecord = resp.lastUnexpectedExit
                break
            }
            try await Task.sleep(nanoseconds: 60_000_000)
        }
        XCTAssertGreaterThan(relaunchedPID, 1, "thieftblock-guardd must restore deleted binary from Backup/ and relaunch after SIGKILL")
        XCTAssertNotEqual(relaunchedPID, initialPID)
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: targetBin.path), "Deleted binary must be restored from Backup/")
        let record = try XCTUnwrap(unexpectedRecord)
        XCTAssertLessThanOrEqual(try XCTUnwrap(record.exitObservedAt), record.timestamp)
        XCTAssertEqual(unexpectedRecord?.pid, initialPID)
        XCTAssertEqual(unexpectedRecord?.restoredFromBackup, true)
        XCTAssertTrue(client.acknowledgeUnexpectedExit())

        // Verify that a non-monitored PID (even from an allowed binary) cannot issue `prepare_quit` for `relaunchedPID`
        let mismatchedQuit = client.sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .prepareQuit))
        XCTAssertEqual(mismatchedQuit?.ok, false)
        XCTAssertEqual(mismatchedQuit?.error, "not_active_monitored_instance")

        // Now register our own test-host PID as the active monitored instance and verify authorized `prepare_quit` pauses supervision!
        let selfReg = try XCTUnwrap(client.registerActiveInstance(appBundlePath: targetBin.path))
        XCTAssertTrue(selfReg.ok)
        XCTAssertEqual(selfReg.monitoredPID, getpid())
        if relaunchedPID > 1 {
            _ = kill(relaunchedPID, SIGKILL)
        }

        XCTAssertTrue(client.prepareAuthorizedQuit())
        let pausedStatus = try XCTUnwrap(client.sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status)))
        XCTAssertTrue(pausedStatus.pausedUntilNextLaunch)
    }

    func testLiveGuardDaemonUnfreezesSIGSTOPSurvivesSlowlorisSocketFloodAndFallsBackWhenDirReadOnly() async throws {
        let guardHelperURL = Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS/thieftblock-guardd", isDirectory: false)
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: guardHelperURL.path))

        let appDir = tempRoot.appendingPathComponent("locked_dir", isDirectory: true)
        try FileManager.default.createDirectory(at: appDir, withIntermediateDirectories: true)
        defer { _ = chmod(appDir.path, 0o700) }

        let targetSrc = tempRoot.appendingPathComponent("dummy_freeze.c")
        let targetBin = appDir.appendingPathComponent("dummy_freeze_target")
        try """
        #include <unistd.h>
        int main(void) {
            sleep(30);
            return 0;
        }
        """.write(to: targetSrc, atomically: true, encoding: .utf8)

        let clang = Process()
        clang.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        clang.arguments = [targetSrc.path, "-o", targetBin.path]
        try clang.run()
        clang.waitUntilExit()
        XCTAssertEqual(clang.terminationStatus, 0)

        let daemonRoot = tempRoot.appendingPathComponent("guard_abuse_state", isDirectory: true)
        let socketPath = shortSocketURL.path
        let testHostExec = try XCTUnwrap(Bundle.main.executablePath)
        let backupExecPath = daemonRoot.appendingPathComponent("Backup/TargetBin").path

        let daemonProc = Process()
        daemonProc.executableURL = guardHelperURL
        daemonProc.arguments = [
            "--test-root", daemonRoot.path,
            "--socket", socketPath,
            "--app-bundle", targetBin.path,
            "--allow-client", testHostExec,
            "--allow-client", backupExecPath
        ]
        daemonProc.standardInput = FileHandle.nullDevice
        daemonProc.standardOutput = FileHandle.nullDevice
        daemonProc.standardError = FileHandle.nullDevice
        try daemonProc.run()
        let daemonPID = daemonProc.processIdentifier

        let client = SelfGuardManager(socketPath: socketPath)
        var trackedPIDs: Set<Int32> = []
        var slowlorisFDs: [Int32] = []
        defer {
            for fd in slowlorisFDs where fd >= 0 { close(fd) }
            if daemonPID > 1 {
                _ = kill(daemonPID, SIGKILL)
                for _ in 0..<40 where daemonProc.isRunning {
                    usleep(5_000)
                }
            }
            _ = chmod(appDir.path, 0o700)
            for pid in trackedPIDs where pid > 1 { _ = kill(pid, SIGKILL) }
        }

        var initialPID: Int32 = 0
        for _ in 0..<40 {
            if let resp = client.sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status)),
               resp.ok, resp.monitoring, resp.monitoredPID > 1 {
                initialPID = resp.monitoredPID
                trackedPIDs.insert(initialPID)
                break
            }
            try await Task.sleep(nanoseconds: 60_000_000)
        }
        XCTAssertGreaterThan(initialPID, 1)

        // Abuse 1 (`CWE-693`): Attacker sends uncaught `SIGSTOP` (`kill -STOP`) to freeze the protected process without killing it!
        XCTAssertEqual(kill(initialPID, SIGSTOP), 0)
        var unfrozen = false
        for _ in 0..<30 {
            try await Task.sleep(nanoseconds: 60_000_000)
            if let resp = client.sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status)),
               resp.unfrozenStopAttempts >= 1,
               !ProcessInterceptor.shared.isProcessSuspended(pid: initialPID) {
                unfrozen = true
                break
            }
        }
        XCTAssertTrue(unfrozen, "thieftblock-guardd must detect BSD SSTOP and immediately unfreeze the process via SIGCONT")

        // Abuse 2 (`CWE-400`): Attacker opens 10 idle slowloris UNIX socket connections AND `chmod 0500`s `appDir` after deleting `targetBin`,
        // then sends `SIGKILL` to `initialPID`!
        try FileManager.default.removeItem(at: targetBin)
        XCTAssertEqual(chmod(appDir.path, 0o500), 0)

        for _ in 0..<10 {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            if fd >= 0 {
                var addr = sockaddr_un()
                addr.sun_family = sa_family_t(AF_UNIX)
                let utf8 = Array(socketPath.utf8)
                withUnsafeMutableBytes(of: &addr.sun_path) { buf in
                    for idx in 0..<utf8.count { buf[idx] = utf8[idx] }
                    buf[utf8.count] = 0
                }
                let rc = withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
                    }
                }
                if rc == 0 {
                    slowlorisFDs.append(fd)
                } else {
                    close(fd)
                }
            }
        }

        // Watchdog queue must NOT be stalled by slowloris connections, and must fall back to launching `Backup/TargetBin` directly!
        XCTAssertEqual(kill(initialPID, SIGKILL), 0)
        var fallbackPID: Int32 = 0
        for _ in 0..<45 {
            try await Task.sleep(nanoseconds: 70_000_000)
            // Free slowloris slots partway or verify watchdog already spawned fallbackPID even while slowloris connections sit idle!
            var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            let count = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
            if count > 0 {
                var pids = [Int32](repeating: 0, count: Int(count) / 4 + 16)
                let bytes = pids.withUnsafeMutableBytes { proc_listpids(UInt32(PROC_ALL_PIDS), 0, $0.baseAddress, Int32($0.count)) }
                for idx in 0..<max(0, Int(bytes) / 4) {
                    let cand = pids[idx]
                    if cand > 1, cand != initialPID, proc_pidpath(cand, &pathBuf, UInt32(pathBuf.count)) > 0 {
                        let p = String(cString: pathBuf)
                        if p.hasSuffix("/Backup/TargetBin") {
                            fallbackPID = cand
                            trackedPIDs.insert(cand)
                            break
                        }
                    }
                }
            }
            if fallbackPID > 1 { break }
        }
        XCTAssertGreaterThan(
            fallbackPID,
            1,
            "Even under 10 concurrent slowloris socket connections and a read-only parent directory, guardd must launch from immutable Backup/"
        )
    }

    // MARK: - 5. Manual Finder Upgrade Backup Sync, Anti-Downgrade Floor (`CWE-494`), & Daemon Self-Upgrade

    func testSelfGuardHealthRequiresThisProcessAndVerifiedBackup() {
        var status = SelfGuardProtocol.IPCResponse(ok: true, monitoring: true, monitoredPID: 101, hasVerifiedBackup: true)
        func health() -> SelfGuardDaemonStatus { SelfGuardManager.health(for: status, expectedPID: 101) }
        XCTAssertTrue(health().isHealthyActive)
        status.monitoring = false
        XCTAssertFalse(health().isHealthyActive)
        status.monitoring = true
        status.monitoredPID = 102
        XCTAssertFalse(health().isHealthyActive)
        status.monitoredPID = 101
        status.error = "helper_upgrade_failed"
        XCTAssertFalse(health().isHealthyActive)
        status.error = nil
        status.hasVerifiedBackup = false
        XCTAssertFalse(health().isHealthyActive)
        status.pausedUntilNextLaunch = true
        XCTAssertEqual(health(), .pausedUntilNextLaunch(hasVerifiedBackup: false))
    }

    func testGuardBundleVersionComparisonAndCodecCWE494() throws {
        let v130 = try XCTUnwrap(SelfGuardProtocol.GuardBundleVersion(shortVersion: "1.3.0", buildString: "90"))
        let v170 = try XCTUnwrap(SelfGuardProtocol.GuardBundleVersion(shortVersion: "v1.7.0", buildString: "132"))
        let v171b10 = try XCTUnwrap(SelfGuardProtocol.GuardBundleVersion(shortVersion: "1.7.1", buildString: "10"))
        let v171b11 = try XCTUnwrap(SelfGuardProtocol.GuardBundleVersion(shortVersion: "1.7.1-rc1", buildString: "11"))
        let v172b1 = try XCTUnwrap(SelfGuardProtocol.GuardBundleVersion(shortVersion: "1.7.2", buildString: "1"))

        XCTAssertLessThan(v130, v170)
        XCTAssertLessThan(v170, v171b10)
        XCTAssertLessThan(v171b10, v171b11)
        XCTAssertEqual(v171b11, SelfGuardProtocol.GuardBundleVersion(major: 1, minor: 7, patch: 1, build: 11))
        // Higher semantic version wins even when CFBundleVersion resets to 1
        XCTAssertGreaterThan(v172b1, v171b11)
        let missingBuild = SelfGuardProtocol.GuardBundleVersion(major: 1, minor: 7, patch: 1)
        XCTAssertLessThan(missingBuild, v171b10)
        XCTAssertFalse(SelfGuardProtocol.permitsHelper(missingBuild, release: missingBuild, installed: nil, bytesChanged: true))
        XCTAssertFalse(SelfGuardProtocol.permitsHelper(v171b10, release: v172b1, installed: v170, bytesChanged: true))
        XCTAssertFalse(SelfGuardProtocol.permitsHelper(v171b11, release: v171b11, installed: v171b11, bytesChanged: true))
        XCTAssertFalse(SelfGuardProtocol.permitsHelper(v171b10, release: v171b10, installed: v171b11, bytesChanged: true))
        XCTAssertTrue(SelfGuardProtocol.permitsHelper(v172b1, release: v172b1, installed: v171b11, bytesChanged: true))

        let plistParsed = try XCTUnwrap(
            SelfGuardProtocol.GuardBundleVersion(infoPlist: [
                "CFBundleShortVersionString": "1.8.0",
                "CFBundleVersion": "140"
            ])
        )
        XCTAssertEqual(plistParsed, SelfGuardProtocol.GuardBundleVersion(major: 1, minor: 8, patch: 0, build: 140))

        let state = SelfGuardProtocol.PersistedDaemonState(
            monitoredAppPath: "/Applications/ThieftBlock.app",
            consoleUID: 501,
            minimumAllowedVersion: v172b1
        )
        let data = try JSONEncoder().encode(state)
        let decoded = try JSONDecoder().decode(SelfGuardProtocol.PersistedDaemonState.self, from: data)
        XCTAssertEqual(decoded.minimumAllowedVersion, v172b1)
    }

    func testLiveBundleManualUpgradeRefreshesBackupBlocksDowngradesAndSelfUpgradesDaemonBinary() async throws {
        let guardHelperURL = Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS/thieftblock-guardd", isDirectory: false)
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: guardHelperURL.path))

        let appsDir = tempRoot.appendingPathComponent("Apps", isDirectory: true)
        try FileManager.default.createDirectory(at: appsDir, withIntermediateDirectories: true)
        let appBundleURL = appsDir.appendingPathComponent("ThieftBlock.app", isDirectory: true)

        let helperV2Src = tempRoot.appendingPathComponent("helper_v2.c")
        let helperV2Bin = tempRoot.appendingPathComponent("helper_v2_bin")
        try """
        int main(void) { return 0; }
        """.write(to: helperV2Src, atomically: true, encoding: .utf8)
        do {
            let cc = Process()
            cc.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
            cc.arguments = ["-DHELPER_TAG=2", helperV2Src.path, "-o", helperV2Bin.path]
            cc.standardInput = FileHandle.nullDevice
            cc.standardOutput = FileHandle.nullDevice
            cc.standardError = FileHandle.nullDevice
            try cc.run()
            while cc.isRunning { usleep(5_000) }
            XCTAssertEqual(cc.terminationStatus, 0)
        }

        // Helper builder that materializes a complete `.app` bundle layout with compiled main binary, Info.plist, and optional helper
        func writeAppBundle(
            at bundleURL: URL,
            shortVersion: String,
            buildNumber: String,
            markerTag: String,
            helperSourceURL: URL?
        ) throws {
            let fm = FileManager.default
            let stagingBundle = tempRoot.appendingPathComponent("build-\(UUID().uuidString.prefix(8)).app", isDirectory: true)
            let contentsURL = stagingBundle.appendingPathComponent("Contents", isDirectory: true)
            let macOSURL = contentsURL.appendingPathComponent("MacOS", isDirectory: true)
            try fm.createDirectory(at: macOSURL, withIntermediateDirectories: true)

            let plistDict: [String: Any] = [
                "CFBundleIdentifier": "pro.thieftblock.macos",
                "CFBundleName": "ThieftBlock",
                "CFBundleExecutable": "ThieftBlock",
                "CFBundleShortVersionString": shortVersion,
                "CFBundleVersion": buildNumber
            ]
            let plistData = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .xml, options: 0)
            try plistData.write(to: contentsURL.appendingPathComponent("Info.plist"))

            let sentinelPath = tempRoot.appendingPathComponent("done-\(markerTag)").path
            let mainSrc = tempRoot.appendingPathComponent("app_\(markerTag).c")
            try """
            #include <fcntl.h>
            #include <stdio.h>
            #include <string.h>
            #include <sys/socket.h>
            #include <sys/un.h>
            #include <unistd.h>
            const char *TB_VERSION_MARKER = "\(markerTag)";
            int main(int argc, char **argv) {
                if (argc > 1) {
                    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
                    if (fd >= 0) {
                        struct sockaddr_un addr;
                        memset(&addr, 0, sizeof(addr));
                        addr.sun_family = AF_UNIX;
                        strncpy(addr.sun_path, argv[1], sizeof(addr.sun_path) - 1);
                        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                            const char *msg = "{\\"command\\":\\"register\\"}\\n";
                            (void)write(fd, msg, strlen(msg));
                            char buf[512];
                            (void)read(fd, buf, sizeof(buf));
                        }
                        close(fd);
                    }
                }
                int sfd = open("\(sentinelPath)", O_CREAT | O_WRONLY | O_TRUNC, 0600);
                if (sfd >= 0) close(sfd);
                sleep(30);
                return TB_VERSION_MARKER[0] == 0;
            }
            """.write(to: mainSrc, atomically: true, encoding: .utf8)

            let mainExecURL = macOSURL.appendingPathComponent("ThieftBlock")
            let cc = Process()
            cc.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
            cc.arguments = [mainSrc.path, "-o", mainExecURL.path]
            cc.standardInput = FileHandle.nullDevice
            cc.standardOutput = FileHandle.nullDevice
            cc.standardError = FileHandle.nullDevice
            try cc.run()
            while cc.isRunning { usleep(5_000) }
            XCTAssertEqual(cc.terminationStatus, 0)

            if let helperSourceURL {
                let dstHelper = macOSURL.appendingPathComponent("thieftblock-guardd")
                try fm.copyItem(at: helperSourceURL, to: dstHelper)
                _ = chmod(dstHelper.path, 0o755)
            }

            if fm.fileExists(atPath: bundleURL.path) {
                try fm.removeItem(at: bundleURL)
            }
            try fm.moveItem(at: stagingBundle, to: bundleURL)
        }

        func readBundleVersion(_ bundleURL: URL) -> String? {
            let plistURL = bundleURL.appendingPathComponent("Contents/Info.plist")
            guard let data = try? Data(contentsOf: plistURL),
                  let dict = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any] else {
                return nil
            }
            return dict["CFBundleShortVersionString"] as? String
        }

        // Initial install: v1.7.1 (build 10) with helper v1
        try writeAppBundle(
            at: appBundleURL,
            shortVersion: "1.7.1",
            buildNumber: "10",
            markerTag: "MARKER_171",
            helperSourceURL: guardHelperURL
        )

        let nestedHelper = "Contents/MacOS/thieftblock-guardd"
        XCTAssertEqual(chmod(appBundleURL.appendingPathComponent(nestedHelper).path, 0o777), 0)
        XCTAssertEqual(chmod(appBundleURL.appendingPathComponent("Contents/Info.plist").path, 0o666), 0)
        let daemonRoot = tempRoot.appendingPathComponent("guard_update_state", isDirectory: true)
        try FileManager.default.createDirectory(at: daemonRoot, withIntermediateDirectories: true)
        let installedHelperCopy = daemonRoot.appendingPathComponent("thieftblock-guardd")
        try FileManager.default.copyItem(at: guardHelperURL, to: installedHelperCopy)
        _ = chmod(installedHelperCopy.path, 0o755)
        let initialHelperSHA = try XCTUnwrap(CodeSignatureInspector.sha256Hex(forFileAt: installedHelperCopy.path))
        let helperV2SHA = try XCTUnwrap(CodeSignatureInspector.sha256Hex(forFileAt: helperV2Bin.path))
        XCTAssertNotEqual(initialHelperSHA, helperV2SHA)

        let socketPath = shortSocketURL.path
        let testHostExec = try XCTUnwrap(Bundle.main.executablePath)
        let backupBundleURL = daemonRoot.appendingPathComponent("Backup/ThieftBlock.app", isDirectory: true)
        let stateFileURL = daemonRoot.appendingPathComponent("state.json")

        let daemonProc = Process()
        daemonProc.executableURL = guardHelperURL
        daemonProc.arguments = [
            "--test-root", daemonRoot.path,
            "--socket", socketPath,
            "--app-bundle", appBundleURL.path,
            "--installed-helper", installedHelperCopy.path,
            "--exit-on-self-upgrade",
            "--allow-client", testHostExec
        ]
        daemonProc.standardInput = FileHandle.nullDevice
        daemonProc.standardOutput = FileHandle.nullDevice
        daemonProc.standardError = FileHandle.nullDevice
        try daemonProc.run()
        let daemonPID = daemonProc.processIdentifier

        let client = SelfGuardManager(socketPath: socketPath)
        var spawnedPIDs: Set<Int32> = []
        defer {
            if daemonPID > 1 && daemonProc.isRunning {
                _ = kill(daemonPID, SIGKILL)
                for _ in 0..<40 where daemonProc.isRunning { usleep(5_000) }
            }
            for pid in spawnedPIDs where pid > 1 {
                _ = kill(pid, SIGKILL)
            }
        }

        // Wait for initial v1.7.1 launch, socket handshake completion, & supervision
        let sentinel171 = tempRoot.appendingPathComponent("done-MARKER_171").path
        var pid171: Int32 = 0
        for _ in 0..<40 {
            if FileManager.default.fileExists(atPath: sentinel171),
               let resp = client.sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status)),
               resp.ok, resp.monitoring, resp.monitoredPID > 1 {
                pid171 = resp.monitoredPID
                spawnedPIDs.insert(pid171)
                break
            }
            try await Task.sleep(nanoseconds: 60_000_000)
        }
        XCTAssertGreaterThan(pid171, 1)
        XCTAssertEqual(readBundleVersion(backupBundleURL), "1.7.1")
        for (item, expected) in [(nestedHelper, 0o755), ("Contents/Info.plist", 0o644)] {
            let attrs = try FileManager.default.attributesOfItem(atPath: backupBundleURL.appendingPathComponent(item).path)
            XCTAssertEqual(attrs[.posixPermissions] as? Int, expected)
        }

        let beforeChange = try XCTUnwrap(client.sendIPCRequest(.init(command: .status)))
        XCTAssertTrue(beforeChange.hasVerifiedBackup)
        try Data("invalid".utf8).write(to: backupBundleURL.appendingPathComponent("Contents/Info.plist"))
        let afterChange = try XCTUnwrap(client.sendIPCRequest(.init(command: .status)))
        XCTAssertFalse(afterChange.hasVerifiedBackup, "An existing but modified backup is not verified")

        // ── Improvement 1: Manual Finder Replacement (`v1.7.1` -> `v1.7.2`, NO `prepare_update`!) ──
        // Replace `ThieftBlock.app` in-place with `v1.7.2` (same helper binary) and launch `v1.7.2` so it registers.
        try writeAppBundle(
            at: appBundleURL,
            shortVersion: "1.7.2",
            buildNumber: "1",
            markerTag: "MARKER_172",
            helperSourceURL: guardHelperURL
        )
        let manualApp172 = Process()
        manualApp172.executableURL = appBundleURL.appendingPathComponent("Contents/MacOS/ThieftBlock")
        manualApp172.arguments = [socketPath]
        manualApp172.standardInput = FileHandle.nullDevice
        manualApp172.standardOutput = FileHandle.nullDevice
        manualApp172.standardError = FileHandle.nullDevice
        try manualApp172.run()
        let pid172 = manualApp172.processIdentifier
        spawnedPIDs.insert(pid172)

        var backupRefreshedTo172 = false
        for _ in 0..<40 {
            if readBundleVersion(backupBundleURL) == "1.7.2",
               let stateData = try? Data(contentsOf: stateFileURL),
               let st = try? JSONDecoder().decode(SelfGuardProtocol.PersistedDaemonState.self, from: stateData),
               st.minimumAllowedVersion?.shortVersionString == "1.7.2" {
                backupRefreshedTo172 = true
                break
            }
            try await Task.sleep(nanoseconds: 60_000_000)
        }
        XCTAssertTrue(
            backupRefreshedTo172,
            "Manual Finder replacement at the same .app path must automatically refresh Backup/ThieftBlock.app and advance minimumAllowedVersion to 1.7.2"
        )
        if pid171 > 1 { _ = kill(pid171, SIGKILL) }
        // Daemon must still be running (helper binary did not change between 1.7.1 and 1.7.2)
        XCTAssertTrue(daemonProc.isRunning)

        // ── Improvement 2: Signed-Downgrade / Pre-Self-Guard BYOVB Attack (`CWE-494`) ──
        // Attack A: Attacker replaces `ThieftBlock.app` with `v1.7.1` (< floor `1.7.2`) and tries to launch/register it, then kills `pid172`!
        try writeAppBundle(
            at: appBundleURL,
            shortVersion: "1.7.1",
            buildNumber: "10",
            markerTag: "DOWNGRADE_171",
            helperSourceURL: guardHelperURL
        )
        let downgradeAttempt = Process()
        downgradeAttempt.executableURL = appBundleURL.appendingPathComponent("Contents/MacOS/ThieftBlock")
        downgradeAttempt.arguments = [socketPath]
        downgradeAttempt.standardInput = FileHandle.nullDevice
        downgradeAttempt.standardOutput = FileHandle.nullDevice
        downgradeAttempt.standardError = FileHandle.nullDevice
        try downgradeAttempt.run()
        let downgradePID = downgradeAttempt.processIdentifier
        spawnedPIDs.insert(downgradePID)
        let sentinelDowngrade = tempRoot.appendingPathComponent("done-DOWNGRADE_171").path
        for _ in 0..<40 where !FileManager.default.fileExists(atPath: sentinelDowngrade) {
            try await Task.sleep(nanoseconds: 30_000_000)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: sentinelDowngrade))

        // Watchdog must still monitor `pid172`, NOT `downgradePID`!
        let statusDuringDowngrade = try XCTUnwrap(client.sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status)))
        XCTAssertEqual(statusDuringDowngrade.monitoredPID, pid172, "Downgraded v1.7.1 peer must be rejected by verifySocketPeer")

        // Also test pre-Self-Guard `v1.7.0` (no `Contents/MacOS/thieftblock-guardd`) dropped on disk + `SIGKILL` of `pid172`:
        try writeAppBundle(
            at: appBundleURL,
            shortVersion: "1.7.0",
            buildNumber: "132",
            markerTag: "PRE_SELFGUARD_170",
            helperSourceURL: nil
        )
        XCTAssertEqual(kill(pid172, SIGKILL), 0)

        var restoredPID: Int32 = 0
        for _ in 0..<50 {
            if let resp = client.sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status)),
               resp.ok, resp.monitoring, resp.monitoredPID > 1, resp.monitoredPID != pid172,
               readBundleVersion(appBundleURL) == "1.7.2" {
                restoredPID = resp.monitoredPID
                spawnedPIDs.insert(restoredPID)
                break
            }
            try await Task.sleep(nanoseconds: 60_000_000)
        }
        XCTAssertGreaterThan(restoredPID, 1, "thieftblock-guardd must reject downgraded v1.7.0, restore v1.7.2 from Backup/, and relaunch")
        XCTAssertEqual(readBundleVersion(appBundleURL), "1.7.2")
        XCTAssertTrue(downgradeAttempt.isRunning, "Failed verification must never authorize killing another process")

        // ── Improvement 3: Zero-Prompt Daemon Binary (`thieftblock-guardd`) Self-Upgrade (`v1.7.2` -> `v1.8.0` with helper v2) ──
        try writeAppBundle(
            at: appBundleURL,
            shortVersion: "1.8.0",
            buildNumber: "1",
            markerTag: "MARKER_180",
            helperSourceURL: helperV2Bin
        )
        let upgradeApp180 = Process()
        upgradeApp180.executableURL = appBundleURL.appendingPathComponent("Contents/MacOS/ThieftBlock")
        upgradeApp180.arguments = [socketPath]
        upgradeApp180.standardInput = FileHandle.nullDevice
        upgradeApp180.standardOutput = FileHandle.nullDevice
        upgradeApp180.standardError = FileHandle.nullDevice
        try upgradeApp180.run()
        spawnedPIDs.insert(upgradeApp180.processIdentifier)

        // Wait for `thieftblock-guardd` to refresh Backup/ to 1.8.0, upgrade `installedHelperCopy` to `helperV2SHA`, and exit(0) for launchd KeepAlive!
        for _ in 0..<50 where daemonProc.isRunning {
            try await Task.sleep(nanoseconds: 60_000_000)
        }
        XCTAssertFalse(daemonProc.isRunning, "thieftblock-guardd must exit cleanly after upgrading its binary so launchd KeepAlive starts the new version")
        XCTAssertEqual(daemonProc.terminationStatus, 0)
        XCTAssertEqual(readBundleVersion(backupBundleURL), "1.8.0")
        let upgradedHelperSHA = try XCTUnwrap(CodeSignatureInspector.sha256Hex(forFileAt: installedHelperCopy.path))
        XCTAssertEqual(
            upgradedHelperSHA,
            helperV2SHA,
            "Installed thieftblock-guardd binary must be atomically upgraded from the verified Backup/ bundle"
        )
    }

    // MARK: - 5. Self-Guard `.deny` Rule Deletion Gate & Active `NSMenu` Session Binding (`CWE-863`)

    func testVerifiedMenuSessionRequiresActivePhysicalMenuTrackingAndSingleUseConsumptionCWE863() throws {
        SelfGuardManager.resetHIDTrackingForTesting()
        defer { SelfGuardManager.resetHIDTrackingForTesting() }

        // 1. A physical click that did NOT open an NSMenu must NEVER authorize `allowVerifiedMenuSession` (no 12s piggyback window)
        SelfGuardManager.simulatePhysicalHIDClickForTesting(uptime: 100.0)
        XCTAssertFalse(
            SelfGuardManager.verifyPhysicalUserEvent(nil, allowVerifiedMenuSession: true, nowUptime: 100.01).authentic,
            "Accessibility AXPress must not piggyback on a recent physical click when no NSMenu was opened"
        )

        // 2. An NSMenu opened via Accessibility AXPress (no recent physical HID click) must not become a verified menu session
        SelfGuardManager.resetHIDTrackingForTesting()
        SelfGuardManager.handleMenuDidBeginTracking(nowUptime: 200.0, currentEvent: nil)
        XCTAssertFalse(
            SelfGuardManager.verifyPhysicalUserEvent(nil, allowVerifiedMenuSession: true, nowUptime: 200.05).authentic,
            "Menu opened without physical HID provenance must not authorize guarded actions"
        )
        SelfGuardManager.handleMenuDidEndTracking(nowUptime: 200.1)

        // 3. Physical click opening an NSMenu authorizes at most ONE guarded selection while tracking
        SelfGuardManager.simulatePhysicalHIDClickForTesting(uptime: 300.0)
        SelfGuardManager.handleMenuDidBeginTracking(nowUptime: 300.02, currentEvent: nil)
        XCTAssertTrue(
            SelfGuardManager.verifyPhysicalUserEvent(nil, allowVerifiedMenuSession: true, nowUptime: 304.0).authentic,
            "Active NSMenu opened by physical HID click must authorize the user's menu selection"
        )
        XCTAssertFalse(
            SelfGuardManager.verifyPhysicalUserEvent(nil, allowVerifiedMenuSession: true, nowUptime: 304.01).authentic,
            "Verified menu session token must be single-use so a second injected action cannot piggyback"
        )
        SelfGuardManager.handleMenuDidEndTracking(nowUptime: 304.02)

        // 4. Explicit `endVerifiedMenuSession()` (status-bar context menu close) invalidates immediately with zero lingering window
        SelfGuardManager.simulatePhysicalHIDClickForTesting(uptime: 400.0)
        SelfGuardManager.handleMenuDidBeginTracking(nowUptime: 400.01, currentEvent: nil)
        SelfGuardManager.endVerifiedMenuSession()
        XCTAssertFalse(
            SelfGuardManager.verifyPhysicalUserEvent(nil, allowVerifiedMenuSession: true, nowUptime: 400.02).authentic,
            "Closed context menu must leave zero lingering post-menu authorization window"
        )

        // 5. Same-turn AppKit/SwiftUI Picker post-tracking action dispatch (`<= 250ms`) works once, then expires cleanly
        SelfGuardManager.simulatePhysicalHIDClickForTesting(uptime: 500.0)
        SelfGuardManager.handleMenuDidBeginTracking(nowUptime: 500.01, currentEvent: nil)
        SelfGuardManager.handleMenuDidEndTracking(nowUptime: 501.0)
        XCTAssertTrue(
            SelfGuardManager.verifyPhysicalUserEvent(nil, allowVerifiedMenuSession: true, nowUptime: 501.05).authentic,
            "Same-turn SwiftUI Picker dispatch right after NSMenu.didEndTrackingNotification must succeed once"
        )
        XCTAssertFalse(
            SelfGuardManager.verifyPhysicalUserEvent(nil, allowVerifiedMenuSession: true, nowUptime: 501.06).authentic
        )

        SelfGuardManager.simulatePhysicalHIDClickForTesting(uptime: 600.0)
        SelfGuardManager.handleMenuDidBeginTracking(nowUptime: 600.01, currentEvent: nil)
        SelfGuardManager.handleMenuDidEndTracking(nowUptime: 601.0)
        XCTAssertFalse(
            SelfGuardManager.verifyPhysicalUserEvent(nil, allowVerifiedMenuSession: true, nowUptime: 601.30).authentic,
            "Dismissed menu without selection must expire after the 250ms post-tracking dispatch grace"
        )
    }

    @MainActor
    func testSelfGuardProtectsDenyRuleDeletionWhileAllowingAllowRuleRemovalCWE863() async throws {
        let fakePlist = tempRoot.appendingPathComponent("pro.thieftblock.selfguard-deny.plist")
        let fakeBundle = tempRoot.appendingPathComponent("ThieftBlock.app", isDirectory: true)
        let fakeMacOS = fakeBundle.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeMacOS, withIntermediateDirectories: true)
        let fakeHelper = fakeMacOS.appendingPathComponent("thieftblock-guardd")
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: fakeHelper.path)

        final class AuthState: @unchecked Sendable {
            var allowOwnerAuth = false
        }
        let authState = AuthState()

        let manager = SelfGuardManager(
            socketPath: tempRoot.appendingPathComponent("missing-deny.sock").path,
            daemonPlistPath: fakePlist.path,
            ownerAuthenticator: { _ in
                authState.allowOwnerAuth
                    ? .success(())
                    : .failure(.authenticationFailed("Biometric check rejected"))
            },
            privilegedRunner: { _ in .success(()) }
        )
        defer { manager.deactivateInProcessShields() }

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("storage-deny", isDirectory: true),
            selfGuardManager: manager,
            autoStartMonitoring: false
        )
        await coordinator.setSelfGuardEnabled(
            true,
            requirePhysicalHID: false,
            appBundleURL: fakeBundle,
            helperExecutableURL: fakeHelper
        )
        XCTAssertTrue(coordinator.selfGuardEnabled)

        let allowRule = TrustRule(
            executablePath: "/usr/bin/curl",
            processName: "curl",
            vaultID: "shell.ssh",
            action: .allow
        )
        let denyRule = TrustRule(
            executablePath: "/tmp/stealer",
            processName: "stealer",
            vaultID: "shell.ssh",
            action: .deny
        )
        coordinator.trustRules = [denyRule, allowRule]

        // 1. Removing an `.allow` rule tightens protection and succeeds immediately without Touch ID or HID prompt
        coordinator.removeTrustRule(id: allowRule.id, triggerEvent: nil)
        XCTAssertFalse(coordinator.trustRules.contains(where: { $0.id == allowRule.id }))
        XCTAssertTrue(coordinator.trustRules.contains(where: { $0.id == denyRule.id }))

        // 2. Synthetic CGEvent / nil AXPress attempting to delete `.deny` rule is blocked and logged as Self-Guard tamper
        let cgClick = try XCTUnwrap(
            CGEvent(
                mouseEventSource: nil,
                mouseType: .leftMouseUp,
                mouseCursorPosition: CGPoint(x: 20, y: 20),
                mouseButton: .left
            )
        )
        let syntheticEvent = try XCTUnwrap(NSEvent(cgEvent: cgClick))
        authState.allowOwnerAuth = true
        coordinator.removeTrustRule(id: denyRule.id, triggerEvent: nil)
        coordinator.removeTrustRule(id: denyRule.id, triggerEvent: syntheticEvent)
        XCTAssertTrue(coordinator.trustRules.contains(where: { $0.id == denyRule.id }))
        XCTAssertTrue(coordinator.accessLog.contains {
            $0.detectionLayer == "Self-Guard"
                && $0.intervention == .terminationBlocked
                && $0.operation == "synthetic UI (Remove block rule)"
        })

        // 3. Verified physical HID with failed Touch ID keeps `.deny` rule intact
        coordinator.testPhysicalInputVerified = true
        authState.allowOwnerAuth = false
        coordinator.removeTrustRule(id: denyRule.id, triggerEvent: nil)
        for _ in 0..<50 where coordinator.lastSelfGuardError == nil {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertNotNil(coordinator.lastSelfGuardError)
        XCTAssertTrue(coordinator.trustRules.contains(where: { $0.id == denyRule.id }))

        // 4. Verified physical HID + successful Touch ID removes `.deny` rule cleanly
        authState.allowOwnerAuth = true
        coordinator.removeTrustRule(id: denyRule.id, triggerEvent: nil)
        for _ in 0..<50 where coordinator.trustRules.contains(where: { $0.id == denyRule.id }) {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertFalse(coordinator.trustRules.contains(where: { $0.id == denyRule.id }))
    }

    func testGuardBundleVersionFailsClosedOnMissingOrMalformedCFBundleVersionCWE494() {
        XCTAssertNil(SelfGuardProtocol.GuardBundleVersion(infoPlist: [
            "CFBundleShortVersionString": "1.8.0"
        ]))
        XCTAssertNil(SelfGuardProtocol.GuardBundleVersion(infoPlist: [
            "CFBundleShortVersionString": "1.8.0",
            "CFBundleVersion": ""
        ]))
        XCTAssertNil(SelfGuardProtocol.GuardBundleVersion(infoPlist: [
            "CFBundleShortVersionString": "1.8.0",
            "CFBundleVersion": "0"
        ]))
        XCTAssertNil(SelfGuardProtocol.GuardBundleVersion(infoPlist: [
            "CFBundleShortVersionString": "1.8.0",
            "CFBundleVersion": "-5"
        ]))
        XCTAssertNil(SelfGuardProtocol.GuardBundleVersion(infoPlist: [
            "CFBundleShortVersionString": "1.8.0",
            "CFBundleVersion": "140-rc1"
        ]))
    }

    @MainActor
    func testSweepCommit4SelfGuardGatesOwnerCustomVaultsLogPurgeBaselineRedactionAndPythonShebang() async throws {
        // 1. Framework CPython `bin/python3.x` trampoline resolves to `Python.app/Contents/MacOS/Python`
        let cellarPrefix = tempRoot.appendingPathComponent("Cellar/python@3.13/3.13.2", isDirectory: true)
        let cellarBin = cellarPrefix.appendingPathComponent("bin", isDirectory: true)
        let frameworkAppMacOS = cellarPrefix
            .appendingPathComponent("Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: cellarBin, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: frameworkAppMacOS, withIntermediateDirectories: true)
        let cellarStub = cellarBin.appendingPathComponent("python3.13")
        let frameworkExec = frameworkAppMacOS.appendingPathComponent("Python")
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: cellarStub.path)
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: frameworkExec.path)

        let expectedFrameworkPath = PolicyEngine.normalizePath(
            (try? URL(fileURLWithPath: frameworkExec.path).resourceValues(forKeys: [.canonicalPathKey]).canonicalPath) ?? frameworkExec.path,
            homeDirectory: tempRoot.path
        )
        XCTAssertEqual(
            ProtectionCoordinator.resolveMacOSFrameworkPythonRuntimeExecutable(cellarStub.path, homeDirectory: tempRoot.path),
            expectedFrameworkPath
        )

        let standaloneBin = tempRoot.appendingPathComponent("standalone/bin", isDirectory: true)
        try FileManager.default.createDirectory(at: standaloneBin, withIntermediateDirectories: true)
        let standalonePy = standaloneBin.appendingPathComponent("python3")
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: standalonePy.path)
        XCTAssertTrue(
            ProtectionCoordinator.resolveMacOSFrameworkPythonRuntimeExecutable(standalonePy.path, homeDirectory: tempRoot.path)
                .hasSuffix("/standalone/bin/python3")
        )

        // 2. Expanded CWE-200 export redaction covers URL userinfo, multi-param queries, inline vars, auth headers, and `-u user:pass`
        let rawEvent = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 4242,
                executablePath: "/usr/bin/curl",
                processName: "curl",
                arguments: [
                    "/usr/bin/curl",
                    "https://oauth2:MySecretPat123@gitlab.com/org/repo.git",
                    "https://api.example.com/v1?format=json&access_token=QuerySecret999&limit=10",
                    "ENV=prod API_TOKEN=InlineSecret888 ./deploy.sh",
                    "-H", "Authorization: Basic dXNlcjpwYXNz",
                    "-H", "X-API-Key: HeaderSecret777",
                    "-u", "admin:BasicPass666",
                    "--client-secret", "SpaceSecret555"
                ]
            ),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys",
            vaultCategory: .shellCredential,
            touchedPath: "/tmp/test",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Test"
        )
        let redacted = ProtectionCoordinator.redactExportedEventSecrets(rawEvent)
        let joinedRedacted = redacted.actor.arguments.joined(separator: " | ")
        for secret in ["MySecretPat123", "QuerySecret999", "InlineSecret888", "dXNlcjpwYXNz", "HeaderSecret777", "BasicPass666", "SpaceSecret555"] {
            XCTAssertFalse(joinedRedacted.contains(secret), "Exported command arguments leaked secret \(secret): \(joinedRedacted)")
        }
        XCTAssertTrue(joinedRedacted.contains("https://oauth2:<REDACTED>@gitlab.com/org/repo.git"))
        XCTAssertTrue(joinedRedacted.contains("access_token=<REDACTED>&limit=10"))
        XCTAssertTrue(joinedRedacted.contains("admin:<REDACTED>"))

        // 3. Self-Guard gates owner-granting custom vaults, log purge, persistence baseline approval, and async manual rule callback
        let fakePlist = tempRoot.appendingPathComponent("pro.thieftblock.selfguard-sweep4.plist")
        let fakeBundle = tempRoot.appendingPathComponent("ThieftBlockSweep4.app", isDirectory: true)
        let fakeMacOS = fakeBundle.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeMacOS, withIntermediateDirectories: true)
        let fakeHelper = fakeMacOS.appendingPathComponent("thieftblock-guardd")
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: fakeHelper.path)

        final class AuthState: @unchecked Sendable {
            var allowOwnerAuth = true
        }
        let authState = AuthState()
        let manager = SelfGuardManager(
            socketPath: tempRoot.appendingPathComponent("missing-sweep4.sock").path,
            daemonPlistPath: fakePlist.path,
            ownerAuthenticator: { _ in
                authState.allowOwnerAuth
                    ? .success(())
                    : .failure(.authenticationFailed("Rejected"))
            },
            privilegedRunner: { _ in .success(()) }
        )
        defer { manager.deactivateInProcessShields() }

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("storage-sweep4", isDirectory: true),
            selfGuardManager: manager,
            autoStartMonitoring: false
        )
        await coordinator.setSelfGuardEnabled(
            true,
            requirePhysicalHID: false,
            appBundleURL: fakeBundle,
            helperExecutableURL: fakeHelper
        )
        XCTAssertTrue(coordinator.selfGuardEnabled)

        let seededEvent = AccessEvent(
            actor: ProcessInfoRecord(pid: 9001, executablePath: "/usr/bin/curl", processName: "curl"),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys",
            vaultCategory: .shellCredential,
            touchedPath: "/tmp/key",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Seeded forensic entry",
            isProcessCurrentlyHeld: false,
            intervention: .killSent
        )
        coordinator.ingestDetectedEvent(seededEvent)

        let customSecretDir = tempRoot.appendingPathComponent("ProtectedTeamSecrets", isDirectory: true)
        try FileManager.default.createDirectory(at: customSecretDir, withIntermediateDirectories: true)

        var ownerVaultCallbacks: [Bool] = []
        coordinator.addCustomVault(
            name: "OwnerGrantedVault",
            path: customSecretDir.path,
            allowedExecutables: ["/usr/bin/git"],
            triggerEvent: nil,
            onCompletion: { ownerVaultCallbacks.append($0) }
        )
        XCTAssertEqual(ownerVaultCallbacks, [false])
        XCTAssertFalse(coordinator.vaults.contains(where: { $0.name == "OwnerGrantedVault" }))
        XCTAssertTrue(coordinator.accessLog.contains(where: { $0.operation == "synthetic UI (Add vault)" }))

        coordinator.purgeActivityLog(triggerEvent: nil)
        XCTAssertTrue(coordinator.accessLog.contains(where: { $0.id == seededEvent.id }))
        XCTAssertTrue(coordinator.accessLog.contains(where: { $0.operation == "synthetic UI (Purge activity log)" }))

        // Establish initial baseline, then add a user LaunchAgent so `startupChangeCount > 0`, and verify unverified approval is blocked
        let launchAgentsDir = tempRoot.appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        try FileManager.default.createDirectory(at: launchAgentsDir, withIntermediateDirectories: true)
        coordinator.selectedTab = .startup
        for _ in 0..<50 where coordinator.persistenceEntries.isEmpty {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        try Data("<plist/>".utf8).write(to: launchAgentsDir.appendingPathComponent("com.test.sweep4.plist"))
        coordinator.refreshSecurityPosture()
        for _ in 0..<50 where coordinator.startupChangeCount == 0 {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertGreaterThan(coordinator.startupChangeCount, 0)

        coordinator.acknowledgePersistenceChanges(triggerEvent: nil)
        XCTAssertGreaterThan(coordinator.startupChangeCount, 0)
        XCTAssertTrue(coordinator.accessLog.contains(where: { $0.operation == "synthetic UI (Approve startup baseline)" }))

        var manualRuleCallbacks: [Bool] = []
        coordinator.addManualTrustRule(
            rawPath: "/usr/bin/git",
            action: .allow,
            vaultID: "shell.ssh",
            duration: .fiveMinutes,
            triggerEvent: nil,
            onCompletion: { manualRuleCallbacks.append($0) }
        )
        XCTAssertEqual(manualRuleCallbacks, [false])
        XCTAssertFalse(coordinator.trustRules.contains(where: { $0.processName == "git" && $0.action == .allow }))

        coordinator.testPhysicalInputVerified = true
        authState.allowOwnerAuth = true
        var verifiedCallback: Bool?
        coordinator.addManualTrustRule(
            rawPath: "/usr/bin/git",
            action: .allow,
            vaultID: "shell.ssh",
            duration: .fiveMinutes,
            triggerEvent: nil,
            onCompletion: { verifiedCallback = $0 }
        )
        for _ in 0..<50 where verifiedCallback == nil {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(verifiedCallback, true)
        XCTAssertTrue(coordinator.trustRules.contains(where: { $0.processName == "git" && $0.action == .allow }))
    }
}
