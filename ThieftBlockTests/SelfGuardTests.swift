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
        coordinator.requestGlobalProtectionModeChange(.disabled, triggerEvent: syntheticNSEvent, requirePhysicalHID: true)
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
        XCTAssertTrue(script.contains("/usr/bin/umask 077"))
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
        XCTAssertEqual(kill(initialPID, SIGKILL), 0)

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
}
