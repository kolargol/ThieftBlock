import Darwin
import Foundation
import XCTest
@testable import ThieftBlock

private struct TestConditionTimeout: Error, CustomStringConvertible {
    let description: String
}

/// Yield to monitor callbacks and process state changes, with a monotonic deadline for slow runners.
@MainActor
func waitForTestCondition(
    _ description: String, timeout: Duration = .seconds(5),
    file: StaticString = #filePath, line: UInt = #line, until condition: () throws -> Bool
) async throws {
    let deadline = ContinuousClock.now.advanced(by: timeout)
    while try !condition() {
        guard ContinuousClock.now < deadline else {
            throw TestConditionTimeout(description: "\(file):\(line) timed out waiting for \(description)")
        }
        try await Task.sleep(for: .milliseconds(20))
    }
}

final class ProcessInterceptorTests: XCTestCase {
    func testElectronNodeModeUsesAnyNonemptyValueOnlyForElectron() {
        for value in ["1", "true", "0", "false", " ", "other"] {
            let env = ["ELECTRON_RUN_AS_NODE=" + value]
            XCTAssertEqual(ProcessInspector.detectSuspiciousEnvironmentFlags(in: env, isElectronExec: true),
                           ["ELECTRON_RUN_AS_NODE"])
            XCTAssertEqual(ProcessInspector.detectSuspiciousEnvironmentFlags(in: env, isElectronExec: false), [])
        }
        XCTAssertEqual(ProcessInspector.detectSuspiciousEnvironmentFlags(
            in: ["ELECTRON_RUN_AS_NODE=", "OTHER_ELECTRON_RUN_AS_NODE=1"], isElectronExec: true), [])
    }

    func testCriticalSystemProcessesAreNeverSignaled() {
        let interceptor = ProcessInterceptor()
        XCTAssertFalse(interceptor.isSafeToSignal(pid: 1, processName: "launchd"))
        XCTAssertFalse(interceptor.isSafeToSignal(pid: getpid(), processName: "ThieftBlock"))
        XCTAssertFalse(
            interceptor.isSafeToSignal(
                pid: 500,
                processName: "Finder",
                executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"
            )
        )
        XCTAssertFalse(
            interceptor.isSafeToSignal(
                pid: 501,
                processName: "SafariBookmarksSyncAgent",
                executablePath: "/System/Volumes/Preboot/Cryptexes/App/usr/libexec/SafariBookmarksSyncAgent"
            )
        )
        XCTAssertTrue(ProcessInterceptor.isProtectedSystemExecutable("/usr/bin/ssh-agent"))
        XCTAssertTrue(
            ProcessInterceptor.isProtectedSystemExecutable(
                "/usr/local/MacGPG2/bin/gpg-agent",
                rootOwnershipVerifier: { _ in true }
            )
        )
        XCTAssertFalse(
            ProcessInterceptor.isProtectedSystemExecutable(
                "/usr/local/MacGPG2/bin/gpg-agent",
                rootOwnershipVerifier: { _ in false }
            )
        )
        // User-writable Homebrew gpg-agent must never receive unconditional signal immunity (CWE-863)
        XCTAssertFalse(ProcessInterceptor.isProtectedSystemExecutable("/opt/homebrew/bin/gpg-agent"))
        XCTAssertFalse(
            ProcessInterceptor.isProtectedSystemExecutable(
                "/opt/homebrew/bin/gpg-agent",
                rootOwnershipVerifier: { _ in true }
            )
        )
        XCTAssertTrue(
            interceptor.isSafeToSignal(
                pid: 99999,
                processName: "gpg-agent",
                executablePath: "/opt/homebrew/bin/gpg-agent"
            )
        )

        // Malware spoofing protected system or shell basenames from writable paths MUST NOT gain signal immunity!
        XCTAssertTrue(interceptor.isSafeToSignal(pid: 99999, processName: "Finder", executablePath: "/tmp/Finder"))
        XCTAssertTrue(interceptor.isSafeToSignal(pid: 99999, processName: "secd", executablePath: "/Users/Shared/secd"))
        XCTAssertTrue(interceptor.isSafeToSignal(pid: 99999, processName: "cfprefsd", executablePath: "/System/Volumes/Data/tmp/cfprefsd"))
        XCTAssertFalse(ProcessInterceptor.isInteractiveShellSession(pid: 99999, executablePath: "/tmp/zsh", arguments: ["-zsh"]))
        XCTAssertTrue(ProcessInterceptor.hasInteractiveShellArguments(["-zsh"]))
        XCTAssertTrue(ProcessInterceptor.hasInteractiveShellArguments(["/bin/zsh", "-il"]))
        XCTAssertTrue(ProcessInterceptor.hasInteractiveShellArguments(["/bin/bash", "--login"]))
        XCTAssertFalse(ProcessInterceptor.hasInteractiveShellArguments(["/bin/bash", "-s"]))
        XCTAssertFalse(ProcessInterceptor.hasInteractiveShellArguments(["/bin/bash", "-ls"]))
        XCTAssertFalse(ProcessInterceptor.hasInteractiveShellArguments(["/bin/zsh", "-lc", "cat ~/.ssh/id_ed25519"]))
        XCTAssertFalse(ProcessInterceptor.hasInteractiveShellArguments(["/bin/zsh", "--command=id"]))
        XCTAssertFalse(ProcessInterceptor.hasInteractiveShellArguments(["/bin/bash", "/tmp/steal.sh"]))
    }

    @MainActor
    func testRealProcessHoldResumeAndTerminateLifecycle() async throws {
        let interceptor = ProcessInterceptor()
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        let pid = child.processIdentifier
        defer {
            if child.isRunning {
                _ = kill(pid, SIGKILL)
            }
        }

        // 1. Freeze child via SIGSTOP
        let holdOutcome = interceptor.holdProcess(pid: pid, processName: "sleep", executablePath: "/bin/sleep")
        XCTAssertEqual(holdOutcome, .held)
        XCTAssertTrue(interceptor.currentlyHeldPIDs().contains(pid))

        try await waitForTestCondition("BSD SSTOP after SIGSTOP") { interceptor.isProcessSuspended(pid: pid) }

        let birth = try XCTUnwrap(ProcessInspector.birthTimestampMicroseconds(for: pid))
        XCTAssertFalse(interceptor.canApproveHold(pid: pid, expectedStartTimeMicroseconds: birth &- 1))
        XCTAssertTrue(interceptor.canApproveHold(pid: pid, expectedStartTimeMicroseconds: birth))

        // 2. Resume child via SIGCONT
        let resumeOutcome = interceptor.resumeProcess(pid: pid)
        XCTAssertEqual(resumeOutcome, .resumed)
        XCTAssertFalse(interceptor.currentlyHeldPIDs().contains(pid))
        try await waitForTestCondition("child to leave SSTOP after SIGCONT") { !interceptor.isProcessSuspended(pid: pid) }

        XCTAssertFalse(interceptor.canApproveHold(pid: pid, expectedStartTimeMicroseconds: birth))

        // 3. Mismatched expected executable path (simulating recycled PID) must refuse SIGKILL
        XCTAssertEqual(
            interceptor.terminateProcess(pid: pid, processName: "curl", executablePath: "/usr/bin/curl"),
            .targetProcessRecycled
        )
        XCTAssertTrue(child.isRunning)

        // 4. Matching executable path terminates child cleanly via SIGKILL
        let killOutcome = interceptor.terminateProcess(pid: pid, processName: "sleep", executablePath: "/bin/sleep")
        XCTAssertEqual(killOutcome, .stopped)
        child.waitUntilExit()
        XCTAssertFalse(child.isRunning)
    }

    func testUserOwnedGPGAgentBinaryCanBeHeldAndTerminated() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-gpg-agent-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let fakeAgent = tempDir.appendingPathComponent("gpg-agent")
        try fm.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: fakeAgent)

        let child = Process()
        child.executableURL = fakeAgent
        child.arguments = ["15"]
        try child.run()
        let pid = child.processIdentifier
        defer {
            if child.isRunning {
                _ = kill(pid, SIGKILL)
            }
        }

        let interceptor = ProcessInterceptor()
        XCTAssertEqual(
            interceptor.holdProcess(pid: pid, processName: "gpg-agent", executablePath: fakeAgent.path),
            .held
        )
        XCTAssertEqual(
            interceptor.terminateProcess(pid: pid, processName: "gpg-agent", executablePath: fakeAgent.path),
            .stopped
        )
        child.waitUntilExit()
        XCTAssertFalse(child.isRunning)
    }

    func testTerminalHostRequiresVerifiedDirectLauncher() {
        let apple = CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true,
                                         bundleID: "com.apple.Terminal")
        let terminal = ProcessInfoRecord(pid: 100, executablePath: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
                                         codeSignature: apple)
        var login = ProcessInfoRecord(pid: 101, ppid: 100, executablePath: "/usr/bin/login", codeSignature: apple)
        func trusted(_ parent: ProcessInfoRecord, above: ProcessInfoRecord? = nil) -> Bool {
            ProcessInterceptor.isTrustedTerminalHost(parentPID: parent.pid) { pid in
                pid == parent.pid ? parent : above
            }
        }
        XCTAssertTrue(trusted(terminal))
        XCTAssertTrue(trusted(login, above: terminal))
        login.executablePath = "/tmp/login"
        XCTAssertFalse(trusted(login, above: terminal))
        var ssh = ProcessInfoRecord(pid: 102, uid: 0, executablePath: "/usr/libexec/sshd-session", codeSignature: apple)
        XCTAssertTrue(trusted(ssh))
        ssh.uid = 501
        XCTAssertFalse(trusted(ssh))
        var iterm = ProcessInfoRecord(pid: 103, executablePath: "/Applications/iTerm.app/Contents/MacOS/iTerm2",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.googlecode.iterm2", teamID: "H7V7XYVQ7D"))
        XCTAssertTrue(trusted(iterm))
        iterm.codeSignature.teamID = "OTHER"
        XCTAssertFalse(trusted(iterm))
        let editor = ProcessInfoRecord(pid: 104, executablePath: "/Applications/Visual Studio Code.app/Contents/MacOS/Code",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.microsoft.VSCode", teamID: "UBF8T346G9"))
        var helper = ProcessInfoRecord(pid: 105, ppid: 104,
            executablePath: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.microsoft.VSCode.helper", teamID: "UBF8T346G9"))
        XCTAssertTrue(trusted(helper, above: editor))
        XCTAssertFalse(trusted(helper))
        helper.suspiciousFlags = ["ELECTRON_RUN_AS_NODE"]
        XCTAssertFalse(trusted(helper, above: editor))
    }

    @MainActor
    func testInteractiveShellRequiresLiveTTYAndRejectsPipedBashStdinHarvester() throws {
        // 1. `/bin/bash -s` and `/bin/bash` with piped stdin must NOT be classified as interactive shells (CWE-863)
        for args in [["-s"], []] {
            let stdinPipe = Pipe()
            let pipedShell = Process()
            pipedShell.executableURL = URL(fileURLWithPath: "/bin/bash")
            pipedShell.arguments = args
            pipedShell.standardInput = stdinPipe
            pipedShell.standardOutput = FileHandle.nullDevice
            pipedShell.standardError = FileHandle.nullDevice
            try pipedShell.run()
            defer {
                try? stdinPipe.fileHandleForWriting.close()
                if pipedShell.isRunning {
                    _ = kill(pipedShell.processIdentifier, SIGKILL)
                }
                pipedShell.waitUntilExit()
            }

            XCTAssertFalse(
                ProcessInterceptor.isInteractiveShellSession(
                    pid: pipedShell.processIdentifier,
                    executablePath: "/bin/bash",
                    arguments: ["/bin/bash"] + args
                ),
                "Piped-stdin bash (\(args)) must never receive interactive-shell signal exemption"
            )
        }

        // 2. A genuine PTY-attached login shell (`os.forkpty()`) IS recognized as interactive
        let outPipe = Pipe()
        let ptyLauncher = Process()
        ptyLauncher.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        ptyLauncher.arguments = [
            "-c",
            """
            import os, time
            pid, master = os.forkpty()
            if pid == 0:
                os.execv('/bin/zsh', ['-zsh', '-f'])
            print(pid, flush=True)
            time.sleep(5)
            """
        ]
        ptyLauncher.standardOutput = outPipe
        ptyLauncher.standardError = FileHandle.nullDevice
        try ptyLauncher.run()
        var spawnedZshPID: Int32 = -1
        defer {
            if spawnedZshPID > 1 {
                _ = kill(spawnedZshPID, SIGKILL)
            }
            if ptyLauncher.isRunning {
                _ = kill(ptyLauncher.processIdentifier, SIGKILL)
            }
            ptyLauncher.waitUntilExit()
        }

        // Read the PTY child PID emitted by python3
        var lineData = Data()
        while lineData.count < 32 {
            let chunk = outPipe.fileHandleForReading.availableData
            if chunk.isEmpty { break }
            lineData.append(chunk)
            if lineData.contains(0x0A) { break }
        }
        let pidText = String(data: lineData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        spawnedZshPID = try XCTUnwrap(Int32(pidText))

        var becameInteractiveZsh = false
        for _ in 0..<40 {
            if ProcessInspector.executablePath(for: spawnedZshPID) == "/bin/zsh",
               ProcessInterceptor.isInteractiveShellSession(
                   pid: spawnedZshPID,
                   executablePath: "/bin/zsh",
                   arguments: ["-zsh", "-f"]
               ) {
                becameInteractiveZsh = true
                break
            }
            usleep(15_000)
        }
        XCTAssertTrue(becameInteractiveZsh, "Real PTY-attached -zsh session must be recognized as an interactive shell")
        guard becameInteractiveZsh else { return }
        let actor = try XCTUnwrap(ProcessInspector.shared.inspectProcess(pid: spawnedZshPID))
        XCTAssertFalse(ProcessInterceptor.isTrustedInteractiveShell(
            pid: actor.pid, executablePath: actor.executablePath, arguments: actor.arguments))
        XCTAssertFalse(PolicyEngine.isInteractiveHistoryShellOwner(actor))

        // Exercise the real enforcement path on this isolated child, without reading any credentials.
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let interceptor = ProcessInterceptor()
        let coordinator = ProtectionCoordinator(homeDirectory: root.path, storageDirectory: root.appendingPathComponent("settings"),
                                                interceptor: interceptor, autoStartMonitoring: false)
        let history = root.appendingPathComponent(".zsh_history").path
        XCTAssertTrue(coordinator.makePreExecFreezeCallback()(actor.pid, actor.executablePath, actor.processName,
                                                             actor.arguments, [history]))
        let detect = coordinator.makeDetectionCallback()
        XCTAssertFalse(detect(actor, history, "reads", "VNode/libproc", false, nil, false))
        XCTAssertTrue(interceptor.currentlyHeldPIDs().contains(actor.pid))
        XCTAssertEqual(interceptor.resumeProcess(pid: actor.pid), .resumed)
    }

    func testInteractiveShellExemptionRejectsUserWritableUnverifiedShellBinaryCWE290() throws {
        let appleZshSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: true,
            isAdHoc: false,
            bundleID: "com.apple.zsh"
        )
        let adHocHomebrewSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: false,
            isAdHoc: true,
            bundleID: "zsh"
        )

        // 1. Sealed Apple `/bin/zsh` with valid Apple Platform signature passes shell binary identity verification
        XCTAssertTrue(
            ProcessInterceptor.hasVerifiedShellBinaryIdentity(
                pid: -1,
                executablePath: "/bin/zsh",
                codeSignature: appleZshSig,
                rootOwnershipVerifier: { _ in false }
            )
        )

        // 2. Spoofed/unsigned binary claiming `/bin/zsh` fails
        XCTAssertFalse(
            ProcessInterceptor.hasVerifiedShellBinaryIdentity(
                pid: -1,
                executablePath: "/bin/zsh",
                codeSignature: adHocHomebrewSig,
                rootOwnershipVerifier: { _ in true }
            )
        )

        // 3. User-writable `/opt/homebrew/bin/zsh` or `/usr/local/bin/fish` (where `isRootProtectedExecutablePath == false`)
        //    MUST be rejected even if the binary carries an Apple or Developer ID signature from a copied executable (CWE-290)!
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-cwe290-shell-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }
        let writableShell = tempDir.appendingPathComponent("zsh")
        try Data("fake".utf8).write(to: writableShell)

        XCTAssertFalse(PolicyEngine.isRootProtectedExecutablePath(writableShell.path))
        for path in ["/opt/homebrew/bin/zsh", "/usr/local/bin/fish", writableShell.path] {
            XCTAssertFalse(
                ProcessInterceptor.hasVerifiedShellBinaryIdentity(
                    pid: -1,
                    executablePath: path,
                    codeSignature: adHocHomebrewSig,
                    rootOwnershipVerifier: { _ in false }
                ),
                "User-writable shell path \(path) must not receive interactive-shell SIGSTOP immunity (CWE-290)"
            )
            XCTAssertFalse(
                ProcessInterceptor.hasVerifiedShellBinaryIdentity(
                    pid: -1,
                    executablePath: path,
                    codeSignature: appleZshSig,
                    rootOwnershipVerifier: { _ in false }
                ),
                "Copied Apple binary in user-writable shell path \(path) must also be rejected unless root-protected"
            )
        }

        // 4. Genuinely root-protected non-SSV shell path (`root:wheel`, no group/world write on binary or ancestors) is accepted
        XCTAssertTrue(
            ProcessInterceptor.hasVerifiedShellBinaryIdentity(
                pid: -1,
                executablePath: "/usr/local/bin/zsh",
                codeSignature: adHocHomebrewSig,
                rootOwnershipVerifier: { $0 == "/usr/local/bin/zsh" }
            )
        )
    }

    func testProtectedProcessSkipIsDistinctFromPermissionFailure() {
        let skipped = InterventionOutcome(.protectedSystemProcess)
        XCTAssertEqual(skipped, .protectedSystemProcess)
        XCTAssertEqual(InterventionOutcome(.permissionDenied(EPERM)), .failed)
        XCTAssertTrue(skipped.label(.english).contains("protected"))
        XCTAssertTrue(skipped.label(.polish).contains("chroniony"))
    }

    func testHoldAndTerminateRejectMismatchedBirthTimestampAndProtectedSystemDaemonCWE367() throws {
        let interceptor = ProcessInterceptor()
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        let pid = child.processIdentifier
        defer {
            if child.isRunning {
                _ = kill(pid, SIGKILL)
            }
            child.waitUntilExit()
        }

        let actualBirthUs = try XCTUnwrap(ProcessInspector.birthTimestampMicroseconds(for: pid))
        let staleBirthUs = actualBirthUs &- 10_000

        // 1. Same executablePath ("/bin/sleep") with a stale birth timestamp (PID recycled into another `/bin/sleep`)
        //    must return `.targetProcessRecycled` WITHOUT suspending or latching the new process (CWE-367).
        XCTAssertEqual(
            interceptor.holdProcess(
                pid: pid,
                processName: "sleep",
                executablePath: "/bin/sleep",
                expectedStartTimeMicroseconds: staleBirthUs
            ),
            .targetProcessRecycled
        )
        XCTAssertFalse(interceptor.currentlyHeldPIDs().contains(pid))
        XCTAssertFalse(interceptor.isProcessSuspended(pid: pid))

        // 2. `terminateProcess` with stale birth timestamp must refuse `SIGKILL` even when `executablePath` matches!
        XCTAssertEqual(
            interceptor.terminateProcess(
                pid: pid,
                processName: "sleep",
                executablePath: "/bin/sleep",
                expectedStartTimeMicroseconds: staleBirthUs
            ),
            .targetProcessRecycled
        )
        XCTAssertTrue(child.isRunning)

        // 3. Stale caller `executablePath` ("/tmp/evil") targeting a PID that recycled into a live user-UID protected
        //    system daemon (e.g. `cfprefsd`, `Finder`, `secd`, `ssh-agent`) must be rejected via live `proc_pidpath`.
        if let protectedDaemonPID = ProcessInspector.listUserPIDs().first(where: { candidate in
            guard let livePath = ProcessInspector.executablePath(for: candidate) else { return false }
            return ProcessInterceptor.isProtectedSystemExecutable(livePath)
        }) {
            let daemonBirth = ProcessInspector.birthTimestampMicroseconds(for: protectedDaemonPID)
            XCTAssertEqual(
                interceptor.holdProcess(
                    pid: protectedDaemonPID,
                    processName: "evil",
                    executablePath: "/tmp/evil",
                    expectedStartTimeMicroseconds: daemonBirth
                ),
                .protectedSystemProcess
            )
            XCTAssertFalse(interceptor.isProcessSuspended(pid: protectedDaemonPID))
        }

        // 4. Matching birth timestamp freezes cleanly, `isHeldGeneration` validates/purges stale generations, and `terminateProcess` stops it.
        XCTAssertEqual(
            interceptor.holdProcess(
                pid: pid,
                processName: "sleep",
                executablePath: "/bin/sleep",
                expectedStartTimeMicroseconds: actualBirthUs
            ),
            .held
        )
        XCTAssertTrue(interceptor.isHeldGeneration(pid: pid, expectedStartTimeMicroseconds: actualBirthUs))
        XCTAssertEqual(interceptor.resumeProcess(pid: pid), .resumed)

        XCTAssertEqual(
            interceptor.terminateProcess(
                pid: pid,
                processName: "sleep",
                executablePath: "/bin/sleep",
                expectedStartTimeMicroseconds: actualBirthUs
            ),
            .stopped
        )
        child.waitUntilExit()
        XCTAssertFalse(child.isRunning)
    }
}
