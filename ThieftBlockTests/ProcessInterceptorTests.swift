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

    func testModernTerminalsIDEsAndAttachedTmuxHostVerification() {
        var procs: [Int32: ProcessInfoRecord] = [:]
        func inspect(_ pid: Int32) -> ProcessInfoRecord? { procs[pid] }
        func trusted(_ pid: Int32) -> Bool {
            ProcessInterceptor.isTrustedTerminalHost(parentPID: pid, inspect: inspect)
        }

        // 1. Standalone modern terminal emulators (including `~/Applications/iTerm.app` + `iTermServer`)
        procs[201] = ProcessInfoRecord(
            pid: 201,
            executablePath: "/Users/alice/Applications/iTerm.app/Contents/MacOS/iTermServer",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "iTermServer", teamID: "H7V7XYVQ7D")
        )
        XCTAssertTrue(trusted(201))

        procs[202] = ProcessInfoRecord(
            pid: 202,
            executablePath: "/Applications/Warp.app/Contents/MacOS/stable",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "dev.warp.Warp-Stable", teamID: "2BBY89MBSN")
        )
        XCTAssertTrue(trusted(202))
        procs[202]?.codeSignature.teamID = "SPOOF12345"
        XCTAssertFalse(trusted(202))
        procs[202]?.codeSignature.teamID = "2BBY89MBSN"

        procs[203] = ProcessInfoRecord(
            pid: 203,
            executablePath: "/Applications/Ghostty.app/Contents/MacOS/ghostty",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.mitchellh.ghostty", teamID: "24VZTF6M5V")
        )
        XCTAssertTrue(trusted(203))

        procs[204] = ProcessInfoRecord(
            pid: 204,
            executablePath: "/Applications/kitty.app/Contents/MacOS/kitty",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "net.kovidgoyal.kitty", teamID: "NTY7FVCEKP")
        )
        XCTAssertTrue(trusted(204))
        procs[2041] = ProcessInfoRecord(
            pid: 2041,
            executablePath: "/Applications/kitty.app/Contents/MacOS/kitty",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "net.kovidgoyal.kitty", teamID: "ROGUE12345")
        )
        XCTAssertFalse(trusted(2041), "Rogue Developer ID signing net.kovidgoyal.kitty must never grant SIGSTOP immunity (CWE-290)")

        procs[205] = ProcessInfoRecord(
            pid: 205,
            executablePath: "/Applications/Alacritty.app/Contents/MacOS/alacritty",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "org.alacritty", teamID: "ALAC123456")
        )
        XCTAssertFalse(trusted(205), "Unpinned org.alacritty must never grant SIGSTOP immunity via isTrustedTerminalHost (CWE-290)")
        XCTAssertTrue(
            ProcessInterceptor.isHistoryOnlyInstalledTerminalHost(parentPID: 205, inspect: inspect),
            "Installed /Applications/Alacritty.app remains eligible for interactive shell.history reads"
        )
        procs[2051] = ProcessInfoRecord(
            pid: 2051,
            executablePath: "/Users/tester/Applications/Alacritty.app/Contents/MacOS/alacritty",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "org.alacritty", teamID: "ALAC123456")
        )
        XCTAssertFalse(ProcessInterceptor.isHistoryOnlyInstalledTerminalHost(parentPID: 2051, inspect: inspect))

        procs[206] = ProcessInfoRecord(
            pid: 206,
            executablePath: "/Applications/WezTerm.app/Contents/MacOS/wezterm-gui",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.github.wez.wezterm", teamID: "P4A6FU9KZ3")
        )
        XCTAssertTrue(trusted(206))
        procs[2061] = ProcessInfoRecord(
            pid: 2061,
            executablePath: "/Applications/WezTerm.app/Contents/MacOS/wezterm-gui",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.github.wez.wezterm", teamID: "ROGUE12345")
        )
        XCTAssertFalse(trusted(2061), "Rogue Developer ID signing com.github.wez.wezterm must never grant SIGSTOP immunity (CWE-290)")

        // 2. Native & Electron IDEs (Antigravity, Antigravity IDE Helper, Cursor, Windsurf, Zed, JetBrains, Xcode)
        procs[210] = ProcessInfoRecord(
            pid: 210,
            executablePath: "/Applications/Antigravity IDE.app/Contents/MacOS/Electron",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.google.antigravity-ide", teamID: "EQHXZ8M8AV")
        )
        procs[211] = ProcessInfoRecord(
            pid: 211,
            ppid: 210,
            executablePath: "/Applications/Antigravity IDE.app/Contents/Frameworks/Antigravity IDE Helper.app/Contents/MacOS/Antigravity IDE Helper",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.google.antigravity-ide.helper", teamID: "EQHXZ8M8AV")
        )
        XCTAssertTrue(trusted(211))
        // Plugin host helper must NEVER be trusted as a terminal host
        procs[212] = ProcessInfoRecord(
            pid: 212,
            ppid: 210,
            executablePath: "/Applications/Antigravity IDE.app/Contents/Frameworks/Antigravity IDE Helper (Plugin).app/Contents/MacOS/Antigravity IDE Helper (Plugin)",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.google.antigravity-ide.helper", teamID: "EQHXZ8M8AV")
        )
        XCTAssertFalse(trusted(212))

        procs[213] = ProcessInfoRecord(
            pid: 213,
            executablePath: "/Applications/Cursor.app/Contents/MacOS/Cursor",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.todesktop.230313mzl4w4u92", teamID: "VDXQ22DGB9")
        )
        procs[214] = ProcessInfoRecord(
            pid: 214,
            ppid: 213,
            executablePath: "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.todesktop.230313mzl4w4u92.helper", teamID: "VDXQ22DGB9")
        )
        XCTAssertTrue(trusted(214))

        procs[215] = ProcessInfoRecord(
            pid: 215,
            executablePath: "/Applications/Zed.app/Contents/MacOS/zed",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "dev.zed.Zed", teamID: "MQ55VZLNZQ")
        )
        XCTAssertTrue(trusted(215))

        procs[216] = ProcessInfoRecord(
            pid: 216,
            executablePath: "/Applications/PyCharm.app/Contents/MacOS/pycharm",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.jetbrains.pycharm", teamID: "2ZEFAR8TH3")
        )
        XCTAssertTrue(trusted(216))

        procs[217] = ProcessInfoRecord(
            pid: 217,
            executablePath: "/Applications/Xcode.app/Contents/MacOS/Xcode",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.apple.dt.Xcode", teamID: "59GAB85EFG")
        )
        XCTAssertTrue(trusted(217))

        // `/Users/Shared/Applications` must never be accepted
        procs[218] = ProcessInfoRecord(
            pid: 218,
            executablePath: "/Users/Shared/Applications/Warp.app/Contents/MacOS/stable",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "dev.warp.Warp-Stable", teamID: "2BBY89MBSN")
        )
        XCTAssertFalse(trusted(218))

        // 3. `tmux` server (`ppid == 1`) never grants `isTrustedTerminalHost` (no SIGSTOP immunity, CWE-863),
        //    and only authorizes `isVerifiedAttachedMultiplexerServer` when a TTY-attached client exists under a verified terminal!
        let brewTmuxSig = CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, bundleID: "tmux", cdHash: "tmux-hash")
        procs[300] = ProcessInfoRecord(
            pid: 300,
            ppid: 1,
            executablePath: "/opt/homebrew/Cellar/tmux/3.5a/bin/tmux",
            codeSignature: brewTmuxSig
        )
        procs[301] = ProcessInfoRecord(
            pid: 301,
            ppid: 202, // Warp.app
            executablePath: "/bin/zsh",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.zsh")
        )
        procs[302] = ProcessInfoRecord(
            pid: 302,
            ppid: 301, // interactive zsh inside Warp.app
            executablePath: "/opt/homebrew/Cellar/tmux/3.5a/bin/tmux",
            codeSignature: brewTmuxSig
        )
        XCTAssertFalse(trusted(300), "Daemonized tmux server must never grant SIGSTOP immunity (CWE-863)")
        XCTAssertFalse(
            ProcessInterceptor.isVerifiedAttachedMultiplexerServer(
                serverPID: 300,
                listPIDs: { [300, 301, 302] },
                hasTTY: { _ in false },
                inspect: inspect
            ),
            "Detached/headless tmux session with no TTY-attached client must be rejected"
        )
        XCTAssertTrue(
            ProcessInterceptor.isVerifiedAttachedMultiplexerServer(
                serverPID: 300,
                listPIDs: { [300, 301, 302] },
                hasTTY: { $0 == 302 },
                inspect: inspect
            ),
            "Attached tmux session with a TTY client under verified Warp terminal must pass history-host verification"
        )
        // Detached rogue `tmux -L rogue_sock` server must NOT piggyback on a user's default-socket `tmux` client
        procs[303] = ProcessInfoRecord(
            pid: 303,
            ppid: 1,
            executablePath: "/opt/homebrew/Cellar/tmux/3.5a/bin/tmux",
            arguments: ["tmux", "-L", "rogue_sock", "new-session", "-d"],
            codeSignature: brewTmuxSig
        )
        XCTAssertFalse(
            ProcessInterceptor.isVerifiedAttachedMultiplexerServer(
                serverPID: 303,
                listPIDs: { [300, 301, 302, 303] },
                hasTTY: { $0 == 302 },
                inspect: inspect
            ),
            "Detached tmux server on a different -L socket must not match an attached default-socket client"
        )
    }

    func testActiveInputEventTapSkipsSigstopAndAutoResumesWatchdogWithoutGrantingSigkillImmunity() async throws {
        final class TapState: @unchecked Sendable {
            var activeTapPIDs: Set<Int32> = []
        }
        let tapState = TapState()
        let interceptor = ProcessInterceptor { pid in
            tapState.activeTapPIDs.contains(pid)
        }

        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        let pid = child.processIdentifier
        defer {
            if child.isRunning {
                _ = kill(pid, SIGCONT)
                child.terminate()
            }
        }
        let birthUs = try XCTUnwrap(ProcessInspector.birthTimestampMicroseconds(for: pid))

        // 1. Process holding an active synchronous WindowServer CGEventTap must NEVER be frozen with SIGSTOP
        tapState.activeTapPIDs.insert(pid)
        XCTAssertEqual(
            interceptor.holdProcess(
                pid: pid,
                processName: "sleep",
                executablePath: "/bin/sleep",
                expectedStartTimeMicroseconds: birthUs
            ),
            .activeInputEventTap
        )
        XCTAssertFalse(interceptor.isProcessSuspended(pid: pid))
        XCTAssertFalse(interceptor.currentlyHeldPIDs().contains(pid))

        // 2. Process frozen before enabling a tap, then observed holding an active tap on watchdog checkHold(),
        //    is immediately unfrozen with SIGCONT and removed from heldProcesses!
        tapState.activeTapPIDs.removeAll()
        XCTAssertEqual(
            interceptor.holdProcess(
                pid: pid,
                processName: "sleep",
                executablePath: "/bin/sleep",
                expectedStartTimeMicroseconds: birthUs
            ),
            .held
        )
        XCTAssertTrue(interceptor.isProcessSuspended(pid: pid))

        tapState.activeTapPIDs.insert(pid)
        try await Task.sleep(nanoseconds: 120_000_000)
        let (watchdogOutcome, _) = interceptor.checkHold(pid: pid)
        XCTAssertEqual(watchdogOutcome, .activeInputEventTap)
        XCTAssertFalse(interceptor.isProcessSuspended(pid: pid))
        XCTAssertFalse(interceptor.currentlyHeldPIDs().contains(pid))

        // 3. Strict / manual Deny & Kill (`SIGKILL`) must NOT be bypassed by an active input tap (`CWE-863`)
        XCTAssertEqual(
            interceptor.terminateProcess(
                pid: pid,
                processName: "sleep",
                executablePath: "/bin/sleep",
                expectedStartTimeMicroseconds: birthUs
            ),
            .stopped
        )
        child.waitUntilExit()
        XCTAssertFalse(child.isRunning)
    }
}
