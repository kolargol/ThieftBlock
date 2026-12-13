import Darwin
import Foundation
import XCTest
@testable import ThieftBlock

final class ProcessInterceptorTests: XCTestCase {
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
        XCTAssertFalse(ProcessInterceptor.isProtectedSystemExecutable("/usr/bin/ssh-agent") == false)
        XCTAssertTrue(ProcessInterceptor.isProtectedSystemExecutable("/usr/local/MacGPG2/bin/gpg-agent"))
        XCTAssertTrue(ProcessInterceptor.isProtectedSystemExecutable("/opt/homebrew/bin/gpg-agent"))

        // Malware spoofing protected system or shell basenames from writable paths MUST NOT gain signal immunity!
        XCTAssertTrue(interceptor.isSafeToSignal(pid: 99999, processName: "Finder", executablePath: "/tmp/Finder"))
        XCTAssertTrue(interceptor.isSafeToSignal(pid: 99999, processName: "secd", executablePath: "/Users/Shared/secd"))
        XCTAssertTrue(interceptor.isSafeToSignal(pid: 99999, processName: "cfprefsd", executablePath: "/System/Volumes/Data/tmp/cfprefsd"))
        XCTAssertFalse(ProcessInterceptor.isInteractiveShellSession(executablePath: "/tmp/zsh", arguments: ["-zsh"]))
        XCTAssertTrue(ProcessInterceptor.isInteractiveShellSession(executablePath: "/bin/zsh", arguments: ["-zsh"]))
    }

    func testRealProcessHoldResumeAndTerminateLifecycle() throws {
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

        // Wait briefly for kernel process state transition to SSTOP
        usleep(40_000)
        XCTAssertTrue(interceptor.isProcessSuspended(pid: pid), "Child process must be in BSD SSTOP suspended state after SIGSTOP.")

        // 2. Resume child via SIGCONT
        let resumeOutcome = interceptor.resumeProcess(pid: pid)
        XCTAssertEqual(resumeOutcome, .resumed)
        XCTAssertFalse(interceptor.currentlyHeldPIDs().contains(pid))
        usleep(40_000)
        XCTAssertFalse(interceptor.isProcessSuspended(pid: pid), "Child process must leave SSTOP state after SIGCONT.")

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
}
