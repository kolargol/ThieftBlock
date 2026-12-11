import Darwin
import Foundation
import XCTest
@testable import ThieftBlock

final class ProcessInterceptorTests: XCTestCase {
    func testCriticalSystemProcessesAreNeverSignaled() {
        let interceptor = ProcessInterceptor()
        XCTAssertFalse(interceptor.isSafeToSignal(pid: 1, processName: "launchd"))
        XCTAssertFalse(interceptor.isSafeToSignal(pid: getpid(), processName: "ThieftBlock"))
        XCTAssertFalse(interceptor.isSafeToSignal(pid: 500, processName: "WindowServer"))
        XCTAssertFalse(interceptor.isSafeToSignal(pid: 501, processName: "secd"))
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
        let holdOutcome = interceptor.holdProcess(pid: pid, processName: "sleep")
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

        // 3. Terminate child via SIGKILL
        let killOutcome = interceptor.terminateProcess(pid: pid, processName: "sleep")
        XCTAssertEqual(killOutcome, .stopped)
        child.waitUntilExit()
        XCTAssertFalse(child.isRunning)
    }
}
