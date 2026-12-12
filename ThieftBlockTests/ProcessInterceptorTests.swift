import Darwin
import Foundation
import XCTest
@testable import ThieftBlock

final class ProcessInterceptorTests: XCTestCase {
    func testCriticalSystemProcessesAreNeverSignaled() {
        let interceptor = ProcessInterceptor { _, _ in
            XCTFail("Protected process reached signal delivery")
            return EPERM
        }
        for pid: Int32 in [-1, 0, 1, getpid()] {
            XCTAssertEqual(interceptor.holdProcess(pid: pid, executablePath: "/bin/sleep"), .protectedProcess)
        }
        XCTAssertTrue(ProcessInterceptor.isProtectedExecutable("/usr/bin/ssh-agent"))
        XCTAssertFalse(ProcessInterceptor.isProtectedExecutable("/Users/Shared/ssh-agent"))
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
        XCTAssertEqual(interceptor.holdProcess(pid: pid, executablePath: "/usr/bin/ssh-agent"), .targetChanged)
        let holdOutcome = interceptor.holdProcess(pid: pid, executablePath: "/bin/sleep")
        guard case .held(let id) = holdOutcome else { return XCTFail("Unexpected outcome: \(holdOutcome)") }
        XCTAssertTrue(interceptor.currentlyHeldPIDs().contains(pid))

        // Wait briefly for kernel process state transition to SSTOP
        usleep(40_000)
        XCTAssertTrue(interceptor.isProcessSuspended(pid: pid), "Child process must be in BSD SSTOP suspended state after SIGSTOP.")

        // 2. Resume child via SIGCONT
        XCTAssertEqual(interceptor.resumeProcess(pid: pid, holdID: UUID()), .notHeld)
        let resumeOutcome = interceptor.resumeProcess(pid: pid, holdID: id)
        XCTAssertEqual(resumeOutcome, .resumed)
        XCTAssertFalse(interceptor.currentlyHeldPIDs().contains(pid))
        usleep(40_000)
        XCTAssertFalse(interceptor.isProcessSuspended(pid: pid), "Child process must leave SSTOP state after SIGCONT.")

        // 3. Terminate child via SIGKILL
        XCTAssertEqual(interceptor.terminateProcess(pid: pid, executablePath: "/bin/sleep", holdID: id), .notHeld)
        let killOutcome = interceptor.terminateProcess(pid: pid, executablePath: "/bin/sleep")
        XCTAssertEqual(killOutcome, .stopped)
        child.waitUntilExit()
        XCTAssertFalse(child.isRunning)
    }

    func testShellSafeguardUsesLiveExecutableAndSkipsSignal() throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/bash")
        child.standardInput = Pipe()
        try child.run()
        defer { if child.isRunning { child.terminate() } }
        let actor = ProcessInfoRecord(pid: child.processIdentifier, executablePath: "/bin/bash", processName: "untrusted label")
        let interceptor = ProcessInterceptor { _, _ in
            XCTFail("Interactive shell reached signal delivery")
            return EPERM
        }
        let (verdict, holdID, note) = ProtectionCoordinator.enforce(.stopped, actor: actor, kernelPreOpen: false, interceptor: interceptor)
        XCTAssertEqual(verdict, .notEnforced)
        XCTAssertNil(holdID)
        XCTAssertTrue(note?.contains("Interactive shell") == true)
    }
}
