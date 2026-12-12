import Foundation
import XCTest
@testable import ThieftBlock

final class CodeSignatureInspectorTests: XCTestCase {
    func testAppleSystemBinarySignatureVerification() async {
        let summary = await Task.detached(priority: .userInitiated) {
            let inspector = CodeSignatureInspector()
            return inspector.inspect(executableOrBundlePath: "/bin/zsh", computeHash: true)
        }.value

        XCTAssertTrue(summary.isSigned)
        XCTAssertTrue(summary.isValid)
        XCTAssertTrue(summary.isApplePlatformBinary)
        XCTAssertNotNil(summary.sha256)
        XCTAssertEqual(summary.sha256?.count, 64)
    }

    func testUnsignedFileReportsUnsignedAndInvalid() {
        let inspector = CodeSignatureInspector()
        let summary = inspector.inspect(executableOrBundlePath: "/etc/hosts", computeHash: true)
        XCTAssertFalse(summary.isSigned)
        XCTAssertFalse(summary.isValid)
        XCTAssertEqual(summary.sha256?.count, 64)
    }

    func testLiveSignerDoesNotReuseOfflineFileSummary() async throws {
        let sleep = Process()
        sleep.executableURL = URL(fileURLWithPath: "/bin/sleep")
        sleep.arguments = ["60"]
        try sleep.run()
        defer { sleep.terminate(); sleep.waitUntilExit() }

        let signatures = CodeSignatureInspector()
        let path = try XCTUnwrap(ProcessInspector.executablePath(for: sleep.processIdentifier))
        let offline = signatures.inspect(executableOrBundlePath: path, computeHash: true)
        XCTAssertNotNil(offline.sha256)
        let inspector = ProcessInspector(signatureInspector: signatures)
        let live = try XCTUnwrap(inspector.inspectProcess(pid: sleep.processIdentifier)).codeSignature
        XCTAssertTrue(live.isValid)
        XCTAssertTrue(live.isApplePlatformBinary)
        XCTAssertEqual(live.bundleID, offline.bundleID)
        XCTAssertNil(live.sha256, "Runtime authorization must not reuse a path-derived summary")
    }

    func testAuditTokenCannotFallBackToSamePIDWithDifferentGeneration() async throws {
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &token) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        XCTAssertEqual(result, KERN_SUCCESS)
        let inspector = ProcessInspector()
        XCTAssertEqual(try XCTUnwrap(inspector.inspectProcess(auditToken: token)).pid, getpid())
        token.val.7 &+= 1
        XCTAssertEqual(CodeSignatureInspector().inspectRunning(.auditToken(token)), CodeSignatureSummary())
        XCTAssertNil(inspector.inspectProcess(auditToken: token))
    }

    func testProcessInspectorReadsCurrentProcessRecord() {
        let procInspector = ProcessInspector()
        let record = procInspector.inspectProcess(pid: getpid())
        XCTAssertNotNil(record)
        XCTAssertEqual(record?.pid, getpid())
        XCTAssertFalse(record?.executablePath.isEmpty ?? true)
    }
}
