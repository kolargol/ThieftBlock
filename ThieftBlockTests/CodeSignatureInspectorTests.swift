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

    func testUnsignedFileReportsUnsignedAndInvalid() throws {
        let tempFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("unsigned-script-\(UUID().uuidString).sh")
        try "#!/bin/sh\necho hi\n".write(to: tempFile, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: tempFile) }

        let inspector = CodeSignatureInspector()
        let summary = inspector.inspect(executableOrBundlePath: tempFile.path, computeHash: true)
        XCTAssertFalse(summary.isSigned)
        XCTAssertFalse(summary.isValid)
        XCTAssertEqual(summary.sha256?.count, 64)
    }

    func testProcessInspectorReadsCurrentProcessRecord() {
        let procInspector = ProcessInspector()
        let record = procInspector.inspectProcess(pid: getpid())
        XCTAssertNotNil(record)
        XCTAssertEqual(record?.pid, getpid())
        XCTAssertFalse(record?.executablePath.isEmpty ?? true)
    }

    func testAuditTokenInspectionRejectsTamperedGenerationToken() throws {
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let kr = withUnsafeMutablePointer(to: &token) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), intPtr, &count)
            }
        }
        XCTAssertEqual(kr, KERN_SUCCESS)

        let procInspector = ProcessInspector()
        let validRecord = try XCTUnwrap(procInspector.inspectProcess(auditToken: token))
        XCTAssertEqual(validRecord.pid, getpid())

        // Increment PID generation counter (`val.7`) -> must reject stale/recycled audit token
        token.val.7 &+= 1
        XCTAssertEqual(CodeSignatureInspector().inspectAuditToken(token), CodeSignatureSummary())
        XCTAssertNil(procInspector.inspectProcess(auditToken: token))
    }
}
