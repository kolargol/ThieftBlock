import Foundation
import XCTest
@testable import ThieftBlock

final class CodeSignatureInspectorTests: XCTestCase {
    func testTeamRequirementRejectsMalformedClaimsAndUnrelatedSignatures() throws {
        for claim in ["", "ABCDEFGHI", "1234567890\"", "123456789\n", "a234567890"] {
            XCTAssertNil(CodeSignatureInspector.teamRequirement(claim, developerIDOnly: false))
        }
        var code: SecStaticCode?
        XCTAssertEqual(SecStaticCodeCreateWithPath(URL(fileURLWithPath: "/bin/zsh") as CFURL, [], &code), errSecSuccess)
        let systemCode = try XCTUnwrap(code)
        for pinned in [true, false] {
            let requirement = try XCTUnwrap(CodeSignatureInspector.teamRequirement(
                AutoUpdateSecurityPolicy.expectedTeamID, developerIDOnly: pinned))
            XCTAssertNotEqual(SecStaticCodeCheckValidity(systemCode, [], requirement), errSecSuccess)
        }
    }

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
        XCTAssertTrue(validRecord.codeSignature.isValid)

        // Increment PID generation counter (`val.7`) -> must reject stale/recycled audit token
        token.val.7 &+= 1
        XCTAssertEqual(CodeSignatureInspector().inspectAuditToken(token), CodeSignatureSummary())
        XCTAssertNil(procInspector.inspectProcess(auditToken: token))
    }

    func testInPlaceExecutableOverwriteWithRestoredMtimeAndSizeInvalidatesSignatureCache() async throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-sig-cache-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let copiedBinary = tempDir.appendingPathComponent("copied-true")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: copiedBinary)

        let inspector = CodeSignatureInspector()
        let initial = await Task.detached(priority: .userInitiated) {
            inspector.inspect(executableOrBundlePath: copiedBinary.path)
        }.value
        XCTAssertTrue(initial.isSigned)
        XCTAssertTrue(initial.isValid)
        XCTAssertTrue(initial.isApplePlatformBinary)

        var beforeStat = stat()
        XCTAssertEqual(lstat(copiedBinary.path, &beforeStat), 0)

        // Overwrite in place (`O_TRUNC` preserves `st_dev` and `st_ino`), match exact `st_size`,
        // and restore original `st_mtimespec` via `futimens` (CWE-345 cache-poisoning reproduction).
        let fd = open(copiedBinary.path, O_WRONLY | O_TRUNC)
        XCTAssertGreaterThanOrEqual(fd, 0)
        var replacement = Data("#!/bin/sh\necho hijacked\n".utf8)
        let targetSize = Int(beforeStat.st_size)
        if replacement.count < targetSize {
            replacement.append(Data(repeating: 0x0A, count: targetSize - replacement.count))
        } else if replacement.count > targetSize {
            replacement = replacement.prefix(targetSize)
        }
        replacement.withUnsafeBytes { rawBuf in
            if let base = rawBuf.baseAddress {
                _ = Darwin.write(fd, base, rawBuf.count)
            }
        }
        var restoredTimes = [beforeStat.st_atimespec, beforeStat.st_mtimespec]
        XCTAssertEqual(futimens(fd, &restoredTimes), 0)
        close(fd)

        var afterStat = stat()
        XCTAssertEqual(lstat(copiedBinary.path, &afterStat), 0)
        XCTAssertEqual(afterStat.st_dev, beforeStat.st_dev)
        XCTAssertEqual(afterStat.st_ino, beforeStat.st_ino)
        XCTAssertEqual(afterStat.st_size, beforeStat.st_size)
        XCTAssertEqual(afterStat.st_mtimespec.tv_sec, beforeStat.st_mtimespec.tv_sec)
        XCTAssertEqual(afterStat.st_mtimespec.tv_nsec, beforeStat.st_mtimespec.tv_nsec)

        let afterOverwrite = await Task.detached(priority: .userInitiated) {
            inspector.inspect(executableOrBundlePath: copiedBinary.path)
        }.value
        XCTAssertFalse(afterOverwrite.isValid, "In-place overwrite with restored mtime must never return a cached valid signature")
        XCTAssertFalse(afterOverwrite.isApplePlatformBinary)
    }

    func testSymlinkedExecutableTargetOverwriteInvalidatesSignatureCache() async throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-sig-symlink-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let targetBinary = tempDir.appendingPathComponent("cellar-tool")
        let symlinkBinary = tempDir.appendingPathComponent("bin-tool")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: targetBinary)
        try fm.createSymbolicLink(at: symlinkBinary, withDestinationURL: targetBinary)

        let inspector = CodeSignatureInspector()
        let initial = await Task.detached(priority: .userInitiated) {
            inspector.inspect(executableOrBundlePath: symlinkBinary.path)
        }.value
        XCTAssertTrue(initial.isValid)
        XCTAssertTrue(initial.isApplePlatformBinary)

        // Overwrite the symlink's target file in place without touching the symlink inode itself
        try "#!/bin/sh\necho tampered\n".write(to: targetBinary, atomically: false, encoding: .utf8)

        let afterTargetTamper = await Task.detached(priority: .userInitiated) {
            inspector.inspect(executableOrBundlePath: symlinkBinary.path)
        }.value
        XCTAssertFalse(afterTargetTamper.isValid, "Modifying a symlink target must invalidate cached signature of the symlink path")
        XCTAssertFalse(afterTargetTamper.isApplePlatformBinary)
    }

    func testLiveProcessInspectionRejectsAtomicPostExecRenameToAppleOrApprovedBinary() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-toctou-live-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        // Build an ad-hoc signed running binary at `execURL` by copying `/bin/sleep` and stripping/re-signing ad-hoc
        let execURL = tempDir.appendingPathComponent("identity-probe")
        try fm.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: execURL)
        let resign = Process()
        resign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        resign.arguments = ["--force", "--sign", "-", execURL.path]
        try resign.run()
        resign.waitUntilExit()
        XCTAssertEqual(resign.terminationStatus, 0)

        // Stage a genuine Apple-signed platform binary ready to be renamed onto `execURL` after exec
        let appleReplacementURL = tempDir.appendingPathComponent("apple-sleep")
        try fm.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: appleReplacementURL)
        let appleSig = CodeSignatureInspector().inspect(executableOrBundlePath: appleReplacementURL.path)
        XCTAssertTrue(appleSig.isValid)
        XCTAssertTrue(appleSig.isApplePlatformBinary)

        let child = Process()
        child.executableURL = execURL
        child.arguments = ["5"]
        try child.run()
        defer {
            if child.isRunning { child.terminate() }
            child.waitUntilExit()
        }

        // Verify live inspection of the undisturbed ad-hoc process sees its real ad-hoc identity (not Apple platform)
        let procInspector = ProcessInspector()
        let beforeSwap = try XCTUnwrap(procInspector.inspectProcess(pid: child.processIdentifier))
        XCTAssertTrue(beforeSwap.codeSignature.isAdHoc)
        XCTAssertFalse(beforeSwap.codeSignature.isApplePlatformBinary)

        // CWE-367 TOCTOU attack: atomically rename the genuine Apple-signed binary over `execURL` while `child` runs
        XCTAssertEqual(Darwin.rename(appleReplacementURL.path, execURL.path), 0)

        let afterSwap = try XCTUnwrap(procInspector.inspectProcess(pid: child.processIdentifier))
        XCTAssertFalse(afterSwap.codeSignature.isApplePlatformBinary, "Post-exec atomic rename must never grant the replacement binary's Apple signature")
        XCTAssertFalse(afterSwap.codeSignature.isValid, "Post-exec atomic rename must invalidate trust for the mismatched running guest")
        XCTAssertNotEqual(afterSwap.codeSignature.cdHash, appleSig.cdHash)
    }

    func testLiveProcessInspectionPreservesGenuineAppleProcessIdentity() async throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["3"]
        try child.run()
        defer {
            if child.isRunning { child.terminate() }
            child.waitUntilExit()
        }

        let pid = child.processIdentifier
        let rawRecord = await Task.detached(priority: .userInitiated) {
            ProcessInspector().inspectProcess(pid: pid)
        }.value
        let record = try XCTUnwrap(rawRecord)
        XCTAssertTrue(record.codeSignature.isSigned)
        XCTAssertTrue(record.codeSignature.isValid)
        XCTAssertTrue(record.codeSignature.isApplePlatformBinary)
        XCTAssertFalse(record.codeSignature.isAdHoc)
    }

    func testProcessInspectionDetectsSuspiciousEnvironmentFlagsPlacedAfter256PaddingEntries() async throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-env-pad-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        // Re-sign a non-platform copy of `/bin/sleep` so macOS SIP does not redact `KERN_PROCARGS2` envp
        // (matching third-party Electron/browser/CLI owner binaries where DYLD_*/NODE_OPTIONS/PYTHONPATH hooks apply).
        let targetBin = tempDir.appendingPathComponent("owner-helper")
        try fm.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: targetBin)
        let resign = Process()
        resign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        resign.arguments = ["--force", "--sign", "-", targetBin.path]
        try resign.run()
        resign.waitUntilExit()
        XCTAssertEqual(resign.terminationStatus, 0)

        var orderedEnvStrings: [String] = (0..<400).map { idx in
            String(format: "TB_HARMLESS_PAD_%04d=benign_value_%04d", idx, idx)
        }
        orderedEnvStrings.append("DYLD_LIBRARY_PATH=/tmp/injected_libs")
        orderedEnvStrings.append("SSLKEYLOGFILE=/tmp/stolen_tls_keys.log")
        orderedEnvStrings.append("PYTHONPATH=/tmp/untrusted_hook")
        orderedEnvStrings.append("NODE_OPTIONS=--require /tmp/malicious_preload.js")

        let argvStrings = [targetBin.path, "5"]
        let cArgv: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) } + [nil]
        let cEnvp: [UnsafeMutablePointer<CChar>?] = orderedEnvStrings.map { strdup($0) } + [nil]
        defer {
            for ptr in cArgv where ptr != nil { free(ptr) }
            for ptr in cEnvp where ptr != nil { free(ptr) }
        }

        var spawnedPID: pid_t = 0
        let spawnErr = cArgv.withUnsafeBufferPointer { argBuf in
            cEnvp.withUnsafeBufferPointer { envBuf in
                posix_spawn(&spawnedPID, targetBin.path, nil, nil, argBuf.baseAddress, envBuf.baseAddress)
            }
        }
        XCTAssertEqual(spawnErr, 0)
        XCTAssertGreaterThan(spawnedPID, 1)
        defer {
            if spawnedPID > 1 {
                _ = kill(spawnedPID, SIGKILL)
                var status: Int32 = 0
                _ = waitpid(spawnedPID, &status, 0)
            }
        }

        let targetPID = spawnedPID
        let rawRecord = await Task.detached(priority: .userInitiated) {
            ProcessInspector().inspectProcess(pid: targetPID)
        }.value
        let record = try XCTUnwrap(rawRecord)
        XCTAssertTrue(record.suspiciousFlags.contains("DYLD_LIBRARY_PATH"))
        XCTAssertTrue(record.suspiciousFlags.contains("SSLKEYLOGFILE"))
        XCTAssertTrue(record.suspiciousFlags.contains("PYTHONPATH"))
        XCTAssertTrue(record.suspiciousFlags.contains("NODE_OPTIONS"))
    }

    func testLiveProcessInspectionUsesKernelVerifiedCacheWithoutBreakingTOCTOU() throws {
        let inspector = CodeSignatureInspector()

        // Spawn a live Apple-signed `/bin/sleep` process and measure cold vs 100 warm `inspectLiveProcess` calls
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/sleep")
        proc.arguments = ["5"]
        try proc.run()
        defer {
            if proc.isRunning {
                proc.terminate()
                proc.waitUntilExit()
            }
        }
        let pid = proc.processIdentifier
        var bsd = proc_bsdinfo()
        let bsdSz = Int32(MemoryLayout<proc_bsdinfo>.size)
        XCTAssertEqual(proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, bsdSz), bsdSz)

        let coldSummary = inspector.inspectLiveProcess(
            pid: pid,
            startSec: bsd.pbi_start_tvsec,
            startUsec: bsd.pbi_start_tvusec,
            executablePath: "/bin/sleep"
        )
        XCTAssertTrue(coldSummary.isSigned)
        XCTAssertTrue(coldSummary.isValid)
        XCTAssertTrue(coldSummary.isApplePlatformBinary)
        XCTAssertNotNil(coldSummary.cdHash)

        let t0 = CFAbsoluteTimeGetCurrent()
        for _ in 0..<100 {
            let warm = inspector.inspectLiveProcess(
                pid: pid,
                startSec: bsd.pbi_start_tvsec,
                startUsec: bsd.pbi_start_tvusec,
                executablePath: "/bin/sleep"
            )
            XCTAssertEqual(warm, coldSummary)
        }
        let elapsedMs = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
        XCTAssertLessThan(
            elapsedMs,
            50.0,
            "100 warm kernel-verified inspectLiveProcess calls must avoid repeated SecCodeCheckValidity overhead (got \(elapsedMs) ms)"
        )

        // Verify post-exec `rename()` TOCTOU STILL fails closed even when the replacement signed binary at `runnerPath` was pre-cached!
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-cache-toctou-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let runnerURL = tempDir.appendingPathComponent("runner")
        let decoySignedURL = tempDir.appendingPathComponent("decoy-signed")
        try fm.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: runnerURL)
        try fm.copyItem(at: URL(fileURLWithPath: "/bin/cat"), to: decoySignedURL)

        let resign = Process()
        resign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        resign.arguments = ["--force", "--sign", "-", runnerURL.path]
        try resign.run()
        resign.waitUntilExit()
        XCTAssertEqual(resign.terminationStatus, 0)

        let runnerProc = Process()
        runnerProc.executableURL = runnerURL
        runnerProc.arguments = ["5"]
        try runnerProc.run()
        defer {
            if runnerProc.isRunning {
                runnerProc.terminate()
                runnerProc.waitUntilExit()
            }
        }

        // Swap `runner` on disk with Apple-signed `/bin/cat` and warm the static path cache at `runnerURL.path`
        XCTAssertEqual(Darwin.rename(decoySignedURL.path, runnerURL.path), 0)
        let diskCached = inspector.inspect(executableOrBundlePath: runnerURL.path)
        XCTAssertTrue(diskCached.isApplePlatformBinary)

        var runnerBsd = proc_bsdinfo()
        XCTAssertEqual(proc_pidinfo(runnerProc.processIdentifier, PROC_PIDTBSDINFO, 0, &runnerBsd, bsdSz), bsdSz)
        let swappedLive = inspector.inspectLiveProcess(
            pid: runnerProc.processIdentifier,
            startSec: runnerBsd.pbi_start_tvsec,
            startUsec: runnerBsd.pbi_start_tvusec,
            executablePath: runnerURL.path
        )
        XCTAssertFalse(swappedLive.isValid, "Post-exec renamed binary must fail closed even if on-disk path is cached")
        XCTAssertFalse(swappedLive.isApplePlatformBinary)
    }
}
