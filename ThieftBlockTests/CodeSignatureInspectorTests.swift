import Foundation
import XCTest
@testable import ThieftBlock

final class CodeSignatureInspectorTests: XCTestCase {
    func testTeamRequirementRejectsMalformedClaimsAndUnrelatedSignatures() throws {
        for claim in ["", "ABCDEFGHI", "1234567890\"", "123456789\n", "a234567890"] {
            XCTAssertNil(CodeSignatureInspector.teamRequirement(claim, developerIDOnly: false))
            XCTAssertNil(CodeSignatureInspector.requirementString(forTeam: claim, developerIDOnly: false))
        }
        var code: SecStaticCode?
        XCTAssertEqual(SecStaticCodeCreateWithPath(URL(fileURLWithPath: "/bin/zsh") as CFURL, [], &code), errSecSuccess)
        let systemCode = try XCTUnwrap(code)
        for pinned in [true, false] {
            let requirement = try XCTUnwrap(CodeSignatureInspector.teamRequirement(
                AutoUpdateSecurityPolicy.expectedTeamID, developerIDOnly: pinned))
            XCTAssertNotEqual(SecStaticCodeCheckValidity(systemCode, [], requirement), errSecSuccess)
        }

        // Verify `subject.OU` is scoped strictly inside the Developer ID branch (`1.2.840.113635.100.6.1.13`)
        // so Apple HSM-signed Mac App Store (`.1.9`) and iOS-on-Mac App Store (`.1.3`) certificates are accepted
        // when `developerIDOnly == false`, while `developerIDOnly == true` omits App Store OIDs altogether.
        let devOnlyExpr = try XCTUnwrap(CodeSignatureInspector.requirementString(
            forTeam: "2SB5Z68H26", developerIDOnly: true))
        XCTAssertTrue(devOnlyExpr.contains("1.2.840.113635.100.6.1.13"))
        XCTAssertTrue(devOnlyExpr.contains("certificate leaf[subject.OU] = \"2SB5Z68H26\""))
        XCTAssertFalse(devOnlyExpr.contains("1.2.840.113635.100.6.1.9"))
        XCTAssertFalse(devOnlyExpr.contains("1.2.840.113635.100.6.1.3"))

        let storeAllowedExpr = try XCTUnwrap(CodeSignatureInspector.requirementString(
            forTeam: "2SB5Z68H26", developerIDOnly: false))
        XCTAssertTrue(storeAllowedExpr.contains(
            "(certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"2SB5Z68H26\")"
        ))
        XCTAssertTrue(storeAllowedExpr.contains("1.2.840.113635.100.6.1.9"))
        XCTAssertTrue(storeAllowedExpr.contains("1.2.840.113635.100.6.1.3"))
        XCTAssertFalse(storeAllowedExpr.hasPrefix("anchor apple generic and certificate leaf[subject.OU]"))
    }

    func testMacAppStoreAndIOSOnMacInstalledAppsPreserveVerifiedTeamID() throws {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: "/Applications") else { return }
        let inspector = CodeSignatureInspector()

        for entry in entries.sorted() where entry.hasSuffix(".app") {
            let appPath = "/Applications/" + entry
            var staticCode: SecStaticCode?
            guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: appPath) as CFURL, [], &staticCode) == errSecSuccess,
                  let code = staticCode else { continue }
            var infoRef: CFDictionary?
            guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
                  let dict = infoRef as? [String: Any],
                  let expectedTeam = dict[kSecCodeInfoTeamIdentifier as String] as? String,
                  expectedTeam.wholeMatch(of: #/[A-Z0-9]{10}/#) != nil,
                  let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate],
                  let leaf = certs.first else { continue }
            var cnRef: CFString?
            guard SecCertificateCopyCommonName(leaf, &cnRef) == errSecSuccess,
                  let cn = cnRef as String?,
                  (cn == "Apple Mac OS Application Signing" || cn == "Apple iPhone OS Application Signing") else {
                continue
            }
            guard SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), nil) == errSecSuccess else {
                continue
            }

            let summary = inspector.inspect(executableOrBundlePath: appPath, computeHash: false)
            XCTAssertTrue(summary.isSigned, "Expected signed summary for App Store app \(appPath)")
            XCTAssertTrue(summary.isValid, "Expected valid signature for App Store app \(appPath)")
            XCTAssertFalse(summary.isApplePlatformBinary, "Third-party/App Store cert \(appPath) must not report anchor apple platform binary")
            XCTAssertEqual(summary.teamID, expectedTeam, "App Store app \(appPath) (\(cn)) must preserve verified Team ID \(expectedTeam)")
            XCTAssertTrue(summary.hasVerifiedDeveloperTeam, "App Store app \(appPath) must report hasVerifiedDeveloperTeam == true")

            // `developerIDOnly: true` (used for ThieftBlock self-update pinning) must reject App Store certificates
            let devIDOnlyReq = try XCTUnwrap(CodeSignatureInspector.teamRequirement(expectedTeam, developerIDOnly: true))
            XCTAssertNotEqual(
                SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), devIDOnlyReq),
                errSecSuccess
            )
        }
    }

    func testUncachedBundleExecutableResolutionAndLiveVnodeTokenSkipPageZero() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-bundle-resolve-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        // 1. Standard macOS `.app` bundle: verify uncached on-disk Info.plist edits immediately update `resolveMainExecutable`
        //    and traversal `CFBundleExecutable` values (`../evil`) are rejected.
        let macApp = tempDir.appendingPathComponent("Sample.app", isDirectory: true)
        let macOSDir = macApp.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        let binA = macOSDir.appendingPathComponent("RunnerA")
        let binB = macOSDir.appendingPathComponent("RunnerB")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binA)
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/false"), to: binB)

        let plistURL = macApp.appendingPathComponent("Contents/Info.plist")
        let writePlist: (String) throws -> Void = { execName in
            let dict: [String: Any] = [
                "CFBundleIdentifier": "com.example.sample",
                "CFBundleExecutable": execName
            ]
            let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
            try data.write(to: plistURL, options: .atomic)
        }

        try writePlist("RunnerA")
        // Prime NSBundle cache intentionally to prove `resolveMainExecutable` does not get stuck on cached Info.plist
        _ = Bundle(path: macApp.path)?.executablePath
        XCTAssertEqual(CodeSignatureInspector.resolveMainExecutable(for: macApp.path), binA.path)

        try writePlist("RunnerB")
        XCTAssertEqual(CodeSignatureInspector.resolveMainExecutable(for: macApp.path), binB.path)

        let outsideBin = tempDir.appendingPathComponent("evil")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: outsideBin)
        try writePlist("../../evil")
        XCTAssertNotEqual(CodeSignatureInspector.resolveMainExecutable(for: macApp.path), outsideBin.path)

        // 2. iOS-on-Mac `WrappedBundle -> Wrapper/Inner.app` layout
        let iosWrapperApp = tempDir.appendingPathComponent("IOSWrapped.app", isDirectory: true)
        let innerApp = iosWrapperApp.appendingPathComponent("Wrapper/Inner.app", isDirectory: true)
        try fm.createDirectory(at: innerApp, withIntermediateDirectories: true)
        let innerExec = innerApp.appendingPathComponent("InnerExec")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: innerExec)
        let innerPlistData = try PropertyListSerialization.data(
            fromPropertyList: ["CFBundleIdentifier": "com.example.ios", "CFBundleExecutable": "InnerExec"],
            format: .xml,
            options: 0
        )
        try innerPlistData.write(to: innerApp.appendingPathComponent("Info.plist"))
        try fm.createSymbolicLink(
            atPath: iosWrapperApp.appendingPathComponent("WrappedBundle").path,
            withDestinationPath: "Wrapper/Inner.app"
        )
        XCTAssertEqual(
             URL(fileURLWithPath: CodeSignatureInspector.resolveMainExecutable(for: iosWrapperApp.path)).resolvingSymlinksInPath().path,
            innerExec.resolvingSymlinksInPath().path
        )

        // 3. Verify `queryLiveMappedExecutableVnodeToken` & `FileAccessMonitor.liveExecutableImageToken` skip `__PAGEZERO` (`0:0:0:0`)
        let vnodeToken = try XCTUnwrap(
            CodeSignatureInspector.queryLiveMappedExecutableVnodeToken(
                pid: getpid(),
                executablePath: ProcessInspector.executablePath(for: getpid()) ?? ""
            )
        )
        XCTAssertFalse(vnodeToken.hasPrefix("0:0:"), "Expected real mapped executable vnode stat instead of __PAGEZERO (got \(vnodeToken))")
        let fullToken = FileAccessMonitor.liveExecutableImageToken(for: getpid())
        XCTAssertFalse(fullToken.hasSuffix("#0:0:0:0"))
    }

    func testLiveProcessInspectionHandlesMoreThan32LowVMRegionsWithoutLosingSignature() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-many-vm-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        // Compile a tiny C helper that fragments >64 distinct uncoalesced VM regions (alternating PROT_READ / PROT_NONE)
        // at low hint addresses below/around image mappings, then sleeps while inspected.
        let cSource = tempDir.appendingPathComponent("many_regions.c")
        let binURL = tempDir.appendingPathComponent("many_regions")
        try """
        #include <sys/mman.h>
        #include <unistd.h>
        #include <stdint.h>
        int main(void) {
            const size_t page = (size_t)getpagesize();
            uintptr_t hint = 0x100000000ULL;
            for (int i = 0; i < 96; i++) {
                int prot = (i % 2 == 0) ? PROT_READ : PROT_NONE;
                void *p = mmap((void *)(hint + (uintptr_t)i * page * 2), page, prot, MAP_PRIVATE | MAP_ANON, -1, 0);
                (void)p;
            }
            sleep(5);
            return 0;
        }
        """.write(to: cSource, atomically: true, encoding: .utf8)

        let clang = Process()
        clang.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        clang.arguments = ["-O0", cSource.path, "-o", binURL.path]
        try clang.run()
        clang.waitUntilExit()
        XCTAssertEqual(clang.terminationStatus, 0)

        let child = Process()
        child.executableURL = binURL
        try child.run()
        defer {
            if child.isRunning {
                child.terminate()
                child.waitUntilExit()
            }
        }
        usleep(80_000)

        var bsd = proc_bsdinfo()
        let bsdSz = Int32(MemoryLayout<proc_bsdinfo>.size)
        XCTAssertEqual(proc_pidinfo(child.processIdentifier, PROC_PIDTBSDINFO, 0, &bsd, bsdSz), bsdSz)

        let liveSummary = CodeSignatureInspector().inspectLiveProcess(
            pid: child.processIdentifier,
            startSec: bsd.pbi_start_tvsec,
            startUsec: bsd.pbi_start_tvusec,
            executablePath: binURL.path
        )
        XCTAssertTrue(liveSummary.isSigned)
        XCTAssertTrue(liveSummary.isValid, "Process with >32 fragmented VM mappings must retain valid signature")
        XCTAssertTrue(liveSummary.isAdHoc)
        XCTAssertNotNil(liveSummary.cdHash)

        let vnodeToken = CodeSignatureInspector.queryLiveMappedExecutableVnodeToken(
            pid: child.processIdentifier,
            executablePath: binURL.path
        )
        XCTAssertNotNil(vnodeToken)
        XCTAssertFalse(vnodeToken?.hasPrefix("0:0:") ?? true)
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

    func testNonBlockingBundlePlistAndDigestRejectWriterlessFIFOsSymlinksAndInvalidateOnEditCWE400() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-fifo-plist-\(UUID().uuidString)", isDirectory: true)
        let contentsDir = tempDir.appendingPathComponent("Fake.app/Contents", isDirectory: true)
        let macOSDir = contentsDir.appendingPathComponent("MacOS", isDirectory: true)
        try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let execURL = macOSDir.appendingPathComponent("runner")
        try "#!/bin/sh\nexit 0\n".write(to: execURL, atomically: true, encoding: .utf8)
        let plistURL = contentsDir.appendingPathComponent("Info.plist")

        // 1. Writerless FIFO named pipe at Contents/Info.plist must return nil immediately without blocking (CWE-400)
        XCTAssertEqual(mkfifo(plistURL.path, 0o600), 0)
        let inspector = CodeSignatureInspector()
        XCTAssertNil(inspector.cachedOrBundlePlistIdentifier(forExecutablePath: execURL.path))
        XCTAssertNil(CodeSignatureInspector.sha256Hex(forFileAt: plistURL.path))
        try fm.removeItem(at: plistURL)

        // 2. Symlinked Info.plist must be rejected via O_NOFOLLOW (CWE-59)
        let realPlist = tempDir.appendingPathComponent("real-Info.plist")
        let plistV1 = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.example.v1</string>
            <key>CFBundleExecutable</key><string>runner</string>
        </dict></plist>
        """
        try plistV1.write(to: realPlist, atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(at: plistURL, withDestinationURL: realPlist)
        XCTAssertNil(inspector.cachedOrBundlePlistIdentifier(forExecutablePath: execURL.path))
        XCTAssertNil(CodeSignatureInspector.sha256Hex(forFileAt: plistURL.path))
        try fm.removeItem(at: plistURL)

        // 3. Regular Info.plist resolves cleanly and invalidates immediately when modified on disk
        try plistV1.write(to: plistURL, atomically: true, encoding: .utf8)
        XCTAssertEqual(inspector.cachedOrBundlePlistIdentifier(forExecutablePath: execURL.path), "com.example.v1")
        let plistV2 = plistV1.replacingOccurrences(of: "com.example.v1", with: "com.example.v2.updated")
        try plistV2.write(to: plistURL, atomically: true, encoding: .utf8)
        XCTAssertEqual(inspector.cachedOrBundlePlistIdentifier(forExecutablePath: execURL.path), "com.example.v2.updated")
    }
}
