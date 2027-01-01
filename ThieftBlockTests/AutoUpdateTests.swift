import AppKit
import CryptoKit
import Darwin
import Foundation
import SwiftUI
import XCTest
@testable import ThieftBlock

private final class MockUpdateURLProtocol: URLProtocol {
    nonisolated(unsafe) static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler, let url = request.url else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (response, data) = try handler(request)
            if (300...399).contains(response.statusCode),
               let loc = response.value(forHTTPHeaderField: "Location"),
               let redirectURL = URL(string: loc, relativeTo: url) {
                var redirectReq = URLRequest(url: redirectURL)
                redirectReq.httpMethod = "GET"
                client?.urlProtocol(self, wasRedirectedTo: redirectReq, redirectResponse: response)
                return
            }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            // Deliver multiple chunks to exercise cumulative response limits.
            let midpoint = data.count / 2
            if midpoint > 0 { client?.urlProtocol(self, didLoad: data.prefix(midpoint)) }
            client?.urlProtocol(self, didLoad: data.suffix(from: midpoint))
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

@MainActor
final class AutoUpdateTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("AutoUpdateTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        MockUpdateURLProtocol.handler = nil
        LocalizationManager.shared.setPreference(.system)
        try? FileManager.default.removeItem(at: tempDir)
        try super.tearDownWithError()
    }

    func testManifestValidationAcceptsPinnedHTTPSNewerVersionAndBlocksDowngradeHTTPAndUntrustedHosts() throws {
        let updater = AutoUpdateManager(stagingRootDirectory: tempDir.appendingPathComponent("Staging"))
        let validSHA = String(repeating: "a1b2c3d4", count: 8) // 64 hex chars

        // 1. Valid newer release at https://saturn.onefellow.com/d/ThieftBlock-1.1.2-macOS.dmg
        let validManifest = UpdateManifest(
            version: "1.1.2",
            buildNumber: 5,
            minimumSystemVersion: "14.0",
            publishedAt: "2026-12-12T15:15:00Z",
            downloadURL: "https://saturn.onefellow.com/d/ThieftBlock-1.1.2-macOS.dmg",
            sha256: validSHA,
            sizeBytes: 4_194_304,
            bundleIdentifier: "pro.thieftblock.macos",
            teamIdentifier: "74K56878JF",
            releaseNotes: "Signed macOS security update."
        )
        let validJSON = try JSONEncoder().encode(validManifest)

        let parsedNewer = try updater.parseAndValidateManifest(
            data: validJSON,
            currentVersion: "1.1.1",
            currentBuild: 4,
            currentOSVersion: OperatingSystemVersion(majorVersion: 15, minorVersion: 2, patchVersion: 0)
        )
        XCTAssertTrue(parsedNewer.isNewer)
        XCTAssertEqual(parsedNewer.manifest.version, "1.1.2")

        // 2. Anti-downgrade & same-version check
        let sameVersion = try updater.parseAndValidateManifest(
            data: validJSON,
            currentVersion: "1.1.2",
            currentBuild: 5
        )
        XCTAssertFalse(sameVersion.isNewer)

        let downgradeCheck = try updater.parseAndValidateManifest(
            data: validJSON,
            currentVersion: "1.2.0",
            currentBuild: 10
        )
        XCTAssertFalse(downgradeCheck.isNewer)

        // Same marketing version with higher build number IS accepted
        let newerBuildCheck = try updater.parseAndValidateManifest(
            data: validJSON,
            currentVersion: "1.1.2",
            currentBuild: 4
        )
        XCTAssertTrue(newerBuildCheck.isNewer)

        // 3. Plaintext HTTP downloadURL MUST be blocked
        var httpManifest = validManifest
        httpManifest.downloadURL = "http://saturn.onefellow.com/d/ThieftBlock-1.1.2-macOS.dmg"
        XCTAssertThrowsError(
            try updater.parseAndValidateManifest(data: try JSONEncoder().encode(httpManifest), currentVersion: "1.0.0", currentBuild: 1)
        ) { err in
            guard case AutoUpdateError.insecureTransport = err else {
                return XCTFail("Expected insecureTransport error, got \(err)")
            }
        }

        // 4. Unpinned third-party download host MUST be blocked
        var evilHostManifest = validManifest
        evilHostManifest.downloadURL = "https://attacker.example.com/d/ThieftBlock-1.1.2-macOS.dmg"
        XCTAssertThrowsError(
            try updater.parseAndValidateManifest(data: try JSONEncoder().encode(evilHostManifest), currentVersion: "1.0.0", currentBuild: 1)
        ) { err in
            guard case AutoUpdateError.untrustedDownloadHost = err else {
                return XCTFail("Expected untrustedDownloadHost error, got \(err)")
            }
        }

        // 5. Wrong Team ID or non-.dmg payload MUST be rejected
        var wrongTeamManifest = validManifest
        wrongTeamManifest.teamIdentifier = "FAKE999999"
        XCTAssertThrowsError(
            try updater.parseAndValidateManifest(data: try JSONEncoder().encode(wrongTeamManifest), currentVersion: "1.0.0", currentBuild: 1)
        )

        var scriptURLManifest = validManifest
        scriptURLManifest.downloadURL = "https://saturn.onefellow.com/d/install.sh"
        XCTAssertThrowsError(
            try updater.parseAndValidateManifest(data: try JSONEncoder().encode(scriptURLManifest), currentVersion: "1.0.0", currentBuild: 1)
        )

        // 6. Incompatible future macOS minimumSystemVersion MUST be rejected
        var futureOSManifest = validManifest
        futureOSManifest.minimumSystemVersion = "99.0"
        XCTAssertThrowsError(
            try updater.parseAndValidateManifest(
                data: try JSONEncoder().encode(futureOSManifest),
                currentVersion: "1.0.0",
                currentBuild: 1,
                currentOSVersion: OperatingSystemVersion(majorVersion: 15, minorVersion: 0, patchVersion: 0)
            )
        ) { err in
            guard case AutoUpdateError.incompatibleSystemVersion = err else {
                return XCTFail("Expected incompatibleSystemVersion, got \(err)")
            }
        }
    }

    func testSecure0700StagingSymlinkRejectionAndSHA256IntegrityCheck() throws {
        let stagingRoot = tempDir.appendingPathComponent("Updates", isDirectory: true)
        let updater = AutoUpdateManager(stagingRootDirectory: stagingRoot)

        // 1. Secure `0700` session directory creation & permission/symlink tampering checks
        let sessionDir = try updater.createSecureStagingSessionDirectory()
        XCTAssertNoThrow(try AutoUpdateManager.verifySecureOwnedDirectory(atPath: sessionDir.path))

        // Group/world-writable directory (`0755`) must fail verification
        _ = chmod(sessionDir.path, 0o755)
        XCTAssertThrowsError(try AutoUpdateManager.verifySecureOwnedDirectory(atPath: sessionDir.path))
        _ = chmod(sessionDir.path, 0o700)

        // Symlink posing as staging directory must fail `lstat` verification
        let symlinkPath = tempDir.appendingPathComponent("symlink-stage").path
        _ = symlink(sessionDir.path, symlinkPath)
        XCTAssertThrowsError(try AutoUpdateManager.verifySecureOwnedDirectory(atPath: symlinkPath))

        // 2. Streaming SHA-256 & byte-size check
        let payloadBytes = Data("ThieftBlock-Signed-DMG-Test-Payload".utf8)
        let dmgFile = sessionDir.appendingPathComponent("test.dmg")
        try payloadBytes.write(to: dmgFile)

        let expectedHex = SHA256.hash(data: payloadBytes).map { String(format: "%02x", $0) }.joined()
        XCTAssertNoThrow(
            try AutoUpdateManager.verifyFileSHA256(
                atPath: dmgFile.path,
                expectedHex: expectedHex,
                expectedSizeBytes: Int64(payloadBytes.count)
            )
        )

        // Tamper 1 byte -> must throw `.sha256Mismatch`
        var tampered = payloadBytes
        tampered[0] ^= 0xFF
        try tampered.write(to: dmgFile)
        XCTAssertThrowsError(
            try AutoUpdateManager.verifyFileSHA256(atPath: dmgFile.path, expectedHex: expectedHex)
        ) { err in
            guard case AutoUpdateError.sha256Mismatch = err else {
                return XCTFail("Expected sha256Mismatch, got \(err)")
            }
        }
    }

    nonisolated func testPinnedDeveloperIDSecRequirementAcceptsGenuineSignedAppAndRejectsUnsignedAdHocAndVersionReplay() throws {
        let localTemp = FileManager.default.temporaryDirectory
            .appendingPathComponent("AutoUpdateSigTest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: localTemp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: localTemp) }

        // 1. Create a fake ad-hoc signed `.app` bundle claiming `pro.thieftblock.macos` -> MUST BE REJECTED!
        let fakeAppURL = localTemp.appendingPathComponent("FakeThieftBlock.app", isDirectory: true)
        let fakeMacOSDir = fakeAppURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeMacOSDir, withIntermediateDirectories: true)

        let fakeExec = fakeMacOSDir.appendingPathComponent("ThieftBlock")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: fakeExec)

        let fakePlist: [String: Any] = [
            "CFBundleIdentifier": "pro.thieftblock.macos",
            "CFBundleName": "ThieftBlock",
            "CFBundleExecutable": "ThieftBlock",
            "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": "9.9.9",
            "CFBundleVersion": "99"
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: fakePlist, format: .xml, options: 0)
        try plistData.write(to: fakeAppURL.appendingPathComponent("Contents/Info.plist"))

        // Unsigned fake app -> rejected
        XCTAssertThrowsError(
            try AutoUpdateManager.verifyStagedAppBundle(at: fakeAppURL, expectedVersion: "9.9.9", expectedBuildNumber: 99)
        )

        // Ad-hoc sign (`codesign --force --sign -`) -> STILL REJECTED because it lacks Apple Developer ID Team `74K56878JF`!
        let signProc = Process()
        signProc.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        signProc.arguments = ["--force", "--sign", "-", fakeAppURL.path]
        signProc.standardOutput = FileHandle.nullDevice
        signProc.standardError = FileHandle.nullDevice
        try signProc.run()
        signProc.waitUntilExit()

        XCTAssertThrowsError(
            try AutoUpdateManager.verifyStagedAppBundle(at: fakeAppURL, expectedVersion: "9.9.9", expectedBuildNumber: 99),
            "Ad-hoc signed bundle must NEVER pass pinned Developer ID Team 74K56878JF verification."
        ) { err in
            guard case AutoUpdateError.codeSignatureVerificationFailed = err else {
                return XCTFail("Expected codeSignatureVerificationFailed, got \(err)")
            }
        }

        // 2. If the real Developer ID–signed `dist/ThieftBlock.app` exists in workspace, verify it PASSES for its real version
        //    and FAILS anti-replay check if an attacker replays it under a fake manifest version `99.0.0`!
        let distAppURL = URL(fileURLWithPath: "/Users/zbyszek/Work/git/thieftblock/dist/ThieftBlock.app")
        let distPlistURL = distAppURL.appendingPathComponent("Contents/Info.plist")
        if FileManager.default.fileExists(atPath: distPlistURL.path),
           let distPlistData = try? Data(contentsOf: distPlistURL),
           let distPlist = try? PropertyListSerialization.propertyList(from: distPlistData, format: nil) as? [String: Any],
           let actualVer = distPlist["CFBundleShortVersionString"] as? String {
            let actualBuild = Int((distPlist["CFBundleVersion"] as? String) ?? "1")
            let sig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: distAppURL.path)
            if sig.isValid && !sig.isAdHoc && sig.teamID == AutoUpdateSecurityPolicy.expectedTeamID {
                XCTAssertNoThrow(
                    try AutoUpdateManager.verifyStagedAppBundle(
                        at: distAppURL,
                        expectedVersion: actualVer,
                        expectedBuildNumber: actualBuild
                    )
                )
                XCTAssertThrowsError(
                    try AutoUpdateManager.verifyStagedAppBundle(
                        at: distAppURL,
                        expectedVersion: "99.0.0",
                        expectedBuildNumber: 999
                    )
                ) { err in
                    guard case AutoUpdateError.bundleMetadataReplayMismatch = err else {
                        return XCTFail("Expected bundleMetadataReplayMismatch, got \(err)")
                    }
                }
            }
        }
    }

    func testStreamingLimitsRejectOversizedHeadersAndBodiesAndRemovePartialArchive() async throws {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockUpdateURLProtocol.self]
        let staging = tempDir.appendingPathComponent("Limits")
        let manager = AutoUpdateManager(stagingRootDirectory: staging, urlSessionConfiguration: cfg)
        let manifest = UpdateManifest(version: "2.0.0", downloadURL: "https://saturn.onefellow.com/d/test.dmg",
                                      sha256: String(repeating: "a", count: 64), sizeBytes: 8)
        for headerOnly in [true, false] {
            MockUpdateURLProtocol.handler = { request in
                let headers = headerOnly ? ["Content-Length": "300000000"] : [:]
                let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: headers)!
                return (response, Data(count: headerOnly ? 1 : AutoUpdateSecurityPolicy.maxManifestBytes + 1))
            }
            do {
                _ = try await manager.fetchLatestManifest(currentVersion: "1.0.0", currentBuild: 1)
                XCTFail("Expected manifest limit")
            } catch AutoUpdateError.invalidManifest(let reason) {
                XCTAssertTrue(reason.contains("64 KiB"))
            }
            do {
                _ = try await manager.downloadAndStageVerifiedUpdate(manifest: manifest, currentVersion: "1.0.0", currentBuild: 1)
                XCTFail("Expected archive limit")
            } catch AutoUpdateError.downloadSizeExceeded(let bytes) {
                XCTAssertGreaterThan(bytes, 8)
            }
            XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: staging.path).isEmpty)
        }
    }

    func testBoundedTransferAcceptsValidManifestAndVerifiesExactSizeArchive() async throws {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockUpdateURLProtocol.self]
        let manager = AutoUpdateManager(stagingRootDirectory: tempDir.appendingPathComponent("Exact"),
                                        urlSessionConfiguration: cfg)
        let manifest = UpdateManifest(version: "2.0.0", downloadURL: "https://saturn.onefellow.com/d/test.dmg",
                                      sha256: String(repeating: "a", count: 64), sizeBytes: 8)
        let payload = try JSONEncoder().encode(manifest)
        MockUpdateURLProtocol.handler = { request in
            let url = request.url!
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (response, url.pathExtension == "dmg" ? Data(count: 8) : payload)
        }
        let result = try await manager.fetchLatestManifest(currentVersion: "1.0.0", currentBuild: 1)
        XCTAssertTrue(result.isNewer)
        do {
            _ = try await manager.downloadAndStageVerifiedUpdate(manifest: result.manifest, currentVersion: "1.0.0", currentBuild: 1)
            XCTFail("Expected digest verification")
        } catch AutoUpdateError.sha256Mismatch { }
    }

    func testUnpinnedHTTPSRedirectIsBlockedAndCoordinatorPersistsAutoUpdatePreference() async throws {
        // 1. Simulate `https://saturn.onefellow.com/d/thieftblock-latest.json` issuing an HTTP 302 redirect to `https://evil.invalid/thieftblock-latest.json`
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 2
        cfg.protocolClasses = [MockUpdateURLProtocol.self]

        MockUpdateURLProtocol.handler = { req in
            let url = req.url!
            if url.host == "saturn.onefellow.com" {
                let redirectResp = HTTPURLResponse(
                    url: url,
                    statusCode: 302,
                    httpVersion: "HTTP/1.1",
                    headerFields: ["Location": "https://evil.invalid/d/thieftblock-latest.json"]
                )!
                return (redirectResp, Data())
            } else {
                XCTFail("UpdateTransfer must block redirect before requesting \(url)")
                let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
                return (resp, Data())
            }
        }

        let updater = AutoUpdateManager(
            manifestURL: URL(string: "https://saturn.onefellow.com/d/thieftblock-latest.json")!,
            stagingRootDirectory: tempDir.appendingPathComponent("RedirectStage"),
            urlSessionConfiguration: cfg
        )

        do {
            _ = try await updater.fetchLatestManifest(currentVersion: "1.0.0", currentBuild: 1)
            XCTFail("Redirect to unpinned host must not succeed as a valid manifest")
        } catch {
            // Expected: redirect cancelled -> HTTP 302 response fails 200..299 check or invalid manifest
        }

        // 2. Read-only `/Volumes/...` & AppTranslocation target path guard
        XCTAssertThrowsError(
            try AutoUpdateManager.validateTargetInstallBundleURL(URL(fileURLWithPath: "/Volumes/ThieftBlock 1.1.2/ThieftBlock.app"))
        )

        // 3. Coordinator persists `autoUpdateEnabled` preference across restarts
        let storageDir = tempDir.appendingPathComponent("CoordStorage", isDirectory: true)
        let coord1 = ProtectionCoordinator(
            homeDirectory: tempDir.path,
            storageDirectory: storageDir,
            autoUpdateManager: updater,
            autoStartMonitoring: false
        )
        XCTAssertTrue(coord1.autoUpdateEnabled)
        XCTAssertEqual(coord1.updateManifestFeedURLString, "https://saturn.onefellow.com/d/thieftblock-latest.json")
        coord1.autoUpdateEnabled = false

        let coord2 = ProtectionCoordinator(
            homeDirectory: tempDir.path,
            storageDirectory: storageDir,
            autoUpdateManager: updater,
            autoStartMonitoring: false
        )
        XCTAssertFalse(coord2.autoUpdateEnabled)
    }

    func testTahoeCompatibilityErrorClassificationAndLongMessageCompaction() throws {
        let updater = AutoUpdateManager(stagingRootDirectory: tempDir.appendingPathComponent("TahoeStage"))
        let validSHA = String(repeating: "c3d4e5f6", count: 8)
        let manifest = UpdateManifest(
            version: "1.1.4",
            buildNumber: 8,
            minimumSystemVersion: "14.0",
            downloadURL: "https://saturn.onefellow.com/d/ThieftBlock-1.1.4-macOS.dmg",
            sha256: validSHA,
            sizeBytes: 2_048_000
        )

        // 1. macOS Tahoe (macOS 26.x) passes minimumSystemVersion check cleanly
        let parsedTahoe = try updater.parseAndValidateManifest(
            data: try JSONEncoder().encode(manifest),
            currentVersion: "1.1.3",
            currentBuild: 7,
            currentOSVersion: OperatingSystemVersion(majorVersion: 26, minorVersion: 1, patchVersion: 0)
        )
        XCTAssertTrue(parsedTahoe.isNewer)

        // 2. Verbose multiline stderr / translocated paths are compacted & localized in English and Polish
        let floodedDittoStderr = (0..<25)
            .map { "ditto: /Applications/.ThieftBlock-update/Contents/File\($0): Operation not permitted" }
            .joined(separator: "\n")
        let stagingErr = AutoUpdateError.stagingDirectoryInsecure(floodedDittoStderr)
        let enMsg = stagingErr.localizedMessage(lang: .english)
        let plMsg = stagingErr.localizedMessage(lang: .polish)
        XCTAssertFalse(enMsg.contains("\n"), "Compacted error message must not contain multiline stderr floods.")
        XCTAssertLessThan(enMsg.count, 220)
        XCTAssertLessThan(plMsg.count, 220)

        let appMgmtErr = AutoUpdateError.appManagementPermissionRequired("/Applications/ThieftBlock.app")
        XCTAssertTrue(appMgmtErr.requiresAppManagementSettings)
        XCTAssertTrue(appMgmtErr.localizedMessage(lang: .english).contains("App Management"))
        XCTAssertTrue(appMgmtErr.localizedMessage(lang: .polish).contains("Zarządzanie aplikacjami"))

        // 3. ControlCenterView (Settings tab) and TrayPopoverView never expand past window/popover bounds even with long paths & errors
        let coord = ProtectionCoordinator(
            homeDirectory: tempDir.path,
            storageDirectory: tempDir.appendingPathComponent("LayoutStorage"),
            autoUpdateManager: updater,
            autoStartMonitoring: false
        )
        coord.selectedTab = .settings
        let veryLongRulePath = "/Users/extremely_long_username_on_macos_tahoe/Library/Application Support/CustomTools/Subdirectory/DeeplyNested/very_long_executable_binary_name_tool"
        coord.trustRules.append(
            TrustRule(
                executablePath: veryLongRulePath,
                processName: "very_long_executable_binary_name_tool",
                vaultID: nil,
                action: .allow
            )
        )

        for lang in [AppLanguage.english, AppLanguage.polish] {
            coord.appLanguage = lang
            let controlHosting = NSHostingController(rootView: ControlCenterView(coordinator: coord))
            controlHosting.sizingOptions = []
            let minSize = controlHosting.sizeThatFits(in: .zero)
            XCTAssertLessThanOrEqual(
                minSize.width,
                MenuBarController.defaultWindowSize.width,
                "ControlCenterView must never overflow default window width (\(lang.rawValue))."
            )

            let popoverHosting = NSHostingController(
                rootView: TrayPopoverView(coordinator: coord, onOpenControlCenter: { _ in }, onQuit: {})
            )
            let popoverFit = popoverHosting.sizeThatFits(in: NSSize(width: 500, height: 900))
            XCTAssertEqual(popoverFit.width, 380, accuracy: 1.0)
        }
    }

    func testAutoUpdateWaitsForExplicitUserActionAndSwapsInProcessWithoutSilentNoOp() async throws {
        // Requires Developer ID–signed `dist/ThieftBlock.app` in workspace to exercise full cryptographic staging + swap
        let distAppURL = URL(fileURLWithPath: "/Users/zbyszek/Work/git/thieftblock/dist/ThieftBlock.app")
        let distPlistURL = distAppURL.appendingPathComponent("Contents/Info.plist")
        guard FileManager.default.fileExists(atPath: distPlistURL.path),
              let distPlistData = try? Data(contentsOf: distPlistURL),
              let distPlist = try? PropertyListSerialization.propertyList(from: distPlistData, format: nil) as? [String: Any],
              let signedVersion = distPlist["CFBundleShortVersionString"] as? String else {
            throw XCTSkip("Signed distribution bundle unavailable")
        }
        let signedBuild = Int((distPlist["CFBundleVersion"] as? String) ?? "1") ?? 1
        let sig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: distAppURL.path)
        guard sig.isValid, !sig.isAdHoc, sig.teamID == AutoUpdateSecurityPolicy.expectedTeamID else {
            throw XCTSkip("Distribution bundle lacks the required signing identity")
        }

        // Package the genuine Developer ID–signed `.app` into a real temporary DMG served via MockUpdateURLProtocol
        let dmgSourceDir = tempDir.appendingPathComponent("DMGSrc", isDirectory: true)
        try FileManager.default.createDirectory(at: dmgSourceDir, withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: distAppURL, to: dmgSourceDir.appendingPathComponent("ThieftBlock.app"))

        let builtDMGURL = tempDir.appendingPathComponent("ThieftBlock-\(signedVersion)-macOS.dmg")
        let hdi = Process()
        hdi.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
        hdi.arguments = ["create", "-volname", "ThieftBlock", "-srcfolder", dmgSourceDir.path, "-ov", "-format", "UDZO", "-quiet", builtDMGURL.path]
        try hdi.run()
        hdi.waitUntilExit()
        guard hdi.terminationStatus == 0, let dmgBytes = try? Data(contentsOf: builtDMGURL) else {
            throw XCTSkip("Cannot create a test DMG")
        }

        let dmgSHA = SHA256.hash(data: dmgBytes).map { String(format: "%02x", $0) }.joined()
        let manifest = UpdateManifest(
            version: signedVersion,
            buildNumber: signedBuild,
            minimumSystemVersion: "14.0",
            downloadURL: "https://saturn.onefellow.com/d/ThieftBlock-\(signedVersion)-macOS.dmg",
            sha256: dmgSHA,
            sizeBytes: Int64(dmgBytes.count)
        )
        let manifestData = try JSONEncoder().encode(manifest)

        MockUpdateURLProtocol.handler = { req in
            let url = req.url!
            let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
            if url.path.hasSuffix(".json") {
                return (resp, manifestData)
            }
            return (resp, dmgBytes)
        }

        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockUpdateURLProtocol.self]
        let updater = AutoUpdateManager(
            manifestURL: URL(string: "https://saturn.onefellow.com/d/thieftblock-latest.json")!,
            stagingRootDirectory: tempDir.appendingPathComponent("LiveStage"),
            urlSessionConfiguration: cfg
        )

        // Create an older "installed" target app bundle in a writable directory
        let appsDir = tempDir.appendingPathComponent("Applications", isDirectory: true)
        try FileManager.default.createDirectory(at: appsDir, withIntermediateDirectories: true)
        let targetAppURL = appsDir.appendingPathComponent("ThieftBlock.app", isDirectory: true)
        try FileManager.default.createDirectory(at: targetAppURL.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try Data("old-marker".utf8).write(to: targetAppURL.appendingPathComponent("Contents/old.txt"))

        let coord = ProtectionCoordinator(
            homeDirectory: tempDir.path,
            storageDirectory: tempDir.appendingPathComponent("LiveCoordStorage"),
            autoUpdateManager: updater,
            autoStartMonitoring: false
        )

        // 1. Background check downloads & verifies update, MUST stop at `.readyToInstall` and NEVER auto-quit or touch `targetAppURL`!
        coord.checkForUpdates(userInitiated: false, currentVersionOverride: "0.9.0", currentBuildOverride: 0)
        for _ in 0..<80 {
            if case .readyToInstall = coord.autoUpdateStatus { break }
            if case .error = coord.autoUpdateStatus { break }
            try await Task.sleep(nanoseconds: 100_000_000)
        }

        guard case .readyToInstall(let stagedVer, _) = coord.autoUpdateStatus else {
            // If hdiutil attach is blocked inside restricted sandbox, skip mount assertion cleanly
            if case .error(let msg) = coord.autoUpdateStatus, msg.lowercased().contains("mount") {
                throw XCTSkip(msg)
            }
            return XCTFail("Expected .readyToInstall waiting for user action, got \(coord.autoUpdateStatus)")
        }
        XCTAssertEqual(stagedVer, signedVersion)
        XCTAssertFalse(coord.isRestartingForVerifiedUpdate, "Auto-update check must NEVER quit without user action!")
        XCTAssertTrue(
            FileManager.default.fileExists(atPath: targetAppURL.appendingPathComponent("Contents/old.txt").path),
            "Installed app bundle must remain untouched until user explicitly clicks Install & Restart."
        )

        // 2. Attempting install into a read-only `/Volumes/...` path MUST surface `.error` (NOT silent no-op!) while keeping staged update available
        coord.installStagedUpdateNow(
            targetAppURLOverride: URL(fileURLWithPath: "/Volumes/ReadOnlyDMG/ThieftBlock.app"),
            relaunchHandler: { _ in XCTFail("Must not relaunch on invalid target") },
            terminationHandler: { XCTFail("Must not terminate on invalid target") }
        )
        for _ in 0..<20 {
            if case .error = coord.autoUpdateStatus { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        guard case .error = coord.autoUpdateStatus else {
            return XCTFail("Expected actionable error for /Volumes target, got \(coord.autoUpdateStatus)")
        }
        XCTAssertTrue(coord.hasStagedVerifiedUpdate, "Verified staged update must stay available for retry/Finder reveal.")

        coord.installStagedUpdateNow(
            targetAppURLOverride: targetAppURL,
            relaunchHandler: { _ in throw AutoUpdateError.relaunchFailed("Test launch failure") },
            terminationHandler: { XCTFail("Failed launch must not terminate the current instance") }
        )
        for _ in 0..<40 {
            if case .error = coord.autoUpdateStatus { break }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        guard case .error = coord.autoUpdateStatus else { return XCTFail("Expected launch failure") }
        XCTAssertTrue(FileManager.default.fileExists(atPath: targetAppURL.appendingPathComponent("Contents/old.txt").path))
        XCTAssertTrue(coord.hasStagedVerifiedUpdate)

        // Retry from the same verified staging directory.
        nonisolated(unsafe) var relaunchedURL: URL?
        var didTerminateCleanly = false
        coord.installStagedUpdateNow(
            targetAppURLOverride: targetAppURL,
            relaunchHandler: { url in relaunchedURL = url },
            terminationHandler: { didTerminateCleanly = true }
        )
        for _ in 0..<40 {
            if didTerminateCleanly { break }
            if case .error = coord.autoUpdateStatus { break }
            try await Task.sleep(nanoseconds: 100_000_000)
        }

        XCTAssertTrue(didTerminateCleanly, "Explicit user install must complete swap and trigger clean termination (status: \(coord.autoUpdateStatus)).")
        XCTAssertEqual(relaunchedURL?.standardizedFileURL.path, targetAppURL.standardizedFileURL.path)
        XCTAssertTrue(coord.isRestartingForVerifiedUpdate)
        XCTAssertFalse(FileManager.default.fileExists(atPath: targetAppURL.appendingPathComponent("Contents/old.txt").path))
        XCTAssertNoThrow(
            try AutoUpdateManager.verifyStagedAppBundle(
                at: targetAppURL,
                expectedVersion: signedVersion,
                expectedBuildNumber: signedBuild
            )
        )
    }

    func testStagingRootSymlinkAndMalformedBuildNumberFailClosedCWE59CWE494() throws {
        let fm = FileManager.default

        // 1. Symlinked stagingRootDirectory MUST be rejected without altering target permissions (`CWE-59`, `CWE-367`)
        let outsideTarget = tempDir.appendingPathComponent("OutsideTarget", isDirectory: true)
        try fm.createDirectory(at: outsideTarget, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        _ = chmod(outsideTarget.path, 0o755)

        let symlinkStaging = tempDir.appendingPathComponent("SymlinkUpdates")
        try fm.createSymbolicLink(at: symlinkStaging, withDestinationURL: outsideTarget)

        let symlinkUpdater = AutoUpdateManager(stagingRootDirectory: symlinkStaging)
        XCTAssertThrowsError(try symlinkUpdater.createSecureStagingSessionDirectory()) { err in
            guard case AutoUpdateError.stagingDirectoryInsecure = err else {
                return XCTFail("Expected stagingDirectoryInsecure, got \(err)")
            }
        }
        var targetStat = stat()
        XCTAssertEqual(lstat(outsideTarget.path, &targetStat), 0)
        XCTAssertEqual(targetStat.st_mode & 0o777, 0o755, "Symlink target permissions must NEVER be modified by staging chmod.")

        // 2. Manifest buildNumber <= 0 MUST fail closed (`CWE-494`)
        let badBuildManifest = UpdateManifest(
            version: "2.0.0",
            buildNumber: 0,
            downloadURL: "https://saturn.onefellow.com/d/ThieftBlock-2.0.0.dmg",
            sha256: String(repeating: "b", count: 64)
        )
        XCTAssertThrowsError(
            try symlinkUpdater.parseAndValidateManifest(
                data: try JSONEncoder().encode(badBuildManifest),
                currentVersion: "1.0.0",
                currentBuild: 1
            )
        )

        // 3. Staged app bundle with missing, malformed, zero, or mismatched CFBundleVersion MUST fail closed (`CWE-494`)
        func makeAdHocBundle(name: String, buildValue: Any?) throws -> URL {
            let bundleURL = tempDir.appendingPathComponent("\(name).app", isDirectory: true)
            let macOSURL = bundleURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
            try fm.createDirectory(at: macOSURL, withIntermediateDirectories: true)
            try fm.copyItem(
                at: URL(fileURLWithPath: "/usr/bin/true"),
                to: macOSURL.appendingPathComponent("ThieftBlock")
            )
            var plist: [String: Any] = [
                "CFBundleIdentifier": "pro.thieftblock.testbundle",
                "CFBundleName": "ThieftBlock",
                "CFBundleExecutable": "ThieftBlock",
                "CFBundlePackageType": "APPL",
                "CFBundleShortVersionString": "2.1.0"
            ]
            if let buildValue {
                plist["CFBundleVersion"] = buildValue
            }
            let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            try plistData.write(to: bundleURL.appendingPathComponent("Contents/Info.plist"))

            let sign = Process()
            sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
            sign.arguments = ["--force", "--sign", "-", "--identifier", "pro.thieftblock.testbundle", bundleURL.path]
            sign.standardOutput = FileHandle.nullDevice
            sign.standardError = FileHandle.nullDevice
            try sign.run()
            sign.waitUntilExit()
            XCTAssertEqual(sign.terminationStatus, 0)
            return bundleURL
        }

        let testReq = "identifier \"pro.thieftblock.testbundle\""
        let validBundle = try makeAdHocBundle(name: "ValidBuild", buildValue: "42")
        XCTAssertNoThrow(
            try AutoUpdateManager.verifyStagedAppBundle(
                at: validBundle,
                expectedVersion: "2.1.0",
                expectedBuildNumber: 42,
                requirementString: testReq
            )
        )
        XCTAssertThrowsError(
            try AutoUpdateManager.verifyStagedAppBundle(
                at: validBundle,
                expectedVersion: "2.1.0",
                expectedBuildNumber: 43,
                requirementString: testReq
            )
        ) { err in
            guard case AutoUpdateError.bundleMetadataReplayMismatch = err else {
                return XCTFail("Expected bundleMetadataReplayMismatch, got \(err)")
            }
        }

        let invalidBuilds: [Any?] = [nil, "", "0", "-3", "42beta"]
        for (idx, badVal) in invalidBuilds.enumerated() {
            let badBundle = try makeAdHocBundle(name: "BadBuild-\(idx)", buildValue: badVal)
            XCTAssertThrowsError(
                try AutoUpdateManager.verifyStagedAppBundle(
                    at: badBundle,
                    expectedVersion: "2.1.0",
                    expectedBuildNumber: 42,
                    requirementString: testReq
                ),
                "Malformed CFBundleVersion '\(String(describing: badVal))' must fail closed."
            )
        }
    }
}
