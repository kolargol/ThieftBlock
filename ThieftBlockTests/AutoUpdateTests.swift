import CryptoKit
import Darwin
import Foundation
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
            client?.urlProtocol(self, didLoad: data)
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
                XCTFail("PinnedHTTPSRedirectDelegate must block redirect before requesting \(url)")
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
}
