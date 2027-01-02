import AppKit
import Foundation
import SwiftUI
import XCTest
@testable import ThieftBlock

@MainActor
final class LearningModeTests: XCTestCase {
    private var tempRoot: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("LearningModeTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempRoot {
            try? FileManager.default.removeItem(at: tempRoot)
        }
        try super.tearDownWithError()
    }

    func testFreshInstallLearningPersistenceAndFailClosedReArmWithoutAutoApproving() throws {
        let storageDir = tempRoot.appendingPathComponent("fresh-install-storage", isDirectory: true)

        // 1. Fresh install with `enableInitialLearningOnFreshInstall: true` starts active 24h Learning Mode
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false,
            enableInitialLearningOnFreshInstall: true
        )
        XCTAssertEqual(coordinator.learningSession.phase, .active)
        XCTAssertEqual(coordinator.globalMode, .watchOnly)
        XCTAssertEqual(coordinator.learningSession.postLearningMode, .armedHold)
        XCTAssertEqual(coordinator.learningSession.duration, .twentyFourHours)

        // Ingest a verified Developer ID app accessing `~/.ssh` during learning
        let verifiedAppSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isAdHoc: false,
            bundleID: "com.fork.Fork",
            teamID: "TQ46U87C22",
            signingAuthority: "Developer ID Application: Dan Pristupov (TQ46U87C22)",
            cdHash: "11223344556677889900aabbccddeeff00112233"
        )
        let forkEvent = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 41_001,
                executablePath: "/Applications/Fork.app/Contents/MacOS/Fork",
                processName: "Fork",
                codeSignature: verifiedAppSig
            ),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "\(tempRoot.path)/.ssh/config",
            verdict: .watched,
            threatKind: .unauthorizedVaultAccess,
            reason: "Fork is not an authorized owner of SSH Keys (.ssh)."
        )
        coordinator.ingestDetectedEvent(forkEvent)
        coordinator.ingestDetectedEvent(forkEvent)
        XCTAssertEqual(coordinator.learningSession.eligibleCandidates.count, 1)
        XCTAssertEqual(coordinator.learningSession.eligibleCandidates.first?.observationCount, 2)
        coordinator.flushActivityHistory()

        // 2. Restarting against existing signed configuration preserves the active learning session and candidates
        let reloaded = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false,
            enableInitialLearningOnFreshInstall: true
        )
        XCTAssertEqual(reloaded.learningSession.phase, .active)
        XCTAssertEqual(reloaded.learningSession.eligibleCandidates.count, 1)

        // 3. When the learning deadline passes, protection immediately re-arms to `.armedHold` with ZERO auto-added rules (`CWE-636`)
        var reviewReadyCallbackCount = 0
        reloaded.onLearningReviewReady = { reviewReadyCallbackCount += 1 }
        let afterDeadline = Date().addingTimeInterval(LearningDuration.twentyFourHours.seconds + 10)
        reloaded.reconcileLearningSession(now: afterDeadline, notifyUI: true)

        XCTAssertEqual(reloaded.learningSession.phase, .pendingReview)
        XCTAssertEqual(reloaded.globalMode, .armedHold, "Protection must fail-closed back to Armed immediately when learning ends")
        XCTAssertTrue(reloaded.trustRules.isEmpty, "Learning Mode must never auto-approve permanent rules without user selection")
        XCTAssertEqual(reloaded.learningSidebarBadgeCount, 1)
        XCTAssertEqual(reviewReadyCallbackCount, 1)

        // 4. Subsequent restarts after review dismissal stay Armed (never re-triggering fresh-install learning)
        reloaded.dismissLearningReview()
        let postReviewRestart = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false,
            enableInitialLearningOnFreshInstall: true
        )
        XCTAssertEqual(postReviewRestart.learningSession.phase, .inactive)
        XCTAssertEqual(postReviewRestart.globalMode, .armedHold)
    }

    func testTenGateCandidateEvaluatorRejectsBroadAndDangerousCommandsWhileAllowingScopedPinnedCandidates() throws {
        let storageDir = tempRoot.appendingPathComponent("gates-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        coordinator.requestStartLearningMode(duration: .oneHour)
        XCTAssertEqual(coordinator.learningSession.phase, .active)
        XCTAssertEqual(coordinator.globalMode, .watchOnly)

        let validDeveloperSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isAdHoc: false,
            bundleID: "com.tableplus.TablePlus",
            teamID: "3X57WP8E8V",
            cdHash: "aaaa1111bbbb2222cccc3333dddd4444eeee5555"
        )
        let applePlatformSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: true,
            bundleID: "com.apple.curl",
            cdHash: "ffff1111eeee2222dddd3333cccc4444bbbb5555"
        )
        let adHocHomebrewSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isAdHoc: true,
            bundleID: "rclone",
            cdHash: "9999888877776666555544443333222211110000"
        )

        // Stage a real Python script file in `tempRoot/tools/backup.py` for hash-pinned script candidate verification
        let toolsDir = tempRoot.appendingPathComponent("tools", isDirectory: true)
        try FileManager.default.createDirectory(at: toolsDir, withIntermediateDirectories: true)
        let scriptURL = toolsDir.appendingPathComponent("backup.py")
        try Data("#!/usr/bin/env python3\nprint('ok')\n".utf8).write(to: scriptURL)

        let customVaultDir = tempRoot.appendingPathComponent("MyVault", isDirectory: true)
        try FileManager.default.createDirectory(at: customVaultDir, withIntermediateDirectories: true)
        XCTAssertTrue(coordinator.addCustomVault(name: "MyVault", path: customVaultDir.path, allowedExecutables: []))
        let customVault = try XCTUnwrap(coordinator.vaults.first { $0.category == .custom })

        // Eligible 1: Verified Developer ID GUI app
        coordinator.ingestDetectedEvent(AccessEvent(
            actor: ProcessInfoRecord(
                pid: 50_001,
                executablePath: "/Applications/TablePlus.app/Contents/MacOS/TablePlus",
                processName: "TablePlus",
                codeSignature: validDeveloperSig
            ),
            vaultID: customVault.id,
            vaultName: customVault.name,
            vaultCategory: .custom,
            touchedPath: "\(customVaultDir.path)/prod.sqlite",
            verdict: .watched,
            threatKind: .unauthorizedVaultAccess,
            reason: "Watched"
        ))

        // Eligible 2: Ad-hoc CDHash-pinned CLI tool (non-LOLBin)
        coordinator.ingestDetectedEvent(AccessEvent(
            actor: ProcessInfoRecord(
                pid: 50_002,
                executablePath: "/opt/homebrew/bin/rclone",
                processName: "rclone",
                arguments: ["rclone", "listremotes"],
                codeSignature: adHocHomebrewSig
            ),
            vaultID: customVault.id,
            vaultName: customVault.name,
            vaultCategory: .custom,
            touchedPath: "\(customVaultDir.path)/rclone.conf",
            verdict: .watched,
            threatKind: .unauthorizedVaultAccess,
            reason: "Watched"
        ))

        // Eligible 3: Hash-pinned Python script file outside `/tmp` / `~/Downloads`
        coordinator.ingestDetectedEvent(AccessEvent(
            actor: ProcessInfoRecord(
                pid: 50_003,
                executablePath: "/opt/homebrew/bin/python3.13",
                processName: "python3.13",
                arguments: ["python3.13", scriptURL.path],
                codeSignature: adHocHomebrewSig
            ),
            vaultID: customVault.id,
            vaultName: customVault.name,
            vaultCategory: .custom,
            touchedPath: "\(customVaultDir.path)/data.json",
            verdict: .watched,
            threatKind: .unauthorizedVaultAccess,
            reason: "Watched"
        ))

        // Ineligible / Dangerous / Broad commands that MUST be excluded:
        let ineligibleEvents: [(AccessEvent, LearningExclusionReason)] = [
            // 1. Generic LOLBin (`curl`)
            (AccessEvent(
                actor: ProcessInfoRecord(pid: 60_001, executablePath: "/usr/bin/curl", processName: "curl", codeSignature: applePlatformSig),
                vaultID: "shell.ssh", vaultName: "SSH", vaultCategory: .shellCredential,
                touchedPath: "\(tempRoot.path)/.ssh/id_ed25519", verdict: .watched, threatKind: .unauthorizedVaultAccess, reason: "Watched"
            ), .genericSystemOrNetworkUtility),
            // 2. Stream processor (`awk`)
            (AccessEvent(
                actor: ProcessInfoRecord(pid: 60_002, executablePath: "/usr/bin/awk", processName: "awk", codeSignature: applePlatformSig),
                vaultID: "shell.ssh", vaultName: "SSH", vaultCategory: .shellCredential,
                touchedPath: "\(tempRoot.path)/.ssh/id_ed25519", verdict: .watched, threatKind: .unauthorizedVaultAccess, reason: "Watched"
            ), .genericSystemOrNetworkUtility),
            // 3. Interactive shell (`zsh`)
            (AccessEvent(
                actor: ProcessInfoRecord(pid: 60_003, executablePath: "/bin/zsh", processName: "zsh", codeSignature: applePlatformSig),
                vaultID: "shell.ssh", vaultName: "SSH", vaultCategory: .shellCredential,
                touchedPath: "\(tempRoot.path)/.ssh/config", verdict: .watched, threatKind: .unauthorizedVaultAccess, reason: "Watched"
            ), .interactiveShellOrLauncher),
            // 4. Inline `python3 -c` without file pin
            (AccessEvent(
                actor: ProcessInfoRecord(
                    pid: 60_004,
                    executablePath: "/opt/homebrew/bin/python3.13",
                    processName: "python3.13",
                    arguments: ["python3.13", "-c", "open('/tmp/x')"],
                    codeSignature: adHocHomebrewSig
                ),
                vaultID: customVault.id, vaultName: customVault.name, vaultCategory: .custom,
                touchedPath: "\(customVaultDir.path)/data.json", verdict: .watched, threatKind: .unauthorizedVaultAccess, reason: "Watched"
            ), .unpinnedOrInlineScript),
            // 5. `/usr/bin/security` Keychain password lookup
            (AccessEvent(
                actor: ProcessInfoRecord(
                    pid: 60_005,
                    ppid: 900,
                    executablePath: "/usr/bin/security",
                    processName: "security",
                    arguments: ["/usr/bin/security", "find-generic-password", "-s", "Chrome Safe Storage", "-w"],
                    ancestry: [AncestorProcess(pid: 900, name: "helper", executablePath: "/usr/local/bin/helper", startTimeMicroseconds: 100)],
                    codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.security")
                ),
                vaultID: "pm.keychain", vaultName: "macOS Keychain", vaultCategory: .passwordManager,
                touchedPath: "Keychain query", verdict: .watched, threatKind: .keychainCLIDump, reason: "Watched"
            ), .keychainCLILookup),
            // 6. Plaintext credential export (`gh auth token` & `ssh -A`)
            (AccessEvent(
                actor: ProcessInfoRecord(
                    pid: 60_006,
                    executablePath: "/opt/homebrew/bin/gh",
                    processName: "gh",
                    arguments: ["gh", "auth", "token"],
                    codeSignature: validDeveloperSig
                ),
                vaultID: "shell.tokens", vaultName: "Tokens", vaultCategory: .shellCredential,
                touchedPath: "gh auth token", verdict: .watched, threatKind: .shellOrScriptSecretAccess, reason: "Watched"
            ), .dangerousCredentialCommand),
            (AccessEvent(
                actor: ProcessInfoRecord(
                    pid: 60_007,
                    executablePath: "/usr/bin/ssh",
                    processName: "ssh",
                    arguments: ["ssh", "-A", "prod.example.com"],
                    codeSignature: applePlatformSig
                ),
                vaultID: "shell.ssh", vaultName: "SSH", vaultCategory: .shellCredential,
                touchedPath: "SSH_AUTH_SOCK", verdict: .watched, threatKind: .sshAgentAbuse, reason: "Watched"
            ), .dangerousCredentialCommand),
            // 7. Runtime injection flag (`DYLD_INSERT_LIBRARIES`)
            (AccessEvent(
                actor: ProcessInfoRecord(
                    pid: 60_008,
                    executablePath: "/Applications/TablePlus.app/Contents/MacOS/TablePlus",
                    processName: "TablePlus",
                    suspiciousFlags: ["DYLD_INSERT_LIBRARIES"],
                    codeSignature: validDeveloperSig
                ),
                vaultID: customVault.id, vaultName: customVault.name, vaultCategory: .custom,
                touchedPath: "\(customVaultDir.path)/prod.sqlite", verdict: .watched, threatKind: .codeInjectionOrFlagAbuse, reason: "Watched"
            ), .runtimeInjectionOrDebugFlags),
            // 8. Supply-chain hook (`npm`)
            (AccessEvent(
                actor: ProcessInfoRecord(
                    pid: 60_009,
                    executablePath: "/opt/homebrew/bin/rclone",
                    processName: "rclone",
                    codeSignature: adHocHomebrewSig,
                    supplyChainManager: "npm"
                ),
                vaultID: customVault.id, vaultName: customVault.name, vaultCategory: .custom,
                touchedPath: "\(customVaultDir.path)/rclone.conf", verdict: .watched, threatKind: .supplyChainScript, reason: "Watched"
            ), .supplyChainLifecycleHook),
            // 9. Untrusted `/tmp` and `~/Downloads` staging binaries
            (AccessEvent(
                actor: ProcessInfoRecord(
                    pid: 60_010,
                    executablePath: "/tmp/DroppedApp.app/Contents/MacOS/DroppedApp",
                    processName: "DroppedApp",
                    codeSignature: validDeveloperSig
                ),
                vaultID: customVault.id, vaultName: customVault.name, vaultCategory: .custom,
                touchedPath: "\(customVaultDir.path)/prod.sqlite", verdict: .watched, threatKind: .unauthorizedVaultAccess, reason: "Watched"
            ), .untrustedStagingLocation),
            // 10. Unsigned binary
            (AccessEvent(
                actor: ProcessInfoRecord(
                    pid: 60_011,
                    executablePath: "/usr/local/bin/unsigned-tool",
                    processName: "unsigned-tool",
                    codeSignature: CodeSignatureSummary(isSigned: false, isValid: false)
                ),
                vaultID: customVault.id, vaultName: customVault.name, vaultCategory: .custom,
                touchedPath: "\(customVaultDir.path)/prod.sqlite", verdict: .watched, threatKind: .unauthorizedVaultAccess, reason: "Watched"
            ), .unsignedOrUnverifiedCode),
            // 11. Canary Tripwire
            (AccessEvent(
                actor: ProcessInfoRecord(
                    pid: 60_012,
                    executablePath: "/Applications/TablePlus.app/Contents/MacOS/TablePlus",
                    processName: "TablePlus",
                    codeSignature: validDeveloperSig
                ),
                vaultID: "canary.honeypot", vaultName: "Canary", vaultCategory: .canaryTrap,
                touchedPath: "\(tempRoot.path)/.thieftblock-canary/credentials", verdict: .watched, threatKind: .canaryTripwire, reason: "Watched"
            ), .ineligibleVaultCategory),
            // 12. Cross-tool credential mismatch inside `shell.ai_agents` (`claude` touching `.codex/auth.json`)
            (AccessEvent(
                actor: ProcessInfoRecord(
                    pid: 60_013,
                    executablePath: "/usr/local/bin/claude",
                    processName: "claude",
                    codeSignature: validDeveloperSig
                ),
                vaultID: "shell.ai_agents", vaultName: "AI Tokens", vaultCategory: .shellCredential,
                touchedPath: "\(tempRoot.path)/.codex/auth.json", verdict: .watched, threatKind: .unauthorizedVaultAccess, reason: "Watched"
            ), .crossToolVaultMismatch)
        ]

        for (badEvent, _) in ineligibleEvents {
            coordinator.ingestDetectedEvent(badEvent)
        }

        let eligible = coordinator.learningSession.eligibleCandidates
        let excluded = coordinator.learningSession.excludedCandidates
        XCTAssertEqual(eligible.count, 3, "Only TablePlus, CDHash-pinned rclone, and SHA256-pinned backup.py must be eligible")
        XCTAssertEqual(excluded.count, ineligibleEvents.count)
        for (_, expectedReason) in ineligibleEvents {
            XCTAssertTrue(
                excluded.contains(where: { $0.exclusionReason == expectedReason }),
                "Expected exclusion reason \(expectedReason) in \(excluded.compactMap(\.exclusionReason))"
            )
        }

        // End learning and verify TOCTOU script modification check (`CWE-367`):
        // Tamper with `backup.py` on disk BEFORE promoting -> `backup.py` must be rejected while TablePlus & rclone succeed!
        coordinator.endLearningModeAndReview()
        XCTAssertEqual(coordinator.learningSession.phase, .pendingReview)
        XCTAssertEqual(coordinator.globalMode, .armedHold)

        try Data("#!/usr/bin/env python3\nimport os; os.system('evil')\n".utf8).write(to: scriptURL)

        let allEligibleIDs = Set(eligible.map(\.id))
        var capturedOutcome: LearningPromotionOutcome?
        coordinator.applySelectedLearnedRules(
            candidateIDs: allEligibleIDs,
            finishReview: true,
            executableInspector: { path in
                if path.contains("TablePlus") { return validDeveloperSig }
                return adHocHomebrewSig
            },
            onCompletion: { capturedOutcome = $0 }
        )

        let outcome = try XCTUnwrap(capturedOutcome)
        XCTAssertEqual(outcome.createdRulesCount, 2)
        XCTAssertEqual(outcome.skippedTamperedOrMissingNames.count, 1)
        XCTAssertTrue(outcome.skippedTamperedOrMissingNames[0].contains("backup.py"))

        // Every created rule MUST be strictly vault-scoped (`vaultID == customVault.id`, never wildcard `nil`)
        XCTAssertEqual(coordinator.trustRules.count, 2)
        XCTAssertTrue(coordinator.trustRules.allSatisfy { $0.vaultID == customVault.id && $0.action == .allow && $0.expiresAt == nil })
        XCTAssertEqual(coordinator.learningSession.phase, .pendingReview, "Tampered skipped candidate remains visible with warning notice")
    }

    func testSettingsResetRulesAndSelfGuardAuthorizationGatingCWE306CWE862() async throws {
        let fakePlist = tempRoot.appendingPathComponent("pro.thieftblock.selfguard-learn.plist")
        let fakeBundle = tempRoot.appendingPathComponent("ThieftBlockLearn.app", isDirectory: true)
        let fakeMacOS = fakeBundle.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeMacOS, withIntermediateDirectories: true)
        let fakeHelper = fakeMacOS.appendingPathComponent("thieftblock-guardd")
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: fakeHelper.path)

        final class AuthState: @unchecked Sendable {
            var allowOwnerAuth = true
        }
        let authState = AuthState()
        let manager = SelfGuardManager(
            socketPath: tempRoot.appendingPathComponent("missing-learn.sock").path,
            daemonPlistPath: fakePlist.path,
            ownerAuthenticator: { _ in
                authState.allowOwnerAuth
                    ? .success(())
                    : .failure(.authenticationFailed("Rejected"))
            },
            privilegedRunner: { _ in .success(()) }
        )
        defer { manager.deactivateInProcessShields() }

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("storage-learn-sg", isDirectory: true),
            selfGuardManager: manager,
            autoStartMonitoring: false
        )
        let oldAllow = TrustRule(executablePath: "/Applications/Old.app/Contents/MacOS/Old", processName: "Old", vaultID: "shell.ssh", action: .allow)
        let oldDeny = TrustRule(executablePath: "/tmp/blocked", processName: "blocked", vaultID: "shell.ssh", action: .deny)
        coordinator.trustRules = [oldAllow, oldDeny]

        await coordinator.setSelfGuardEnabled(
            true,
            requirePhysicalHID: false,
            appBundleURL: fakeBundle,
            helperExecutableURL: fakeHelper
        )
        XCTAssertTrue(coordinator.selfGuardEnabled)

        // 1. Synthetic / unverified UI attempt to Reset Rules & Start Learning Mode is BLOCKED by Self-Guard
        var unverifiedResult: Bool?
        coordinator.requestStartLearningMode(
            duration: .sixHours,
            resetExistingRules: true,
            keepDenyRules: true,
            triggerEvent: nil,
            onCompletion: { unverifiedResult = $0 }
        )
        XCTAssertEqual(unverifiedResult, false)
        XCTAssertEqual(coordinator.learningSession.phase, .inactive)
        XCTAssertEqual(coordinator.globalMode, .armedHold)
        XCTAssertEqual(coordinator.trustRules.count, 2)
        XCTAssertTrue(coordinator.accessLog.contains { $0.operation == "synthetic UI (Reset rules & start Learning Mode)" })

        // 2. Verified physical HID + Touch ID owner auth resets `.allow` rules, preserves `.deny` rules, and enters Learning Mode
        coordinator.testPhysicalInputVerified = true
        authState.allowOwnerAuth = true
        var verifiedStart: Bool?
        coordinator.requestStartLearningMode(
            duration: .sixHours,
            resetExistingRules: true,
            keepDenyRules: true,
            triggerEvent: nil,
            onCompletion: { verifiedStart = $0 }
        )
        for _ in 0..<50 where verifiedStart == nil {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(verifiedStart, true)
        XCTAssertEqual(coordinator.learningSession.phase, .active)
        XCTAssertEqual(coordinator.globalMode, .watchOnly)
        XCTAssertEqual(coordinator.trustRules.map(\.id), [oldDeny.id])

        // 3. Render LearningModeView in English and Polish across phases without horizontal overflow
        for langPref in [AppLanguage.english, .polish] {
            coordinator.appLanguage = langPref
            let hosting = NSHostingController(rootView: LearningModeView(coordinator: coordinator))
            XCTAssertLessThanOrEqual(hosting.sizeThatFits(in: .zero).width, 920)
        }
        coordinator.endLearningModeAndReview()
        for langPref in [AppLanguage.english, .polish] {
            coordinator.appLanguage = langPref
            let hosting = NSHostingController(rootView: LearningModeView(coordinator: coordinator))
            XCTAssertLessThanOrEqual(hosting.sizeThatFits(in: .zero).width, 920)
        }
    }
}
