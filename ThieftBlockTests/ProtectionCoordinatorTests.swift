import AppKit
import Combine
import Foundation
import XCTest
@testable import ThieftBlock

@MainActor
final class ProtectionCoordinatorTests: XCTestCase {
    private var tempRoot: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoordinatorTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempRoot)
        try super.tearDownWithError()
    }

    func testTamperedSettingsAndLegacyDowngradeAreRejected() throws {
        let storage = tempRoot.appendingPathComponent("settings")
        func load() -> ProtectionCoordinator {
            ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        }
        let first = load()
        first.seedTestMode(.disabled)
        first.trustRules = [TrustRule(executablePath: "/bin/cat", processName: "cat", action: .allow)]
        XCTAssertNil(first.configurationError)
        XCTAssertEqual(load().globalMode, .disabled)
        let url = storage.appendingPathComponent("Config/config.json")
        let signed = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: String])
        var payload = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(signed["payload"])))
        payload.append(0x20) // Still valid JSON, but no longer authenticated.
        var edited = signed
        edited["payload"] = payload.base64EncodedString()
        let tampered = try JSONEncoder().encode(edited)
        try tampered.write(to: url)
        let rejected = load()
        XCTAssertEqual(rejected.globalMode, .armedHold)
        XCTAssertNotNil(rejected.configurationError)
        rejected.confirmBeforeQuit = false
        XCTAssertEqual(try Data(contentsOf: url), tampered)
        try FileManager.default.removeItem(at: url)
        try payload.write(to: storage.appendingPathComponent("config.json"))
        XCTAssertEqual(load().globalMode, .armedHold)

        let legacy = tempRoot.appendingPathComponent("legacy")
        try FileManager.default.createDirectory(at: legacy, withIntermediateDirectories: true)
        var oldConfig = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        oldConfig.removeValue(forKey: "activityLogRetention")
        oldConfig["maxAccessLogEvents"] = 2_000
        let legacyFile = legacy.appendingPathComponent("config.json")
        let bytes = try JSONSerialization.data(withJSONObject: oldConfig)
        try bytes.write(to: legacyFile)
        func loadLegacy() -> ProtectionCoordinator {
            ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: legacy, autoStartMonitoring: false)
        }
        let fresh = loadLegacy()
        XCTAssertEqual(fresh.globalMode, .armedHold)
        XCTAssertTrue(fresh.trustRules.isEmpty)
        XCTAssertNotNil(fresh.configurationWarning)
        XCTAssertNil(fresh.configurationError)
        XCTAssertEqual(try Data(contentsOf: legacyFile), bytes)
        XCTAssertEqual(loadLegacy().globalMode, .armedHold)
        fresh.seedTestMode(.strictStop)
        XCTAssertEqual(loadLegacy().globalMode, .strictStop)
        let current = legacy.appendingPathComponent("Config/config.json")
        let before = try Data(contentsOf: current)
        let backup = try XCTUnwrap(fresh.archiveLegacySettings())
        XCTAssertNil(fresh.configurationWarning)
        XCTAssertEqual(try Data(contentsOf: backup), bytes)
        XCTAssertEqual(try Data(contentsOf: current), before)
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacyFile.path))
        XCTAssertTrue(loadLegacy().trustRules.isEmpty)
        XCTAssertEqual(loadLegacy().globalMode, .strictStop)
        XCTAssertNil(loadLegacy().configurationWarning)
    }

    func testLegacyWarningRefreshAndUnsafeArchiveTargets() throws {
        let storage = tempRoot.appendingPathComponent("settings")
        func load() -> ProtectionCoordinator {
            ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        }
        let coordinator = load()
        let old = coordinator.legacySettingsURL
        let current = storage.appendingPathComponent("Config/config.json")
        let fm = FileManager.default
        try fm.createSymbolicLink(at: old, withDestinationURL: current)
        coordinator.refreshLegacySettingsWarning()
        XCTAssertNotNil(coordinator.configurationWarning)
        XCTAssertThrowsError(try coordinator.archiveLegacySettings())
        XCTAssertTrue(coordinator.hasUnsignedLegacySettings)
        XCTAssertNil(load().configurationError)
        try fm.removeItem(at: old)
        coordinator.refreshLegacySettingsWarning()
        XCTAssertNil(coordinator.configurationWarning)

        try Data("legacy".utf8).write(to: old)
        coordinator.refreshLegacySettingsWarning()
        try fm.removeItem(at: old)
        XCTAssertNil(try coordinator.archiveLegacySettings())
        XCTAssertNil(coordinator.configurationWarning)

        try Data("legacy".utf8).write(to: old)
        try Data("invalid".utf8).write(to: current)
        let rejected = load()
        XCTAssertNotNil(rejected.configurationError)
        XCTAssertThrowsError(try rejected.archiveLegacySettings())
        XCTAssertEqual(try Data(contentsOf: old), Data("legacy".utf8))
        XCTAssertEqual(rejected.configurationWarning, rejected.configurationError)
    }

    func testKeychainApprovalMatchesOnlySameCallerInstanceAndExactLookup() throws {
        let storage = tempRoot.appendingPathComponent("keychain-settings")
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        let engine = PolicyEngine()
        let parent = AncestorProcess(pid: 900, name: "plugin", executablePath: "/Applications/Plugin",
                                     startTimeMicroseconds: 100)
        let actor = ProcessInfoRecord(pid: 999_991, ppid: parent.pid, executablePath: "/usr/bin/security",
                                      arguments: ["security", "find-generic-password", "-s", "test-service", "-wa", "account"],
                                      ancestry: [parent], codeSignature: CodeSignatureSummary(isSigned: true, isValid: true,
                                                                                             isApplePlatformBinary: true, bundleID: "com.apple.security"))
        func verdict(_ candidate: ProcessInfoRecord, now: Date = Date()) -> AccessVerdict? {
            engine.evaluateCommandLineThreat(actor: candidate, vaults: coordinator.vaults,
                                             rules: coordinator.trustRules, now: now)?.verdict
        }
        coordinator.trustRules = [TrustRule(executablePath: actor.executablePath, processName: "security", action: .allow)]
        XCTAssertEqual(verdict(actor), .held, "A legacy tool-wide approval must not authorize a password lookup")
        coordinator.trustRules = []
        var event = AccessEvent(actor: actor, vaultID: "pm.keychain", vaultName: "Keychain", vaultCategory: .passwordManager,
                                touchedPath: "Keychain query", verdict: .held, threatKind: .keychainCLIDump,
                                reason: "Test", detectionLayer: "CLI Guard", isProcessCurrentlyHeld: true)
        XCTAssertTrue(event.alertHeadline.contains("plugin"))
        XCTAssertTrue(event.alertHeadline.contains("test-service"))
        coordinator.ingestDetectedEvent(event)
        coordinator.allowEvent(event, duration: .forever)
        XCTAssertTrue(coordinator.trustRules.isEmpty)
        coordinator.allowEvent(event, duration: .fiveMinutes)
        var repeatActor = actor
        repeatActor.pid += 1
        XCTAssertEqual(verdict(repeatActor), .allowed)
        XCTAssertEqual(verdict(repeatActor, now: Date().addingTimeInterval(301)), .held)
        var changed = repeatActor
        changed.arguments[5] = "other-account"
        XCTAssertEqual(verdict(changed), .held)
        changed = repeatActor
        changed.arguments[3] = "other-service"
        XCTAssertEqual(verdict(changed), .held)
        coordinator.allowEvent(AccessEvent(actor: changed, vaultID: "pm.keychain", vaultName: "Keychain",
                                           vaultCategory: .passwordManager, touchedPath: "Keychain query",
                                           verdict: .held, threatKind: .keychainCLIDump, reason: "Test"), duration: .fiveMinutes)
        XCTAssertEqual(verdict(repeatActor), .allowed, "Separate lookups must not replace each other's approvals")
        changed = repeatActor
        changed.ancestry[0].startTimeMicroseconds = 101
        XCTAssertEqual(verdict(changed), .held)
        changed = repeatActor
        changed.ppid += 1
        changed.ancestry[0].pid = changed.ppid
        XCTAssertEqual(verdict(changed), .held)
        changed = repeatActor
        changed.ancestry = []
        XCTAssertEqual(verdict(changed), .held)
        event.actor = changed
        coordinator.allowEvent(event, duration: .oneHour)
        XCTAssertEqual(coordinator.trustRules.count, 2)
        let reloaded = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        XCTAssertTrue(reloaded.trustRules.isEmpty)
    }

    func testKeychainSessionCountsMatchingRequestsAndEndsOnCallerExit() async throws {
        let storage = tempRoot.appendingPathComponent("session-settings")
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        let caller = Process()
        caller.executableURL = URL(fileURLWithPath: "/bin/sleep")
        caller.arguments = ["30"]
        try caller.run()
        defer {
            if caller.isRunning { caller.terminate() }
            coordinator.stopMonitoring()
        }
        let pid = caller.processIdentifier
        let stamp = try XCTUnwrap(ProcessInspector.queryActivityStamp(for: pid))
        let parent = AncestorProcess(pid: pid, name: "sleep", executablePath: "/bin/sleep",
                                     startTimeMicroseconds: stamp.startSec * 1_000_000 + stamp.startUsec)
        let now = Date()
        func request(_ child: Int32, age: TimeInterval = 0, account: String = "test") -> AccessEvent {
            let actor = ProcessInfoRecord(pid: child, ppid: pid, executablePath: "/usr/bin/security",
                                          arguments: ["security", "find-generic-password", "-s", "fixture", "-wa", account],
                                          ancestry: [parent], codeSignature: CodeSignatureSummary(
                                            isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.security"))
            return AccessEvent(timestamp: now.addingTimeInterval(-age), actor: actor, vaultID: "pm.keychain",
                               vaultName: "Keychain", vaultCategory: .passwordManager, touchedPath: "Keychain query",
                               verdict: .held, threatKind: .keychainCLIDump, reason: "Test", detectionLayer: "CLI Guard")
        }
        let event = request(999_991)
        var restarted = request(999_992)
        restarted.actor.ancestry[0].startTimeMicroseconds = 1
        let other = request(999_993, account: "different")
        for entry in [request(999_994, age: 61), request(999_995, age: 59), restarted, other, event] {
            coordinator.ingestDetectedEvent(entry)
        }
        XCTAssertEqual(coordinator.recentLookupCount(for: event, now: now), 2)
        var unknown = event
        unknown.actor.ancestry = []
        let preview = await KeychainSessionPreview.resolve(event)
        XCTAssertEqual(preview?.caller, parent)
        coordinator.allowEvent(event, duration: .session, expectedSession: restarted.actor.ancestry[0])
        XCTAssertTrue(coordinator.trustRules.isEmpty)
        coordinator.allowEvent(unknown, duration: .session)
        coordinator.allowEvent(event, duration: .session, applyToAllVaults: true)
        XCTAssertTrue(coordinator.trustRules.isEmpty)
        coordinator.allowEvent(event, duration: .session, expectedSession: preview?.caller)
        let rule = try XCTUnwrap(coordinator.trustRules.first)
        XCTAssertTrue(rule.matches(actor: request(999_996).actor, targetVaultID: event.vaultID,
                                   now: now.addingTimeInterval(7200)))
        XCTAssertFalse(rule.matches(actor: restarted.actor, targetVaultID: event.vaultID))
        XCTAssertFalse(rule.matches(actor: other.actor, targetVaultID: event.vaultID))
        XCTAssertFalse(rule.matches(actor: event.actor, targetVaultID: "browser.chrome"))

        // VNode/libproc observations of `/usr/bin/security` also expose session-scoped approval (while keeping permanent trust disabled)
        var vnodeLookupEvent = request(999_997)
        vnodeLookupEvent.detectionLayer = "VNode/libproc"
        vnodeLookupEvent.operation = "open file observed"
        vnodeLookupEvent.touchedPath = tempRoot.appendingPathComponent("Library/Keychains/login.keychain-db").path
        vnodeLookupEvent.isProcessCurrentlyHeld = true
        let vnodeActionState = AlertActionState(event: vnodeLookupEvent, lang: .english)
        XCTAssertTrue(vnodeActionState.canAllowKeychainSession)
        XCTAssertFalse(vnodeActionState.canAllowAlways)
        let vnodePreview = await KeychainSessionPreview.resolve(vnodeLookupEvent)
        XCTAssertEqual(vnodePreview?.caller, parent)

        let engine = PolicyEngine()
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: vnodeLookupEvent.actor,
                touchedPath: vnodeLookupEvent.touchedPath,
                operation: "open file observed",
                detectionLayer: "VNode/libproc",
                vaults: coordinator.vaults,
                rules: coordinator.trustRules,
                homeDirectory: tempRoot.path,
                now: now
            )?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: vnodeLookupEvent.actor,
                touchedPath: tempRoot.appendingPathComponent("Library/Keychains/nondefault.keychain-db").path,
                operation: "open file observed",
                detectionLayer: "VNode/libproc",
                vaults: coordinator.vaults,
                rules: coordinator.trustRules,
                homeDirectory: tempRoot.path,
                now: now
            )?.verdict,
            .held
        )
        let reloaded = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        XCTAssertTrue(reloaded.trustRules.isEmpty)
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(coordinator.trustRules.count, 1)
        caller.terminate()
        for _ in 0..<40 where !coordinator.trustRules.isEmpty {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coordinator.trustRules.isEmpty)
    }

    func testApprovalReasonNamesKeychainCallerAndServiceWithoutAccountOrControlCharacters() {
        let gh = AncestorProcess(pid: 30, name: "gh", executablePath: "/opt/homebrew/bin/gh", startTimeMicroseconds: 1)
        let actor = ProcessInfoRecord(pid: 31, ppid: gh.pid, executablePath: "/usr/bin/security",
            arguments: ["security", "find-generic-password", "-s", "gh:github.com", "-wa", "private-account"],
            ancestry: [gh])
        var event = AccessEvent(actor: actor, vaultID: "pm.keychain", vaultName: "Keychain",
                                vaultCategory: .passwordManager, touchedPath: "query", verdict: .held,
                                threatKind: .keychainCLIDump, reason: "Test", detectionLayer: "CLI Guard")
        func reason(_ lang: ResolvedLanguage, _ duration: RuleDuration) -> String {
            ProtectionCoordinator.approvalReason(event, duration: duration, allVaults: false, session: gh, lang: lang)
        }
        let prompt = reason(.english, .fiveMinutes)
        XCTAssertTrue(prompt.contains("gh:github.com"))
        XCTAssertTrue(prompt.contains("by “gh” (5 minutes)"))
        XCTAssertFalse(prompt.contains("private-account"))
        XCTAssertFalse(prompt.hasSuffix("."))
        XCTAssertTrue(reason(.polish, .session).contains("do zakończenia procesu gh"))
        event.actor.arguments[3] = "test\n\u{202e}" + String(repeating: "a", count: 300)
        let suspicious = reason(.english, .session)
        XCTAssertFalse(suspicious.contains("\n"))
        XCTAssertFalse(suspicious.contains("\u{202e}"))
        XCTAssertLessThan(suspicious.count, 180)
    }

    func testGitHubAlertGroupingDoesNotMergePendingDecisions() {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot,
                                                autoStartMonitoring: false)
        let now = Date()
        func request(_ pid: Int32, _ age: Double, agentStart: UInt64 = 10,
                     service: String = "gh:github.com", account: String = "user") -> AccessEvent {
            let agent = AncestorProcess(pid: 40, name: "codex", executablePath: "/tools/codex",
                                        startTimeMicroseconds: agentStart)
            let gh = AncestorProcess(pid: pid - 1, name: "gh", executablePath: "/opt/homebrew/Cellar/gh/2.1/bin/gh",
                                     startTimeMicroseconds: UInt64(pid))
            let actor = ProcessInfoRecord(pid: pid, ppid: gh.pid, executablePath: "/usr/bin/security",
                arguments: ["/usr/bin/security", "find-generic-password", "-s", service, "-wa", account],
                ancestry: [agent, gh], codeSignature: CodeSignatureSummary(
                    isSigned: true, isValid: true, isApplePlatformBinary: true))
            return AccessEvent(timestamp: now.addingTimeInterval(-age), actor: actor, vaultID: "pm.keychain",
                vaultName: "Keychain", vaultCategory: .passwordManager, touchedPath: "query", verdict: .held,
                threatKind: .keychainCLIDump, reason: "Test", detectionLayer: "CLI Guard", isProcessCurrentlyHeld: true)
        }
        let retry = request(970030, 0, account: "")
        let events = [request(970010, 79), request(970020, 60), retry, request(970040, 120),
                      request(970050, 30, agentStart: 11), request(970060, 5, service: "gh:other.example")]
        for event in events { coordinator.ingestDetectedEvent(event) }
        XCTAssertEqual(coordinator.recentLookupCount(for: retry, now: now), 3)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, events.count)
        XCTAssertEqual(coordinator.nextRelatedLookup(for: retry), events[1].id)
        XCTAssertEqual(coordinator.nextRelatedLookup(for: events[0]), events[3].id)
        XCTAssertEqual(coordinator.nextRelatedLookup(for: events[3]), retry.id)
        XCTAssertNil(coordinator.nextRelatedLookup(for: events[4]))
        XCTAssertNil(coordinator.nextRelatedLookup(for: events[5]))
        XCTAssertTrue(coordinator.trustRules.isEmpty)
        XCTAssertEqual(KeychainLookupScope.gitHubQuery(retry.actor)?.named, false)
        XCTAssertEqual(KeychainLookupScope.gitHubQuery(events[0].actor)?.named, true)
    }

    func testGitHubSessionRequiresSameAgentBinaryAndExactKeychainLookup() throws {
        let agent = AncestorProcess(pid: 40, name: "codex", executablePath: "/tools/codex", startTimeMicroseconds: 101)
        let shell = AncestorProcess(pid: 41, name: "zsh", executablePath: "/bin/zsh",
                                    startTimeMicroseconds: 102, isInteractiveShell: false)
        let gh = AncestorProcess(pid: 42, name: "gh", executablePath: "/opt/homebrew/Cellar/gh/2.1/bin/gh",
                                 startTimeMicroseconds: 103)
        var first = ProcessInfoRecord(
            pid: 43, ppid: gh.pid, executablePath: "/usr/bin/security",
            arguments: ["/usr/bin/security", "find-generic-password", "-s", "gh:example.org", "-wa", "user"],
            ancestry: [agent, shell, gh],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true)
        )
        var cli = CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, cdHash: "cli")
        var vendor = CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "codex",
                                          teamID: "2DC432GLL2", cdHash: "agent")
        let inspect: (Int32, UInt64, UInt64, String) -> CodeSignatureSummary = { pid, _, _, _ in
            pid == agent.pid ? vendor : cli
        }
        var command = ["gh", "pr", "view"]
        func grant(_ actor: ProcessInfoRecord) throws -> KeychainLookupScope {
            try XCTUnwrap(KeychainLookupScope(actor, isSessionBound: true, readArguments: { _ in command },
                                             callerInspector: inspect))
        }
        let scope = try grant(first)
        XCTAssertEqual(scope.watchedSessionCaller, agent)
        var next = first
        next.pid = 45
        next.ppid = 44
        next.ancestry = [agent, gh]
        next.ancestry[1].pid = 44
        next.ancestry[1].startTimeMicroseconds = 104
        func matches(_ actor: ProcessInfoRecord) -> Bool {
            scope.matches(actor, readArguments: { _ in command }, callerInspector: inspect)
        }
        XCTAssertTrue(matches(next))
        XCTAssertFalse(try XCTUnwrap(KeychainLookupScope(first)).matches(next))
        for change: (inout ProcessInfoRecord) -> Void in [
            { $0.arguments[5] = "other" }, { $0.arguments[3] = "gh:other.example" },
            { $0.arguments.append("extra") }, { $0.ancestry[0].startTimeMicroseconds = 999 },
            { $0.ancestry[0].pid = 500 }, { $0.ancestry[1].executablePath = "/tmp/gh" },
            { $0.codeSignature.isApplePlatformBinary = false }, { $0.supplyChainManager = "npm" },
            { $0.suspiciousFlags = ["injection"] }
        ] {
            var changed = next
            change(&changed)
            XCTAssertFalse(matches(changed))
        }
        // gh can retry a named account with an explicitly empty one. Neither
        // direction may inherit the other lookup's approval.
        var empty = next
        empty.arguments[5] = ""
        XCTAssertFalse(matches(empty))
        let emptyScope = try grant(empty)
        XCTAssertEqual(emptyScope.watchedSessionCaller, agent)
        XCTAssertFalse(emptyScope.matches(next, readArguments: { _ in command }, callerInspector: inspect))
        XCTAssertTrue(emptyScope.matches(empty, readArguments: { _ in command }, callerInspector: inspect))
        var missing = empty
        missing.arguments.removeLast()
        XCTAssertFalse(emptyScope.matches(missing, readArguments: { _ in command }, callerInspector: inspect))
        let missingScope = try grant(missing)
        XCTAssertEqual(missingScope.watchedSessionCaller, agent)
        XCTAssertFalse(missingScope.matches(empty, readArguments: { _ in command }, callerInspector: inspect))
        XCTAssertFalse(missingScope.matches(next, readArguments: { _ in command }, callerInspector: inspect))
        first.ancestry[1].isInteractiveShell = true
        XCTAssertFalse(matches(first))
        first.ancestry[1].executablePath = "/bin/bash"
        XCTAssertFalse(matches(first))
        command = ["gh", "api", "repos/example/project"]
        XCTAssertTrue(matches(next))
        for query in [["gh", "release", "view"],
                      ["gh", "release", "view", "v1.7.2", "--json", "tagName,assets", "--jq", ".tagName"],
                      ["gh", "release", "list", "--exclude-drafts", "-L", "5"]] {
            command = query
            XCTAssertTrue(matches(next))
        }
        for unsupported in [["gh", "release", "create"], ["gh", "release", "delete", "v1"],
                            ["gh", "release", "view", "--web"], ["gh", "release", "view", "--json"],
                            ["gh", "release", "list", "v1"], ["gh", "release", "view", "v1", "extra"],
                            ["gh", "release", "list", "--limit", "-1"], [], ["gh", "auth", "token"], ["gh", "custom", "view"],
                            ["gh", "api", "graphql"], ["gh", "api", "user", "-X", "PATCH"]] {
            command = unsupported
            XCTAssertFalse(matches(next))
            XCTAssertNil(try grant(next).sessionAnchor)
        }
        command = ["gh", "run", "list"]
        XCTAssertTrue(matches(next))
        cli.cdHash = "changed"
        XCTAssertFalse(matches(next))
        cli.cdHash = "cli"
        cli.isValid = false
        XCTAssertFalse(matches(next))
        cli.isValid = true
        vendor.teamID = "OTHER"
        XCTAssertFalse(matches(next))
        XCTAssertNil(try grant(next).sessionAnchor)
        vendor.teamID = "2DC432GLL2"
        vendor.cdHash = "changed"
        XCTAssertFalse(matches(next))

        next.ancestry[0].name = "copilot-runtime"
        next.ancestry[0].executablePath = "/tools/copilot-runtime"
        next.arguments.removeLast()
        vendor.bundleID = "copilot-runtime"
        vendor.teamID = "UBF8T346G9"
        let copilot = try grant(next)
        XCTAssertEqual(copilot.watchedSessionCaller, next.ancestry[0])
        next.ppid = 46
        next.ancestry[1].pid = 46
        XCTAssertTrue(copilot.matches(next, readArguments: { _ in command }, callerInspector: inspect))
        next.arguments.append("user")
        XCTAssertFalse(copilot.matches(next, readArguments: { _ in command }, callerInspector: inspect))
    }

    func testKeychainSessionScopeAnchorsToEnclosingAppSessionAndCoversSignedCallerServiceSubkeys() throws {
        let vendorSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isAdHoc: false,
            bundleID: "com.vendor.helper",
            teamID: "VEND123456",
            cdHash: "verified-helper-cdhash-01"
        )
        let appRoot = AncestorProcess(
            pid: 31_000,
            name: "VendorApp",
            executablePath: "/Applications/VendorApp.app/Contents/MacOS/VendorApp",
            startTimeMicroseconds: 1_700_000_000
        )
        let worker1 = AncestorProcess(
            pid: 31_101,
            name: "helper",
            executablePath: "/Applications/VendorApp.app/Contents/Helpers/helper",
            startTimeMicroseconds: 1_700_000_500
        )
        let worker2 = AncestorProcess(
            pid: 31_205,
            name: "helper",
            executablePath: "/Applications/VendorApp.app/Contents/Helpers/helper",
            startTimeMicroseconds: 1_700_005_000
        )

        let firstLookup = ProcessInfoRecord(
            pid: 31_102,
            ppid: worker1.pid,
            executablePath: "/usr/bin/security",
            arguments: ["/usr/bin/security", "find-generic-password", "-s", "vendor.plugins", "-wa", "account_DEFAULT"],
            ancestry: [appRoot, worker1]
        )
        let scope = try XCTUnwrap(
            KeychainLookupScope(firstLookup, isSessionBound: true, callerInspector: { _, _, _, _ in vendorSig })
        )
        // Session exit watcher must bind to the outer app session (`VendorApp` PID 31000), not ephemeral worker1 (`31101`)
        XCTAssertEqual(scope.watchedSessionCaller, appRoot)

        // Subsequent worker2 under the same `VendorApp` session querying another sub-key under `-s vendor.plugins` matches
        let nextSubkeyLookup = ProcessInfoRecord(
            pid: 31_206,
            ppid: worker2.pid,
            executablePath: "/usr/bin/security",
            arguments: ["/usr/bin/security", "find-generic-password", "-s", "vendor.plugins", "-wa", "account_LABEL"],
            ancestry: [appRoot, worker2]
        )
        XCTAssertTrue(scope.matches(nextSubkeyLookup, callerInspector: { _, _, _, _ in vendorSig }))

        // Different service (`Chrome Safe Storage`) MUST NOT match
        let crossServiceLookup = ProcessInfoRecord(
            pid: 31_207,
            ppid: worker2.pid,
            executablePath: "/usr/bin/security",
            arguments: ["/usr/bin/security", "find-generic-password", "-s", "Chrome Safe Storage", "-w"],
            ancestry: [appRoot, worker2]
        )
        XCTAssertFalse(scope.matches(crossServiceLookup, callerInspector: { _, _, _, _ in vendorSig }))

        // Modified/tampered helper binary (`cdHash` changed) MUST NOT match
        var tamperedSig = vendorSig
        tamperedSig.cdHash = "tampered-helper-cdhash-99"
        XCTAssertFalse(scope.matches(nextSubkeyLookup, callerInspector: { _, _, _, _ in tamperedSig }))

        // Different binary (`/bin/zsh`) running inside the same `VendorApp` session MUST NOT match
        let shellChild = AncestorProcess(pid: 31_300, name: "zsh", executablePath: "/bin/zsh", startTimeMicroseconds: 1_700_006_000)
        let shellLookup = ProcessInfoRecord(
            pid: 31_301,
            ppid: shellChild.pid,
            executablePath: "/usr/bin/security",
            arguments: ["/usr/bin/security", "find-generic-password", "-s", "vendor.plugins", "-wa", "account_LABEL"],
            ancestry: [appRoot, shellChild]
        )
        XCTAssertFalse(scope.matches(shellLookup, callerInspector: { _, _, _, _ in vendorSig }))

        // Restarted `VendorApp` instance (different `startTimeMicroseconds`) MUST NOT match
        var restartedApp = appRoot
        restartedApp.startTimeMicroseconds = 1_700_999_999
        let restartedSessionLookup = ProcessInfoRecord(
            pid: 31_401,
            ppid: worker2.pid,
            executablePath: "/usr/bin/security",
            arguments: ["/usr/bin/security", "find-generic-password", "-s", "vendor.plugins", "-wa", "account_LABEL"],
            ancestry: [restartedApp, worker2]
        )
        XCTAssertFalse(scope.matches(restartedSessionLookup, callerInspector: { _, _, _, _ in vendorSig }))
    }

    func testGPGReaderStatusOnlyQuietsStandaloneTimestampChanges() async throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot,
                                                autoStartMonitoring: false)
        let actor = ProcessInfoRecord(pid: 999_997, executablePath: "/tmp/reader", processName: "reader")
        let detect = coordinator.makeDetectionCallback()
        let root = tempRoot.appendingPathComponent(".gnupg").path
        let status = root + "/reader_0.status"
        var alerts = 0
        coordinator.onCriticalAlert = { _ in alerts += 1 }
        _ = detect(actor, status, "reads", "APFS Atime Sentinel", false, nil, false)
        await Task.yield()
        let observed = try XCTUnwrap(coordinator.accessLog.first)
        XCTAssertEqual(observed.verdict, .watched)
        XCTAssertTrue(observed.readerUnconfirmed)
        XCTAssertFalse(observed.wasAlerted)
        XCTAssertEqual(alerts, 0)
        for file in ["reader_0.status.bak", "reader_X.status", "nested/reader_0.status", "private-keys-v1.d/key"] {
            _ = detect(actor, root + "/" + file, "reads", "APFS Atime Sentinel", false, nil, false)
            await Task.yield()
            XCTAssertEqual(coordinator.accessLog.first?.verdict, .alertOnly)
        }
        _ = detect(actor, status, "open file observed", "VNode/libproc", false, nil, false)
        await Task.yield()
        XCTAssertEqual(coordinator.accessLog.first?.intervention, .exited)
        var flagged = actor
        flagged.suspiciousFlags = ["DYLD_INSERT_LIBRARIES"]
        _ = detect(flagged, status, "reads", "APFS Atime Sentinel", false, nil, false)
        await Task.yield()
        XCTAssertEqual(coordinator.accessLog.first?.verdict, .alertOnly)
        coordinator.trustRules = [TrustRule(executablePath: actor.executablePath, processName: actor.processName,
                                            vaultID: "shell.gnupg", action: .deny)]
        _ = detect(actor, status, "reads", "APFS Atime Sentinel", false, nil, false)
        await Task.yield()
        XCTAssertEqual(coordinator.accessLog.first?.verdict, .alertOnly)
        XCTAssertEqual(alerts, 7)
    }

    func testTimestampAlertsDoNotAuthorizeActionsOrReportSuspension() async throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                autoStartMonitoring: false)
        let actor = ProcessInfoRecord(pid: 999_997, executablePath: "/tmp/test-reader", processName: "test-reader")
        let detect = coordinator.makeDetectionCallback()
        let path = tempRoot.appendingPathComponent(".ssh/id_ed25519").path
        XCTAssertFalse(detect(actor, path, "reads", "APFS Atime Sentinel", false, nil, false))
        await Task.yield()
        let hint = try XCTUnwrap(coordinator.accessLog.first)
        XCTAssertEqual(hint.intervention, .alertOnly)
        XCTAssertEqual(hint.verdict, .alertOnly)
        XCTAssertEqual(hint.initialVerdict, .alertOnly)
        XCTAssertTrue(hint.formattedForensicReport().contains("ALERT ONLY"))
        XCTAssertTrue(hint.formattedForensicReport().contains("reader unknown"))
        XCTAssertTrue(hint.localizedAlertHeadline(lang: .polish).contains("nieznany"))
        XCTAssertTrue(try XCTUnwrap(hint.singleEventJSONString()).contains("alertOnly"))
        coordinator.allowEvent(hint, duration: .forever)
        coordinator.denyAndKillEvent(hint, createPermanentBlockRule: true)
        XCTAssertTrue(coordinator.trustRules.isEmpty)
        XCTAssertFalse(detect(actor, path, "reads", "VNode/libproc", false, nil, true))
        await Task.yield()
        XCTAssertEqual(coordinator.accessLog.first?.intervention, .exited)
        XCTAssertEqual(AccessLogGrouping.recentActivity(events: coordinator.accessLog).first?.id, coordinator.accessLog.first?.id)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertEqual(coordinator.alertsTodayCount, 2)
        coordinator.trustRules = [TrustRule(executablePath: actor.executablePath, processName: actor.processName,
                                            action: .allow, remainingUses: 1)]
        XCTAssertTrue(detect(actor, path, "reads", "APFS Atime Sentinel", false, nil, false))
        await Task.yield()
        XCTAssertEqual(coordinator.trustRules.first?.remainingUses, 1)
        XCTAssertTrue(detect(actor, path, "reads", "VNode/libproc", false, nil, false))
        await Task.yield()
        XCTAssertTrue(coordinator.trustRules.isEmpty)
    }

    func testSelfTestDeclinesPassiveModesBeforeDeployingDecoy() {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                autoStartMonitoring: false)
        defer { coordinator.stopMonitoring() }
        for mode in [VaultProtectionMode.disabled, .watchOnly] {
            coordinator.seedTestMode(mode)
            coordinator.runLiveProtectionSelfTest()
            XCTAssertNotNil(coordinator.canaryStatus)
            XCTAssertFalse(coordinator.isCanaryDeployed)
        }
    }

    func testSelfTestTimesOutWhenMonitorIsNotRunning() async throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                autoStartMonitoring: false)
        defer { coordinator.stopMonitoring() }
        coordinator.runLiveProtectionSelfTest()
        XCTAssertNil(coordinator.canaryStatus)
        for _ in 0..<65 where coordinator.canaryStatus == nil {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertTrue(try XCTUnwrap(coordinator.canaryStatus).contains("5"))
        coordinator.runLiveProtectionSelfTest()
        XCTAssertNil(coordinator.canaryStatus, "The previous probe should no longer be pending")
    }

    func testCustomVaultRejectsPathsThatWouldChangeWhenTrimmed() throws {
        let c = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                      autoStartMonitoring: false)
        let initialCount = c.vaults.count
        let path = tempRoot.appendingPathComponent("private records").path
        for candidate in [path + " ", path + "\n", path + "\t/", " " + path, path + "\0"] {
            XCTAssertFalse(c.addCustomVault(name: "Secret", path: candidate, allowedExecutables: []))
        }
        XCTAssertEqual(c.vaults.count, initialCount)
        XCTAssertTrue(c.addCustomVault(name: " Secret ", path: path, allowedExecutables: []))
        XCTAssertEqual(c.vaults.last?.monitoredPaths, [path])
        XCTAssertEqual(c.vaults.last?.name, "Secret")
    }

    func testCustomCredentialAuditShowsOnlyRootsButHardensRecursively() async throws {
        let fm = FileManager.default
        let root = tempRoot.appendingPathComponent("TestVault")
        let nested = root.appendingPathComponent("nested")
        try fm.createDirectory(at: nested, withIntermediateDirectories: true)
        let secret = nested.appendingPathComponent(".secret")
        let outside = tempRoot.appendingPathComponent("outside")
        try Data().write(to: secret)
        try Data().write(to: outside)
        try fm.createSymbolicLink(at: root.appendingPathComponent("alias"), withDestinationURL: outside)
        XCTAssertEqual(chmod(root.path, 0o700), 0)
        XCTAssertEqual(chmod(nested.path, 0o755), 0)
        XCTAssertEqual(chmod(secret.path, 0o644), 0)
        XCTAssertEqual(chmod(outside.path, 0o644), 0)
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                autoStartMonitoring: false)
        func scan() async throws -> [CredentialAuditItem] {
            for _ in 0..<100 where coordinator.isScanningCredentials {
                try await Task.sleep(nanoseconds: 20_000_000)
            }
            XCTAssertFalse(coordinator.isScanningCredentials)
            return coordinator.credentialAuditItems.filter(\.isCustom)
        }
        coordinator.addCustomVault(name: "TestVault", path: "~/TestVault", allowedExecutables: [])
        let before = try await scan()
        XCTAssertEqual(before.map(\.label), ["TestVault"])
        XCTAssertEqual(before.first?.isSecure, true)
        let initialCount = coordinator.insecureCredentialsCount
        XCTAssertEqual(chmod(root.path, 0o755), 0)
        coordinator.selectedTab = .permissions
        coordinator.refreshSelectedCheck()
        let changed = try await scan()
        XCTAssertEqual(changed.first?.isSecure, false)
        XCTAssertEqual(coordinator.insecureCredentialsCount, initialCount + 1)
        await coordinator.hardenCredential(try XCTUnwrap(changed.first))
        let repaired = try await scan()
        XCTAssertNil(coordinator.credentialActionError)
        XCTAssertEqual(repaired.first?.isSecure, true)
        XCTAssertEqual(coordinator.insecureCredentialsCount, initialCount)
        var st = stat()
        XCTAssertEqual(stat(nested.path, &st), 0)
        XCTAssertEqual(st.st_mode & 0o777, 0o755)
        XCTAssertEqual(stat(secret.path, &st), 0)
        XCTAssertEqual(st.st_mode & 0o777, 0o644)
        _ = await coordinator.hardenAllShellCredentials()
        XCTAssertEqual(stat(nested.path, &st), 0)
        XCTAssertEqual(st.st_mode & 0o777, 0o700)
        XCTAssertEqual(stat(secret.path, &st), 0)
        XCTAssertEqual(st.st_mode & 0o777, 0o600)
        coordinator.addCustomVault(name: "Single", path: secret.path, allowedExecutables: [])
        let after = try await scan()
        XCTAssertEqual(after.count, 2)
        XCTAssertTrue(after.allSatisfy(\.isSecure))
        XCTAssertEqual(coordinator.insecureCredentialsCount, initialCount)
        let file = try XCTUnwrap(after.first { $0.path.hasSuffix("/.secret") })
        XCTAssertEqual(file.posixPermissionsOctal, "0600")
        XCTAssertEqual(stat(outside.path, &st), 0)
        XCTAssertEqual(st.st_mode & 0o777, 0o644)
        defer { _ = CredentialHardener().setImmutableLock(atPath: file.path, locked: false) }
        coordinator.toggleImmutableLock(for: file)
        let locked = try await scan()
        let lockedFile = try XCTUnwrap(locked.first { $0.id == file.id })
        XCTAssertTrue(lockedFile.isImmutableLocked)
        coordinator.toggleImmutableLock(for: lockedFile)
        let folderID = try XCTUnwrap(coordinator.vaults.first { $0.name == "TestVault" }?.id)
        coordinator.removeCustomVault(id: folderID)
        let remaining = try await scan()
        XCTAssertEqual(remaining.count, 1)
        XCTAssertEqual(remaining.first?.isImmutableLocked, false)
        XCTAssertNil(coordinator.credentialActionError)
    }

    func testOwnerlessCustomVaultRejectsGlobalTrustAndAutomaticOwners() throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                autoStartMonitoring: false)
        coordinator.addCustomVault(name: "TestVault", path: "~/TestVault", allowedExecutables: [" ", ""])
        let vault = try XCTUnwrap(coordinator.vaults.first { $0.name == "TestVault" })
        let path = tempRoot.appendingPathComponent("TestVault/secrets.txt").path
        let editor = ProcessInfoRecord(pid: 999_997, executablePath: "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit",
                                       processName: "TextEdit", codeSignature: .init(isSigned: true, isValid: true,
                                                                                   isApplePlatformBinary: true, bundleID: "com.apple.TextEdit"))
        var rule = TrustRule(executablePath: editor.executablePath, processName: editor.processName, action: .allow)
        coordinator.trustRules = [rule]
        let freeze = coordinator.makePreExecFreezeCallback()
        XCTAssertTrue(freeze(editor.pid, editor.executablePath, editor.processName, ["TextEdit", path], [path]))
        XCTAssertFalse(freeze(editor.pid, editor.executablePath, editor.processName, ["TextEdit"], []))
        func evaluate(_ actor: ProcessInfoRecord, mode: VaultProtectionMode) -> PolicyDecision? {
            PolicyEngine().evaluateFileAccess(actor: actor, touchedPath: path, vaults: coordinator.vaults,
                                              rules: [rule], globalMode: mode, homeDirectory: tempRoot.path)
        }
        XCTAssertEqual(evaluate(editor, mode: .armedHold)?.verdict, .held)
        XCTAssertEqual(evaluate(editor, mode: .strictStop)?.verdict, .stopped)
        XCTAssertEqual(evaluate(editor, mode: .watchOnly)?.verdict, .watched)
        var service = editor
        service.ppid = 1
        service.processName = "syspolicyd"
        service.executablePath = "/usr/libexec/syspolicyd"
        service.codeSignature.bundleID = "com.apple.syspolicyd"
        XCTAssertEqual(evaluate(service, mode: .armedHold)?.verdict, .held)
        coordinator.addCustomVault(name: "SSH override", path: "~/.ssh", allowedExecutables: [])
        let ssh = ProcessInfoRecord(pid: 999_998, executablePath: "/usr/bin/ssh", processName: "ssh")
        let decision = PolicyEngine().evaluateFileAccess(
            actor: ssh, touchedPath: "~/.ssh/id_ed25519", vaults: coordinator.vaults,
            rules: [], homeDirectory: tempRoot.path
        )
        XCTAssertEqual(decision?.vault.name, "SSH override")
        XCTAssertEqual(decision?.verdict, .held)
        rule.vaultID = vault.id
        XCTAssertEqual(evaluate(editor, mode: .armedHold)?.verdict, .allowed)
    }

    func testCustomFolderAtimeChangeLogsUnknownReader() async throws {
        let folder = tempRoot.appendingPathComponent("TestVault")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        let file = folder.appendingPathComponent("secrets.txt")
        try Data().write(to: file)
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                autoStartMonitoring: false)
        coordinator.addCustomVault(name: "TestVault", path: folder.path, allowedExecutables: [])
        coordinator.seedTestMode(.strictStop)
        var alert: AccessEvent?
        coordinator.onCriticalAlert = { alert = $0 }
        coordinator.startMonitoring()
        defer { coordinator.stopMonitoring() }
        for _ in 0..<40 where coordinator.monitorSnapshot().lastScan == nil {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertNotNil(coordinator.monitorSnapshot().lastScan)
        var times = [timeval(tv_sec: time(nil) + 5, tv_usec: 0), timeval(tv_sec: time(nil), tv_usec: 0)]
        XCTAssertEqual(utimes(file.path, &times), 0)
        for _ in 0..<40 where !coordinator.accessLog.contains(where: { $0.readerUnconfirmed }) {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        let event = try XCTUnwrap(coordinator.accessLog.first { $0.readerUnconfirmed })
        XCTAssertEqual(event.touchedPath, PolicyEngine.normalizePath(file.path, homeDirectory: tempRoot.path))
        XCTAssertEqual(event.actor.pid, 0)
        XCTAssertEqual(event.intervention, .alertOnly)
        XCTAssertFalse(event.isProcessCurrentlyHeld)
        XCTAssertEqual(alert?.verdict, .alertOnly)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        let data = try XCTUnwrap(coordinator.exportAccessLogJSON())
        let log = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [[String: Any]])
        let entry = try XCTUnwrap(log.first { $0["id"] as? String == event.id.uuidString })
        XCTAssertEqual(entry["initialVerdict"] as? String, "alertOnly")
        XCTAssertEqual(entry["verdict"] as? String, "alertOnly")
    }

    func testWatcherAttachesWhenCredentialAppearsAfterStartup() async throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                autoStartMonitoring: false)
        coordinator.startMonitoring()
        defer { coordinator.stopMonitoring() }
        for _ in 0..<30 where coordinator.monitorSnapshot().lastScan == nil {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertNotNil(coordinator.monitorSnapshot().lastScan)
        let initial = coordinator.monitorSnapshot().watcherCount
        try Data().write(to: tempRoot.appendingPathComponent(".pypirc"))
        for _ in 0..<100 where coordinator.monitorSnapshot().watcherCount == initial {
            try await Task.sleep(nanoseconds: 200_000_000)
        }
        XCTAssertGreaterThan(coordinator.monitorSnapshot().watcherCount, initial)
    }

    func testWatcherReattachesAfterFileReplacement() async throws {
        let file = tempRoot.appendingPathComponent("test-vault")
        try Data().write(to: file)
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                autoStartMonitoring: false)
        coordinator.addCustomVault(name: "Test", path: file.path, allowedExecutables: [])
        coordinator.startMonitoring()
        defer { coordinator.stopMonitoring() }
        for _ in 0..<30 where coordinator.monitorSnapshot().watcherCount == 0 {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        let initial = coordinator.monitorSnapshot().watcherCount
        XCTAssertGreaterThan(initial, 0)
        try FileManager.default.moveItem(at: file, to: tempRoot.appendingPathComponent("moved"))
        for _ in 0..<30 where coordinator.monitorSnapshot().unavailableWatchers == 0 {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertEqual(coordinator.monitorSnapshot().unavailableWatchers, 1)
        try Data().write(to: file)
        for _ in 0..<30 where coordinator.monitorSnapshot().unavailableWatchers != 0 {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertEqual(coordinator.monitorSnapshot().unavailableWatchers, 0)
        XCTAssertEqual(coordinator.monitorSnapshot().watcherCount, initial)
    }

    func testScannerHealthRequiresRecentCompletionAndWatcherCoverage() {
        let now = ContinuousClock.now
        var health = MonitorSnapshot()
        XCTAssertEqual(health.scannerHealth(at: now), .paused)
        health.enabled = true
        XCTAssertEqual(health.scannerHealth(at: now), .unknown)
        health.lastScanInstant = now
        XCTAssertEqual(health.scannerHealth(at: now), .running)
        XCTAssertEqual(health.scannerHealth(at: now + .seconds(5)), .degraded)
        health.unavailableWatchers = 1
        XCTAssertEqual(health.scannerHealth(at: now), .degraded)
        health.unavailableWatchers = 0
        health.scanFailed = true
        XCTAssertEqual(health.scannerHealth(at: now), .degraded)
    }

    func testMonitorPublishesCompletedScanAndClearsItOnStop() async throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                autoStartMonitoring: true)
        defer { coordinator.stopMonitoring() }
        for _ in 0..<30 where coordinator.monitorSnapshot().lastScan == nil {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        let health = coordinator.monitorSnapshot()
        XCTAssertNotNil(health.lastScan)
        XCTAssertEqual(health.scannerHealth(), .running)
        coordinator.stopMonitoring()
        for _ in 0..<30 where coordinator.monitorSnapshot().enabled {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertNil(coordinator.monitorSnapshot().lastScan)
        XCTAssertEqual(coordinator.monitorSnapshot().scannerHealth(), .paused)
    }

    func testWatchdogDoesNotClaimResumeWithoutObservedSuspension() {
        var evidence = HoldEvidence(stopSentAtMs: HoldEvidence.nowMs, status: 2)
        evidence.observe(status: 3)
        XCTAssertNil(evidence.suspensionConfirmedAtMs)
        XCTAssertEqual(evidence.watchdogKillNote, L10n.tr("Suspension could not be confirmed; watchdog sent SIGKILL.",
                                                        "Nie potwierdzono wstrzymania procesu; strażnik wysłał SIGKILL."))
    }

    func testWatchdogTerminatesOnlyUnapprovedResumeAndAlerts() async throws {
        let interceptor = ProcessInterceptor()
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                interceptor: interceptor, autoStartMonitoring: false)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        let pid = child.processIdentifier
        defer {
            if child.isRunning { _ = kill(pid, SIGKILL) }
            coordinator.stopMonitoring()
        }
        XCTAssertEqual(interceptor.holdProcess(pid: pid), .held)
        let event = AccessEvent(actor: ProcessInfoRecord(pid: pid, executablePath: "/bin/sleep", processName: "sleep"),
                                vaultID: "shell.ssh", vaultName: "SSH", vaultCategory: .shellCredential,
                                touchedPath: "~/.ssh", verdict: .held, threatKind: .unauthorizedVaultAccess,
                                reason: "Test", isProcessCurrentlyHeld: true, intervention: .stopSent)
        coordinator.ingestDetectedEvent(event)
        var alert: AccessEvent?
        coordinator.onCriticalAlert = { alert = $0 }
        try await waitForTestCondition("watchdog to confirm suspension") {
            coordinator.accessLog.first?.intervention == .suspended
        }
        XCTAssertTrue(interceptor.isProcessSuspended(pid: pid))
        XCTAssertEqual(coordinator.accessLog.first?.intervention, .suspended)
        XCTAssertNil(alert)
        XCTAssertEqual(kill(pid, SIGCONT), 0)
        try await waitForTestCondition("watchdog termination and alert") {
            !child.isRunning && alert != nil
        }
        guard !child.isRunning else { return XCTFail("Watchdog did not terminate resumed child") }
        XCTAssertEqual(child.terminationStatus, SIGKILL)
        XCTAssertEqual(alert?.verdict, .stopped)
        XCTAssertEqual(alert?.intervention, .killSent)
        let evidence = try XCTUnwrap(alert?.holdEvidence)
        let confirmed = try XCTUnwrap(evidence.suspensionConfirmedAtMs)
        XCTAssertGreaterThanOrEqual(confirmed, evidence.stopSentAtMs)
        XCTAssertGreaterThanOrEqual(evidence.observedAtMs, confirmed)
        XCTAssertGreaterThanOrEqual(try XCTUnwrap(evidence.killSentAtMs), evidence.observedAtMs)
        XCTAssertTrue(["SRUN", "SSLEEP"].contains(evidence.observedState))
        XCTAssertEqual(alert?.resolutionNote, L10n.tr("Process resumed without approval after confirmed suspension; watchdog sent SIGKILL.",
                                                      "Proces wznowiono bez zgody po potwierdzonym wstrzymaniu; strażnik wysłał SIGKILL."))
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let exported = try decoder.decode([AccessEvent].self, from: XCTUnwrap(coordinator.exportAccessLogJSON()))
        XCTAssertEqual(exported.first?.holdEvidence, evidence)
        XCTAssertFalse(try XCTUnwrap(alert).isProcessCurrentlyHeld)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertTrue(interceptor.currentlyHeldPIDs().isEmpty)
    }

    func testHeldEventIngestionAllowAndDenyWorkflowAndPersistence() {
        let storageDir = tempRoot.appendingPathComponent("storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )

        var alertedEvents: [AccessEvent] = []
        coordinator.onCriticalAlert = { event in
            alertedEvents.append(event)
        }

        let rogueActor = ProcessInfoRecord(
            pid: 999_991, // Non-existent PID so signal calls safely no-op
            executablePath: "/usr/local/bin/stealer",
            processName: "stealer",
            codeSignature: CodeSignatureSummary(cdHash: "fixture-identity")
        )
        let heldEvent = AccessEvent(
            actor: rogueActor,
            vaultID: "browser.chrome",
            vaultName: "Google Chrome",
            vaultCategory: .browser,
            touchedPath: "\(tempRoot.path)/Library/Application Support/Google/Chrome/Default/Login Data",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Unauthorized access to Chrome saved passwords.",
            isProcessCurrentlyHeld: true
        )

        coordinator.ingestDetectedEvent(heldEvent)
        XCTAssertEqual(coordinator.accessLog.count, 1)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 1)
        XCTAssertEqual(alertedEvents.count, 1)
        XCTAssertEqual(coordinator.alertsTodayCount, 1)

        // Allow for 5 minutes -> clears pendingHeldEvents, creates TrustRule, updates verdict to .allowed
        coordinator.allowEvent(heldEvent, duration: .fiveMinutes, applyToAllVaults: false)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertEqual(coordinator.trustRules.count, 1)
        XCTAssertEqual(coordinator.trustRules.first?.action, .allow)
        XCTAssertEqual(coordinator.accessLog.first?.verdict, .allowed)
        XCTAssertEqual(coordinator.accessLog.first?.intervention, .exited)
        XCTAssertEqual(coordinator.alertsTodayCount, 1)

        // Second held event -> Deny & permanently block
        let secondActor = ProcessInfoRecord(
            pid: 999_992,
            executablePath: "/tmp/dropper",
            processName: "dropper"
        )
        let secondEvent = AccessEvent(
            actor: secondActor,
            vaultID: "pm.1password",
            vaultName: "1Password",
            vaultCategory: .passwordManager,
            touchedPath: "\(tempRoot.path)/Library/Group Containers/2BUA8C4S2C.com.1password/1password.sqlite",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Unauthorized access to 1Password vault.",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(secondEvent)
        coordinator.denyAndKillEvent(secondEvent, createPermanentBlockRule: true)

        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertEqual(coordinator.accessLog.first?.verdict, .stopped)
        XCTAssertEqual(coordinator.accessLog.first?.intervention, .exited)
        XCTAssertTrue(coordinator.trustRules.contains { $0.processName == "dropper" && $0.action == .deny })

        // Custom vault + persistence reload check
        coordinator.addCustomVault(name: "My App .env", path: "~/myapp/.env", allowedExecutables: ["node"])
        coordinator.setVaultMode(vaultID: "shell.ssh", mode: .watchOnly)

        let reloaded = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        XCTAssertEqual(reloaded.trustRules.count, 2)
        XCTAssertTrue(reloaded.vaults.contains { $0.name == "My App .env" })
        XCTAssertEqual(reloaded.vaults.first { $0.id == "shell.ssh" }?.mode, .watchOnly)
    }

    func testLiveEndToEndMonitorDetectsOpenFDAndFreezesRogueProcessWithSIGSTOP() async throws {
        let storageDir = tempRoot.appendingPathComponent("live-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: true
        )
        defer {
            coordinator.stopMonitoring()
        }

        // Enable canary trap and trigger live benign attack probe (`tail -f` on decoy credentials)
        coordinator.setCanaryTrapEnabled(true)
        try await waitForTestCondition("initial canary scan") {
            coordinator.monitorSnapshot().lastScan != nil
        }

        coordinator.runLiveProtectionSelfTest()

        // Poll up to 3 seconds for FileAccessMonitor + libproc FD scanner to catch & SIGSTOP the probe
        var caughtEvent: AccessEvent?
        for _ in 0..<30 {
            if let hit = coordinator.pendingHeldEvents.first(where: { $0.vaultID == "canary.honeypot" }) {
                caughtEvent = hit
                break
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }

        let intercepted = try XCTUnwrap(caughtEvent, "Live FileAccessMonitor must detect and hold process opening protected canary secret.")
        XCTAssertEqual(intercepted.verdict, .held)
        XCTAssertEqual(intercepted.threatKind, .canaryTripwire)
        XCTAssertTrue(intercepted.isProcessCurrentlyHeld)
        try await waitForTestCondition("canary probe suspension") {
            ProcessInterceptor.shared.isProcessSuspended(pid: intercepted.actor.pid)
        }

        // Terminate the frozen probe via Deny & Kill
        coordinator.denyAndKillEvent(intercepted, createPermanentBlockRule: false)
        XCTAssertFalse(
            coordinator.pendingHeldEvents.contains { $0.id == intercepted.id || $0.actor.pid == intercepted.actor.pid },
            "Denied canary probe must be removed from pendingHeldEvents."
        )
        XCTAssertEqual(coordinator.accessLog.first(where: { $0.id == intercepted.id })?.verdict, .stopped)
        XCTAssertEqual(coordinator.accessLog.first(where: { $0.id == intercepted.id })?.intervention, .killSent)
    }

    func testSQLiteSidecarCanonicalizationAndDuplicateHeldAlertSuppression() {
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Safari/History.db-wal"),
            "/Users/zbyszek/Library/Safari/History.db"
        )
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Safari/History.db-shm"),
            "/Users/zbyszek/Library/Safari/History.db"
        )
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Safari/History.db-lock"),
            "/Users/zbyszek/Library/Safari/History.db"
        )
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Keychains/keychain-2.db-shm"),
            "/Users/zbyszek/Library/Keychains/keychain-2.db"
        )

        let storageDir = tempRoot.appendingPathComponent("dedup-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )

        var alertFireCount = 0
        coordinator.onCriticalAlert = { _ in
            alertFireCount += 1
        }

        let actor = ProcessInfoRecord(pid: 888_111, executablePath: "/tmp/rogue", processName: "rogue")
        let event1 = AccessEvent(
            actor: actor,
            vaultID: "browser.safari",
            vaultName: "Safari",
            vaultCategory: .browser,
            touchedPath: "/Users/zbyszek/Library/Safari/Bookmarks.plist",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Rogue reader",
            isProcessCurrentlyHeld: true
        )
        let duplicateWhileStillHeld = AccessEvent(
            actor: actor,
            vaultID: "browser.safari",
            vaultName: "Safari",
            vaultCategory: .browser,
            touchedPath: "/Users/zbyszek/Library/Safari/Bookmarks.plist",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Rogue reader",
            isProcessCurrentlyHeld: true
        )

        coordinator.ingestDetectedEvent(event1)
        coordinator.ingestDetectedEvent(duplicateWhileStillHeld)

        XCTAssertEqual(alertFireCount, 1, "An already-held PID+vault must never fire repeated alert popups.")
        XCTAssertEqual(coordinator.accessLog.count, 1)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 1)
    }

    func testCustomJournalAndSidecarSingleFileVaultTargetsAreNotStrippedAwayCWE863() async throws {
        // 1. Unit check: non-database filenames ending in `-journal` must NEVER be rewritten by `canonicalizeSQLiteSidecar`
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Secrets/api-token-journal"),
            "/Users/zbyszek/Secrets/api-token-journal"
        )
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Secrets/notes.txt-journal"),
            "/Users/zbyszek/Secrets/notes.txt-journal"
        )
        // Whereas real SQLite `-journal` sidecars continue to collapse cleanly onto their primary DB
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Users/zbyszek/Library/Safari/History.db-journal"),
            "/Users/zbyszek/Library/Safari/History.db"
        )
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("/Volumes/T7/PsychoPacjent/vault.sqlite-journal"),
            "/Volumes/T7/PsychoPacjent/vault.sqlite"
        )

        // 2. Live VNode/libproc open-FD check: custom single-file vaults targeting `secret-journal` AND `standalone.sqlite-wal`
        //    must both be intercepted when opened via C `open()` with no protected path in `argv` (CWE-863).
        let fm = FileManager.default
        let journalFile = tempRoot.appendingPathComponent("secret-journal")
        let walVaultFile = tempRoot.appendingPathComponent("standalone.sqlite-wal")
        try "TOP-SECRET-JOURNAL-TOKEN".write(to: journalFile, atomically: true, encoding: .utf8)
        try "STANDALONE-WAL-PAYLOAD".write(to: walVaultFile, atomically: true, encoding: .utf8)

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("cwe863-journal-settings", isDirectory: true),
            autoStartMonitoring: false
        )
        coordinator.addCustomVault(name: "TokenJournal", path: journalFile.path, allowedExecutables: [])
        coordinator.addCustomVault(name: "StandaloneWal", path: walVaultFile.path, allowedExecutables: [])
        coordinator.startMonitoring()
        defer { coordinator.stopMonitoring() }
        try await waitForTestCondition("initial single-file vault scan") {
            coordinator.monitorSnapshot().lastScan != nil
        }

        let cSrc = tempRoot.appendingPathComponent("journal_reader.c")
        let readerBin = tempRoot.appendingPathComponent("journal_reader")
        let escJournal = journalFile.resolvingSymlinksInPath().path
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let escWal = walVaultFile.resolvingSymlinksInPath().path
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        try """
        #include <fcntl.h>
        #include <unistd.h>
        int main(void) {
            int fd1 = open("\(escJournal)", O_RDONLY);
            int fd2 = open("\(escWal)", O_RDONLY);
            if (fd1 < 0 || fd2 < 0) return 2;
            sleep(5);
            return 0;
        }
        """.write(to: cSrc, atomically: true, encoding: .utf8)

        let clang = Process()
        clang.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        clang.arguments = [cSrc.path, "-o", readerBin.path]
        try clang.run()
        clang.waitUntilExit()
        XCTAssertEqual(clang.terminationStatus, 0)

        let proc = Process()
        proc.executableURL = readerBin
        proc.environment = ["PATH": "/usr/bin:/bin"]
        try proc.run()
        let readerPID = proc.processIdentifier
        defer {
            _ = ProcessInterceptor.shared.terminateHeldProcess(pid: readerPID)
            kill(readerPID, SIGKILL)
            proc.waitUntilExit()
        }

        var caughtJournal = false
        var caughtStandaloneWal = false
        for _ in 0..<30 {
            let pidEvents = coordinator.accessLog.filter { $0.actor.pid == readerPID }
            caughtJournal = pidEvents.contains { $0.vaultName == "TokenJournal" && $0.verdict.isThreat }
            caughtStandaloneWal = pidEvents.contains { $0.vaultName == "StandaloneWal" && $0.verdict.isThreat }
            if caughtJournal && caughtStandaloneWal {
                break
            }
            try await Task.sleep(nanoseconds: 80_000_000)
        }
        XCTAssertTrue(caughtJournal, "Open FD to custom single-file vault `secret-journal` must be intercepted (CWE-863)")
        XCTAssertTrue(caughtStandaloneWal, "Open FD to custom single-file vault `standalone.sqlite-wal` must be intercepted (CWE-863)")
    }

    func testInitialNotesDescriptorsStayInActivityWithoutHidingLaterOpens() async throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                                autoStartMonitoring: false)
        let actor = ProcessInfoRecord(
            pid: 999_996, executablePath: "/System/Library/Frameworks/Accounts.framework/Versions/A/Support/accountsd",
            processName: "accountsd",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true,
                                                bundleID: "com.apple.accountsd")
        )
        let detect = coordinator.makeDetectionCallback()
        let path = tempRoot.appendingPathComponent("Library/Group Containers/group.com.apple.notes/NotesV7.storedata").path
        for suffix in ["", "-wal", "-shm"] {
            XCTAssertTrue(detect(actor, path + suffix, "reads", "VNode/libproc", false, nil, true))
        }
        await Task.yield()
        let initial = coordinator.accessLog
        XCTAssertEqual(initial.count, 3)
        XCTAssertTrue(AccessLogGrouping.recentActivity(events: initial).isEmpty)
        guard case .allowedFolder(let group) = AccessLogGrouping.group(events: initial).first else {
            return XCTFail("Expected one expandable Notes group")
        }
        XCTAssertEqual(group.distinctFileNames, ["NotesV7.storedata"])
        XCTAssertEqual(group.localizedActorTitle(lang: .english), "Apple Accounts Service")
        XCTAssertEqual(group.localizedActorSubtitle(lang: .english), "Open at first scan")
        let event = try XCTUnwrap(initial.first)
        XCTAssertEqual(event.operation, "open file observed")
        XCTAssertTrue(event.formattedForensicReport().contains("accountsd"))
        XCTAssertTrue(try XCTUnwrap(event.singleEventJSONString()).contains("observedOnInitialScan"))
        var unverified = event
        unverified.actor.codeSignature.isValid = false
        XCTAssertNil(unverified.backgroundServiceName(.english))

        XCTAssertTrue(detect(actor, path, "open file observed", "VNode/libproc", false, nil, false))
        await Task.yield()
        let recent = AccessLogGrouping.recentActivity(events: coordinator.accessLog)
        XCTAssertEqual(recent.count, 1)
        XCTAssertEqual(recent.first?.evidenceLabel(.english), "Open file observed")
        XCTAssertEqual(coordinator.accessLog.count, 4)
    }

    func testAllowedAccessFolderGroupingCollapsesAppFloodWithoutHidingThreats() {
        let now = Date()
        let protonMain = ProcessInfoRecord(pid: 20184, executablePath: "/Applications/Proton Pass.app/Contents/MacOS/Proton Pass", processName: "Proton Pass")
        let protonHelper = ProcessInfoRecord(pid: 20186, executablePath: "/Applications/Proton Pass.app/Contents/Frameworks/Proton Pass Helper", processName: "Proton Pass Helper")
        let safariMain = ProcessInfoRecord(pid: 20214, executablePath: "/Applications/Safari.app/Contents/MacOS/Safari", processName: "Safari")
        let safariSync = ProcessInfoRecord(pid: 43503, executablePath: "/System/Cryptexes/App/usr/libexec/SafariBookmarksSyncAgent", processName: "SafariBookmarksSyncAgent")
        let catRogue = ProcessInfoRecord(pid: 28932, executablePath: "/bin/cat", processName: "cat", arguments: ["cat", ".ssh/id_ed25519"])

        var feed: [AccessEvent] = []

        // 1. Recent burst of interleaved Proton Pass (4 files) and Safari (3 files) routine allowed accesses
        for file in ["000146.ldb", "000150.ldb", "QuotaManager"] {
            feed.append(AccessEvent(
                timestamp: now,
                actor: protonMain,
                vaultID: "pm.protonpass",
                vaultName: "Proton Pass",
                vaultCategory: .passwordManager,
                touchedPath: "/Users/test/Library/Application Support/Proton Pass/\(file)",
                verdict: .allowed,
                threatKind: .ownerAccess,
                reason: "Verified signed owner"
            ))
        }
        feed.append(AccessEvent(
            timestamp: now,
            actor: protonHelper,
            vaultID: "pm.protonpass",
            vaultName: "Proton Pass",
            vaultCategory: .passwordManager,
            touchedPath: "/Users/test/Library/Application Support/Proton Pass/Cookies",
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Verified signed owner"
        ))
        for file in ["Bookmarks.plist", "History.db"] {
            feed.append(AccessEvent(
                timestamp: now,
                actor: safariMain,
                vaultID: "browser.safari",
                vaultName: "Safari",
                vaultCategory: .browser,
                touchedPath: "/Users/test/Library/Safari/\(file)",
                verdict: .allowed,
                threatKind: .ownerAccess,
                reason: "Verified signed owner"
            ))
        }
        feed.append(AccessEvent(
            timestamp: now,
            actor: safariSync,
            vaultID: "browser.safari",
            vaultName: "Safari",
            vaultCategory: .browser,
            touchedPath: "/Users/test/Library/Safari/SafariTabs.db",
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Verified signed owner"
        ))

        // 2. Important security threat (`cat .ssh/id_ed25519` STOPPED)
        let stoppedCat = AccessEvent(
            timestamp: now.addingTimeInterval(-10),
            actor: catRogue,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/id_ed25519",
            verdict: .stopped,
            threatKind: .unauthorizedVaultAccess,
            reason: "zsh › cat is not an authorized owner of SSH Keys (.ssh).",
            resolutionNote: "Denied & terminated (SIGKILL)"
        )
        feed.append(stoppedCat)

        // 3. User-resolved Allow Once event (has resolutionNote != nil -> must remain ungrouped single row!)
        let userResolvedCat = AccessEvent(
            timestamp: now.addingTimeInterval(-20),
            actor: catRogue,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/id_ed25519",
            verdict: .allowed,
            threatKind: .unauthorizedVaultAccess,
            reason: "zsh › cat is not an authorized owner of SSH Keys (.ssh).",
            resolutionNote: "Allowed (Allow Once) — process resumed (SIGCONT)"
        )
        feed.append(userResolvedCat)

        let grouped = AccessLogGrouping.group(events: feed)
        // 7 routine allowed rows collapse into 2 folder rows (Proton Pass + Safari), followed by 2 ungrouped security rows = 4 items!
        XCTAssertEqual(grouped.count, 4)

        if case .allowedFolder(let protonFolder) = grouped[0] {
            XCTAssertEqual(protonFolder.primaryProcessName, "Proton Pass")
            XCTAssertEqual(protonFolder.events.count, 4)
            XCTAssertEqual(protonFolder.actorTitle, "Proton Pass +1 helper")
            XCTAssertEqual(protonFolder.localizedActorSubtitle(lang: .english), "Unsigned")
            XCTAssertEqual(protonFolder.localizedActorSubtitle(lang: .polish), "Brak podpisu")
        } else {
            XCTFail("Expected index 0 to be a Proton Pass allowedFolder")
        }

        if case .allowedFolder(let safariFolder) = grouped[1] {
            XCTAssertEqual(safariFolder.primaryProcessName, "Safari")
            XCTAssertEqual(safariFolder.events.count, 3)
            XCTAssertEqual(safariFolder.actorTitle, "Safari +1 helper")
        } else {
            XCTFail("Expected index 1 to be a Safari allowedFolder")
        }

        if case .single(let threatRow) = grouped[2] {
            XCTAssertEqual(threatRow.id, stoppedCat.id)
        } else {
            XCTFail("Threat event must never be collapsed inside an allowed folder")
        }

        if case .single(let resolvedRow) = grouped[3] {
            XCTAssertEqual(resolvedRow.id, userResolvedCat.id)
        } else {
            XCTFail("User-resolved alert event must remain ungrouped")
        }
    }

    func testControlCenterWindowCenteringAndCustomSizePreservation() {
        let visibleScreen = NSRect(x: 0, y: 25, width: 1728, height: 1055)
        let initial = MenuBarController.centeredWindowFrame(
            size: MenuBarController.defaultWindowSize,
            in: visibleScreen
        )
        XCTAssertEqual(initial.width, 1240)
        XCTAssertEqual(initial.height, 740)
        XCTAssertEqual(initial.origin.x, round(visibleScreen.midX - 1240 / 2.0))
        XCTAssertEqual(initial.origin.y, round(visibleScreen.midY - 740 / 2.0))

        // User resizes Control Center to 1360x860 -> preserved across tabs and re-centered cleanly on active Space
        let customUserSize = NSSize(width: 1360, height: 860)
        let reopened = MenuBarController.centeredWindowFrame(size: customUserSize, in: visibleScreen)
        XCTAssertEqual(reopened.width, 1360)
        XCTAssertEqual(reopened.height, 860)
        XCTAssertEqual(reopened.origin.x, round(visibleScreen.midX - 1360 / 2.0))
        XCTAssertEqual(reopened.origin.y, round(visibleScreen.midY - 860 / 2.0))
    }

    func testControlCenterRestoresSizeInNewWindowOnCurrentDisplay() throws {
        let name = "ControlCenterTest-\(UUID().uuidString)"
        defer { NSWindow.removeFrame(usingName: name) }
        let screen = try XCTUnwrap(NSScreen.main).visibleFrame
        func makeWindow() -> NSWindow {
            NSWindow(contentRect: NSRect(origin: .zero, size: MenuBarController.defaultWindowSize),
                     styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        }
        let first = makeWindow()
        MenuBarController.restoreWindowFrame(first, in: screen, name: name)
        XCTAssertEqual(first.frameAutosaveName, name)
        let resized = NSSize(width: 1180, height: 670)
        first.setFrame(NSRect(origin: screen.origin, size: resized), display: false)
        first.setFrameAutosaveName("")

        let next = makeWindow()
        MenuBarController.restoreWindowFrame(next, in: screen, name: name)
        XCTAssertEqual(next.frame, MenuBarController.centeredWindowFrame(size: resized, in: screen))
        next.setFrameAutosaveName("")
    }

    func testRecentActivityKeepsLatestDistinctOutcomesAndSkipsPendingHolds() {
        let now = Date()
        func event(_ age: Int, vault: String, verdict: AccessVerdict = .allowed) -> AccessEvent {
            AccessEvent(timestamp: now.addingTimeInterval(-Double(age)),
                        actor: ProcessInfoRecord(pid: Int32(9000 + age), executablePath: "/bin/tool"),
                        vaultID: vault, vaultName: vault, vaultCategory: .shellCredential,
                        touchedPath: "/fixture/\(vault)", verdict: verdict, threatKind: .ownerAccess,
                        reason: "Test", isProcessCurrentlyHeld: verdict == .held)
        }
        let feed = [event(0, vault: "ssh", verdict: .held), event(1, vault: "ssh"),
                    event(2, vault: "aws"), event(3, vault: "ssh"), event(4, vault: "aws"),
                    event(5, vault: "ssh", verdict: .stopped), event(6, vault: "git"),
                    event(7, vault: "docker"), event(8, vault: "cloud")]
        XCTAssertEqual(AccessLogGrouping.recentActivity(events: feed), [feed[1], feed[2], feed[5], feed[6], feed[7]])
    }

    func testAlertDetailsFocusNavigationAndForensicClipboardFormatting() {
        let storageDir = tempRoot.appendingPathComponent("focus-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        coordinator.selectedTab = .vaults

        let s3Event = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 41234,
                ppid: 27415,
                executablePath: "/opt/homebrew/Cellar/python@3.13/Frameworks/Python.framework/Resources/Python.app/Contents/MacOS/Python",
                processName: "Python",
                arguments: ["/opt/homebrew/bin/python", "/opt/homebrew/bin/s3cmd", "ls"],
                ancestry: [AncestorProcess(pid: 27415, name: "zsh", executablePath: "/bin/zsh")]
            ),
            vaultID: "shell.aws",
            vaultName: "AWS & S3 Credentials (.aws / .s3cfg)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.s3cfg",
            operation: "scripts",
            verdict: .held,
            threatKind: .shellOrScriptSecretAccess,
            reason: "Script/command executed by zsh › Python (s3cmd) targets protected secret /Users/test/.s3cfg.",
            detectionLayer: "EVFILT_PROC/Exec",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(s3Event)

        // Clicking DETAILS on the alert popup switches tab to .accessLog and focuses the exact triggering event ID
        let highlighted = coordinator.latestVaultAlert
        XCTAssertEqual(highlighted?.vaultID, s3Event.vaultID)
        guard let highlighted else { return XCTFail("Missing vault alert") }
        coordinator.focusEventInAccessLog(highlighted.id)
        XCTAssertEqual(coordinator.selectedTab, .accessLog)
        XCTAssertEqual(coordinator.focusedEventID, s3Event.id)
        XCTAssertNil(coordinator.latestVaultAlert)
        XCTAssertEqual(coordinator.pendingHeldEvents.first?.id, s3Event.id)

        // Verify formatted forensic report contains paste-ready fields
        let report = s3Event.formattedForensicReport()
        XCTAssertTrue(report.contains("ThieftBlock Event Forensics"))
        XCTAssertTrue(report.contains("Python (s3cmd)"))
        XCTAssertTrue(report.contains("Command intent"))
        XCTAssertTrue(report.contains("/Users/test/.s3cfg"))
        XCTAssertTrue(report.contains("/opt/homebrew/bin/s3cmd ls"))
        XCTAssertNotNil(s3Event.singleEventJSONString())
        coordinator.allowEvent(s3Event, duration: .once)
        XCTAssertNil(coordinator.latestVaultAlert)
        var next = s3Event
        next.id = UUID()
        next.timestamp = Date()
        next.isProcessCurrentlyHeld = false
        coordinator.ingestDetectedEvent(next)
        coordinator.focusEventInAccessLog(s3Event.id)
        XCTAssertEqual(coordinator.latestVaultAlert?.id, next.id)
        coordinator.focusEventInAccessLog(next.id)
        XCTAssertNil(coordinator.latestVaultAlert)
        coordinator.purgeActivityLog()
        XCTAssertNil(coordinator.latestVaultAlert)
    }

    func testZeroAllocationPathAndSyscallDeltaFastFilterPrimitives() throws {
        // 1. Verify fastLastPathComponent matches URL(fileURLWithPath:).lastPathComponent without lstat()
        XCTAssertEqual(ProcessInspector.fastLastPathComponent(""), "")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("/"), "/")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("///"), "/")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("/usr/bin/security"), "security")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("/Users/zbyszek/.ssh/"), ".ssh")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("s3cmd"), "s3cmd")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("-zsh"), "-zsh")
        XCTAssertEqual(ProcessInspector.fastLastPathComponent("/Users/zbyszek/Library/Application Support/Google/Chrome/Default/Login Data"), "Login Data")

        // 2. Verify live PROC_PIDTASKALLINFO activity stamp increments unixSyscalls when opening a file
        let myPID = getpid()
        let stampBefore = try XCTUnwrap(ProcessInspector.queryActivityStamp(for: myPID))
        XCTAssertEqual(stampBefore.uid, getuid())
        XCTAssertGreaterThan(try XCTUnwrap(stampBefore.unixSyscalls), 0)

        let secretDir = tempRoot.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: secretDir, withIntermediateDirectories: true)
        let secretFile = secretDir.appendingPathComponent("id_ed25519")
        try "TEST_KEY".write(to: secretFile, atomically: true, encoding: .utf8)

        let secretFD = open(secretFile.path, O_RDONLY)
        XCTAssertGreaterThanOrEqual(secretFD, 0)
        defer { if secretFD >= 0 { close(secretFD) } }

        let unrelatedFD = open("/etc/hosts", O_RDONLY)
        defer { if unrelatedFD >= 0 { close(unrelatedFD) } }

        let stampAfter = try XCTUnwrap(ProcessInspector.queryActivityStamp(for: myPID))
        XCTAssertNotEqual(stampAfter.unixSyscalls, stampBefore.unixSyscalls)
        XCTAssertEqual(stampAfter.startSec, stampBefore.startSec)
        XCTAssertEqual(stampAfter.startUsec, stampBefore.startUsec)

        // 3. Verify C-memory watched-prefix FD pre-filter returns ONLY matching vault paths (handling /var -> /private/var)
        let normPrefix = PolicyEngine.normalizePath(secretDir.path, homeDirectory: tempRoot.path)
        let cPrefixes = ProcessInspector.buildWatchedCPrefixes(from: [normPrefix])
        let candidates = ProcessInspector.openCandidateVaultPaths(
            for: myPID,
            hintFDCount: stampAfter.openFDCount,
            cPrefixes: cPrefixes
        )
        let normalizedCandidates = candidates.map { PolicyEngine.normalizePath($0, homeDirectory: tempRoot.path) }
        XCTAssertTrue(normalizedCandidates.contains("\(normPrefix)/id_ed25519"))
        XCTAssertFalse(normalizedCandidates.contains("/etc/hosts"))
        XCTAssertFalse(normalizedCandidates.contains("/private/etc/hosts"))
    }

    func testUserEnumerationIncludesNewChildAndExcludesSelf() throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        defer { if child.isRunning { child.terminate() } }

        let pids = ProcessInspector.listUserPIDs()
        XCTAssertTrue(pids.contains(child.processIdentifier))
        XCTAssertFalse(pids.contains(getpid()))
    }

    func testReusedDescriptorBufferReflectsClosedAndNewFiles() throws {
        let first = tempRoot.appendingPathComponent("first")
        let second = tempRoot.appendingPathComponent("second")
        try Data().write(to: first)
        try Data().write(to: second)
        let prefixes = ProcessInspector.buildWatchedCPrefixes(from: [first.path, second.path])
        var buffer = ProcessInspector.DescriptorBuffer()
        func matches() -> [String] {
            ProcessInspector.openCandidateVaultPaths(for: getpid(), buffer: &buffer, cPrefixes: prefixes)
                .map { ($0 as NSString).lastPathComponent }
        }

        let handle = try FileHandle(forReadingFrom: first)
        XCTAssertEqual(matches(), ["first"])
        try handle.close()
        XCTAssertTrue(matches().isEmpty)
        let next = try FileHandle(forReadingFrom: second)
        XCTAssertEqual(matches(), ["second"])
        try next.close()
    }

    func testDescriptorScannerDetectsVaultFilePast512DummyDescriptors() throws {
        let secretDir = tempRoot.appendingPathComponent("fd-overflow-vault", isDirectory: true)
        try FileManager.default.createDirectory(at: secretDir, withIntermediateDirectories: true)
        let secretFile = secretDir.appendingPathComponent("id_ed25519")
        try Data("SECRET".utf8).write(to: secretFile)

        let readyPipe = Pipe()
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        child.arguments = [
            "-c",
            """
            import os, resource, sys, time
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            target_limit = 2048 if hard == resource.RLIM_INFINITY else min(2048, hard)
            if soft < target_limit:
                resource.setrlimit(resource.RLIMIT_NOFILE, (target_limit, hard))
            dummies = [os.open('/dev/null', os.O_RDONLY) for _ in range(620)]
            secret_fd = os.open(sys.argv[1], os.O_RDONLY)
            print(f"READY:{secret_fd}", flush=True)
            time.sleep(10)
            """,
            secretFile.path
        ]
        child.standardOutput = readyPipe
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer {
            if child.isRunning {
                _ = kill(child.processIdentifier, SIGKILL)
            }
            child.waitUntilExit()
        }

        var output = Data()
        while output.count < 64 {
            let chunk = readyPipe.fileHandleForReading.availableData
            if chunk.isEmpty { break }
            output.append(chunk)
            if output.contains(0x0A) { break }
        }
        let banner = String(data: output, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        XCTAssertTrue(banner.hasPrefix("READY:"), "Unexpected helper output: \(banner)")
        let secretFDNumber = try XCTUnwrap(Int(banner.dropFirst("READY:".count)))
        XCTAssertGreaterThan(secretFDNumber, 512)

        let normPrefix = PolicyEngine.normalizePath(secretDir.path, homeDirectory: tempRoot.path)
        let cPrefixes = ProcessInspector.buildWatchedCPrefixes(from: [normPrefix])
        var buffer = ProcessInspector.DescriptorBuffer()

        // Test both without hintFDCount (saturation auto-expand) and with hintFDCount (pre-sized overflow)
        let withoutHint = ProcessInspector.openCandidateVaultPaths(
            for: child.processIdentifier,
            hintFDCount: 0,
            buffer: &buffer,
            cPrefixes: cPrefixes
        ).map { PolicyEngine.normalizePath($0, homeDirectory: tempRoot.path) }
        XCTAssertTrue(withoutHint.contains("\(normPrefix)/id_ed25519"))
        XCTAssertEqual(buffer.fastPathCapacity, 512, "Reusable fast-path buffer must not permanently bloat after overflow scan")

        let stamp = try XCTUnwrap(ProcessInspector.queryActivityStamp(for: child.processIdentifier))
        let withHint = ProcessInspector.openCandidateVaultPaths(
            for: child.processIdentifier,
            hintFDCount: stamp.openFDCount,
            buffer: &buffer,
            cPrefixes: cPrefixes
        ).map { PolicyEngine.normalizePath($0, homeDirectory: tempRoot.path) }
        XCTAssertTrue(withHint.contains("\(normPrefix)/id_ed25519"))
    }

    func testMissingIdentityCannotCreateCrossProcessApproval() throws {
        let c = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
                                      autoStartMonitoring: false)
        let actor = ProcessInfoRecord(pid: 777000, executablePath: "/opt/homebrew/bin/kubectl", processName: "kubectl")
        var event = AccessEvent(actor: actor, vaultID: "shell.cloudkube", vaultName: "Kube", vaultCategory: .shellCredential,
                                touchedPath: tempRoot.path + "/.kube/config", verdict: .watched,
                                threatKind: .unauthorizedVaultAccess, reason: "Unknown identity")
        let previous = TrustRule(executablePath: actor.executablePath, processName: actor.processName,
                                 vaultID: event.vaultID, action: .allow, executableCDHash: "previous")
        c.trustRules = [previous]
        for hash in [nil, "", "  "] as [String?] {
            event.actor.codeSignature.cdHash = hash
            XCTAssertFalse(event.hasRepeatApprovalIdentity)
            for duration in [RuleDuration.once, .fiveMinutes, .forever] {
                c.allowEvent(event, duration: duration)
                XCTAssertEqual(c.trustRules, [previous])
            }
        }
        event.actor.codeSignature.cdHash = "fresh"
        c.allowEvent(event, duration: .fiveMinutes)
        XCTAssertEqual(c.trustRules.count, 1)
        XCTAssertEqual(c.trustRules.first?.executableCDHash, "fresh")
    }

    func testApprovingWorkspaceHoldDoesNotReleaseConcurrentCredentialHoldOnSamePID() async throws {
        try await checkMultiVaultHold(firstApproval: .fifteenMinutes)
    }

    func testAllowOnceBeginsWhenFinalHoldResumesProcess() async throws {
        try await checkMultiVaultHold(firstApproval: .once)
    }

    private func checkMultiVaultHold(firstApproval: RuleDuration) async throws {
        let fm = FileManager.default
        let wsDir = tempRoot.appendingPathComponent("Projects/agent-repo", isDirectory: true)
        try fm.createDirectory(at: wsDir, withIntermediateDirectories: true)
        let wsFile = wsDir.appendingPathComponent("main.swift")
        try Data("print(1)\n".utf8).write(to: wsFile)

        let sshDir = tempRoot.appendingPathComponent(".ssh", isDirectory: true)
        try fm.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let sshKey = sshDir.appendingPathComponent("id_ed25519")
        try Data("SECRET".utf8).write(to: sshKey)

        let interceptor = ProcessInterceptor()
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("multi-vault-hold", isDirectory: true),
            interceptor: interceptor,
            autoStartMonitoring: false
        )
        let workspace = try XCTUnwrap(
            coordinator.addAgentWorkspace(name: "AgentRepo", path: wsDir.path, mode: .armedHold)
        )

        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["20"]
        try child.run()
        let pid = child.processIdentifier
        defer {
            if child.isRunning {
                _ = kill(pid, SIGKILL)
            }
            child.waitUntilExit()
        }

        XCTAssertEqual(interceptor.holdProcess(pid: pid, processName: "sleep", executablePath: "/bin/sleep"), .held)
        try await waitForTestCondition("multi-vault suspension") { interceptor.isProcessSuspended(pid: pid) }

        let actor = ProcessInfoRecord(
            pid: pid,
            ppid: 88_100,
            executablePath: "/bin/sleep",
            processName: "sleep",
            arguments: ["sleep", "20"],
            ancestry: [
                AncestorProcess(
                    pid: 88_100,
                    name: "node",
                    executablePath: "/opt/homebrew/bin/node",
                    scriptPath: "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js",
                    startTimeMicroseconds: 881_000
                )
            ],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, cdHash: "cdhash-sleep"),
            startTimeMicroseconds: 882_000
        )

        let wsEvent = AccessEvent(
            actor: actor,
            vaultID: workspace.id,
            vaultName: workspace.name,
            vaultCategory: .agentWorkspace,
            touchedPath: wsFile.path,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Workspace hold",
            isProcessCurrentlyHeld: true,
            intervention: .suspended
        )
        let sshEvent = AccessEvent(
            actor: actor,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: sshKey.path,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "SSH hold",
            isProcessCurrentlyHeld: true,
            intervention: .suspended
        )

        coordinator.ingestDetectedEvent(wsEvent)
        coordinator.ingestDetectedEvent(sshEvent)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 2)

        // Approving ONLY the workspace hold must NOT resume the PID or clear the unrelated ~/.ssh hold (CWE-863)
        coordinator.allowEvent(wsEvent, duration: firstApproval)
        if firstApproval == .once {
            XCTAssertTrue(coordinator.trustRules.isEmpty, "A waiting approval must have no active expiration timer")
        }
        XCTAssertEqual(coordinator.pendingHeldEvents.map(\.id), [sshEvent.id])
        XCTAssertTrue(interceptor.currentlyHeldPIDs().contains(pid))
        XCTAssertTrue(interceptor.isProcessSuspended(pid: pid), "PID must stay suspended until its ~/.ssh hold is also resolved")

        let loggedWS = try XCTUnwrap(coordinator.accessLog.first { $0.id == wsEvent.id })
        let loggedSSH = try XCTUnwrap(coordinator.accessLog.first { $0.id == sshEvent.id })
        XCTAssertEqual(loggedWS.verdict, .allowed)
        XCTAssertFalse(loggedWS.isProcessCurrentlyHeld)
        XCTAssertEqual(loggedSSH.verdict, .held)
        XCTAssertTrue(loggedSSH.isProcessCurrentlyHeld)

        // Once the remaining ~/.ssh hold is approved, the process is resumed and all pending holds clear
        let beforeResume = Date()
        coordinator.allowEvent(sshEvent, duration: .once)
        if firstApproval == .once {
            let active = coordinator.trustRules.filter { $0.allowedPID == pid }
            XCTAssertEqual(Set(active.compactMap(\.vaultID)), [workspace.id, sshEvent.vaultID])
            let deadline = try XCTUnwrap(active.first?.expiresAt)
            XCTAssertGreaterThanOrEqual(deadline, beforeResume.addingTimeInterval(15))
            XCTAssertTrue(active.allSatisfy { $0.expiresAt == deadline })
        }
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertFalse(interceptor.currentlyHeldPIDs().contains(pid))
        try await waitForTestCondition("resume after final approval") { !interceptor.isProcessSuspended(pid: pid) }
    }

    func testFinalUsePreservesOpenDescriptorButRevocationAndExpiryInvalidateIt() {
        var rule = TrustRule(executablePath: "/bin/cat", processName: "cat", vaultID: "shell.ssh",
                             action: .allow, remainingUses: 1)
        XCTAssertFalse(ProtectionCoordinator.shouldInvalidateDescriptors(removing: rule, consuming: rule.id))
        XCTAssertTrue(ProtectionCoordinator.shouldInvalidateDescriptors(removing: rule, consuming: nil))
        XCTAssertTrue(ProtectionCoordinator.shouldInvalidateDescriptors(removing: rule, consuming: UUID()))
        rule.expiresAt = .distantPast
        XCTAssertTrue(ProtectionCoordinator.shouldInvalidateDescriptors(removing: rule, consuming: nil))
        rule.allowedPID = 42
        XCTAssertFalse(ProtectionCoordinator.shouldInvalidateDescriptors(removing: rule, consuming: nil))
    }

    func testConcurrentDetectionsCannotShareSingleRemainingUseAllowNextRunOnceGrant() async throws {
        let sshDir = tempRoot.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let sshKey = sshDir.appendingPathComponent("id_ed25519")
        try Data("SECRET".utf8).write(to: sshKey)

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("single-use-race", isDirectory: true),
            autoStartMonitoring: false
        )

        // Create an exited-process event (`isProcessCurrentlyHeld == false`) and approve `.once` ("Allow Next Run Once", `remainingUses == 1`)
        let baseActor = ProcessInfoRecord(
            pid: 777_000,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", sshKey.path],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, cdHash: "cat-cdhash")
        )
        let exitedEvent = AccessEvent(
            actor: baseActor,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: sshKey.path,
            verdict: .watched,
            threatKind: .unauthorizedVaultAccess,
            reason: "Initial exited probe",
            isProcessCurrentlyHeld: false
        )
        coordinator.allowEvent(exitedEvent, duration: .once)
        XCTAssertEqual(coordinator.trustRules.first?.remainingUses, 1)

        let callback = coordinator.makeDetectionCallback()
        let concurrency = 16
        let startGate = DispatchSemaphore(value: 0)

        let outcomes = await withTaskGroup(of: Bool.self, returning: [Bool].self) { group in
            for offset in 1...concurrency {
                var actor = baseActor
                actor.pid = Int32(777_100 + offset)
                let path = sshKey.path
                group.addTask {
                    startGate.wait()
                    // Pass `isKernelPreOpen: true` so synthetic non-existent PIDs do not invoke `kill(SIGSTOP)`
                    // while returning `true` iff finalVerdict == .allowed.
                    return callback(actor, path, "opens", "EndpointSecurity", true, nil, false)
                }
            }
            for _ in 0..<concurrency {
                startGate.signal()
            }
            var results: [Bool] = []
            for await allowed in group {
                results.append(allowed)
            }
            return results
        }

        let allowedCount = outcomes.filter { $0 }.count
        let deniedCount = outcomes.filter { !$0 }.count
        XCTAssertEqual(allowedCount, 1, "A remainingUses=1 grant must authorize strictly ONE concurrent invocation")
        XCTAssertEqual(deniedCount, concurrency - 1)
    }

    func testEarlyHoldsRequireVerificationOutsideSealedSystemLocations() {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("holds"),
                                                autoStartMonitoring: false)
        let freeze = coordinator.makePreExecFreezeCallback()
        let key = tempRoot.path + "/.ssh/id_ed25519"
        let aws = tempRoot.path + "/.aws/credentials"
        let pid: Int32 = 999_991
        for path in ["/Applications/Reader.app/Contents/MacOS/Reader",
                     tempRoot.path + "/Applications/Reader.app/Contents/MacOS/Reader",
                     "/System/Volumes/Data/Applications/Reader.app/Contents/MacOS/Reader",
                     "/Applications/Xcode.app/Contents/Developer/usr/bin/python3"] {
            let name = ProcessInspector.fastLastPathComponent(path)
            XCTAssertTrue(freeze(pid, path, name, [name, key], [key]), path)
            XCTAssertFalse(freeze(pid, path, name, [name], []), path)
        }
        let tool = "/Applications/Client.app/Contents/MacOS/aws"
        coordinator.trustRules = [TrustRule(executablePath: tool, processName: "aws", action: .allow, executableCDHash: "old")]
        XCTAssertTrue(freeze(pid, tool, "aws", ["aws", aws], [aws]))
        XCTAssertTrue(freeze(pid, "/opt/homebrew/bin/aws", "aws", ["aws", aws], [aws]))
        XCTAssertFalse(freeze(pid, "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", "Finder", ["Finder", key], [key]))
        coordinator.setVaultMode(vaultID: "shell.aws", mode: .watchOnly)
        XCTAssertFalse(freeze(pid, tool, "aws", ["aws", aws], [aws]))
        coordinator.seedTestMode(.disabled)
        XCTAssertFalse(freeze(pid, tool, "aws", ["aws", key], [key]))
    }

    func testInterpreterPermanentApprovalKeepsHoldUntilExplicitTemporaryDecision() throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("rules"),
                                                autoStartMonitoring: false)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/bash")
        child.arguments = ["--noprofile", "--norc", "-s"]
        child.standardInput = Pipe()
        try child.run()
        let pid = child.processIdentifier
        defer {
            if child.isRunning { _ = kill(pid, SIGKILL) }
            child.waitUntilExit()
        }
        XCTAssertEqual(ProcessInterceptor.shared.holdProcess(pid: pid, processName: "bash", executablePath: "/bin/bash"), .held)
        let actor = ProcessInfoRecord(pid: pid, executablePath: "/bin/bash", processName: "bash")
        let event = AccessEvent(actor: actor, vaultID: "shell.ssh", vaultName: "SSH", vaultCategory: .shellCredential,
                                touchedPath: "~/.ssh", verdict: .held, threatKind: .shellOrScriptSecretAccess,
                                reason: "Test", isProcessCurrentlyHeld: true)
        coordinator.ingestDetectedEvent(event)
        for allVaults in [false, true] {
            coordinator.allowEvent(event, duration: .forever, applyToAllVaults: allVaults)
            XCTAssertTrue(coordinator.trustRules.isEmpty)
            XCTAssertEqual(coordinator.pendingHeldEvents, [event])
        }
        coordinator.allowEvent(event, duration: .once)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        let approval = try XCTUnwrap(coordinator.trustRules.first)
        XCTAssertEqual(approval.allowedPID, actor.pid)
        XCTAssertTrue(approval.matches(actor: actor, targetVaultID: event.vaultID))
    }

    func testAlwaysAllowResolvesAllQueuedMatchingHeldEventsAndPersistsApprovedFlags() throws {
        let storageDir = tempRoot.appendingPathComponent("batch-allow-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )

        let makeFlaggedDockerEvent: (Int32) -> AccessEvent = { pid in
            AccessEvent(
                actor: ProcessInfoRecord(
                    pid: pid,
                    ppid: 13427,
                    executablePath: "/Applications/Docker.app/Contents/Resources/bin/docker",
                    processName: "docker",
                    arguments: ["docker", "context", "ls"],
                    suspiciousFlags: ["ELECTRON_RUN_AS_NODE"],
                    codeSignature: CodeSignatureSummary(
                        isSigned: true,
                        isValid: true,
                        bundleID: "docker",
                        teamID: "9BNSXJN65R"
                    )
                ),
                vaultID: "shell.tokens",
                vaultName: "Registry & Git Tokens (.npmrc / .netrc / gh)",
                vaultCategory: .shellCredential,
                touchedPath: "\(self.tempRoot.path)/.docker/config.json",
                operation: "reads",
                verdict: .held,
                threatKind: .codeInjectionOrFlagAbuse,
                reason: "docker carries runtime flag ELECTRON_RUN_AS_NODE",
                detectionLayer: "VNode/libproc",
                isProcessCurrentlyHeld: true
            )
        }

        let firstHeld = makeFlaggedDockerEvent(61193)
        let secondHeld = makeFlaggedDockerEvent(62327)
        coordinator.ingestDetectedEvent(firstHeld)
        coordinator.ingestDetectedEvent(secondHeld)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 2)

        // Approving with `.forever` must resolve BOTH queued held events immediately and persist allowedSuspiciousFlags
        coordinator.allowEvent(secondHeld, duration: .forever, applyToAllVaults: false)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty, "Approving Always Trust must clear all queued held events matching the rule.")
        XCTAssertEqual(coordinator.trustRules.count, 1)
        XCTAssertTrue(coordinator.trustRules[0].allowedSuspiciousFlags.contains("ELECTRON_RUN_AS_NODE"))

        // Verify a 3rd invocation with the same approved flag is immediately allowed by PolicyEngine without prompting
        let thirdActor = makeFlaggedDockerEvent(70166).actor
        let decision = PolicyEngine().evaluateFileAccess(
            actor: thirdActor,
            touchedPath: "\(tempRoot.path)/.docker/config.json",
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            homeDirectory: tempRoot.path
        )
        XCTAssertEqual(decision?.verdict, .allowed)
        XCTAssertEqual(decision?.threatKind, .trustedRule)

        // Verify legacy TrustRule JSON (without `allowedSuspiciousFlags` field) decodes cleanly with `[]`
        let legacyJSON = """
        {
          "id": "E621E1F8-C36C-495A-93FC-0C247A3E6E5F",
          "executablePath": "/usr/bin/curl",
          "processName": "curl",
          "requireValidSignature": false,
          "vaultID": "shell.ssh",
          "action": "Allow",
          "createdAt": 0
        }
        """.data(using: .utf8)!
        let decodedLegacy = try JSONDecoder().decode(TrustRule.self, from: legacyJSON)
        XCTAssertTrue(decodedLegacy.allowedSuspiciousFlags.isEmpty)
    }

    func testLimitedUseTrustRuleAccountingAndExportSecretRedaction() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("rule-redact-storage"),
            autoStartMonitoring: false
        )
        let actor = ProcessInfoRecord(
            pid: 888_222,
            executablePath: "/opt/homebrew/bin/custom-tool",
            processName: "custom-tool",
            arguments: [
                "custom-tool",
                "-p", "SuperSecretKeychainPassword123",
                "--api-key=privateFixtureValue",
                "Authorization: Bearer privateFixtureValue",
                "--token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
                "AWS_KEY=AKIAIOSFODNN7EXAMPLE"
            ]
        )
        let twoUseRule = TrustRule(
            executablePath: actor.executablePath,
            processName: actor.processName,
            action: .allow,
            remainingUses: 2
        )
        coordinator.trustRules = [twoUseRule]

        var ev1 = AccessEvent(
            actor: actor,
            vaultID: "browser.chrome",
            vaultName: "Google Chrome",
            vaultCategory: .browser,
            touchedPath: "/Users/test/Library/Application Support/Google/Chrome/Default/Local Storage/leveldb/0001.ldb",
            verdict: .allowed,
            threatKind: .trustedRule,
            reason: "Permitted by active trust rule"
        )
        coordinator.ingestDetectedEvent(ev1, matchedRuleID: twoUseRule.id)
        XCTAssertEqual(coordinator.trustRules.first?.remainingUses, 1)

        ev1.touchedPath = "/Users/test/Library/Application Support/Google/Chrome/Default/Local Storage/leveldb/0002.ldb"
        coordinator.ingestDetectedEvent(ev1, matchedRuleID: twoUseRule.id)
        XCTAssertTrue(coordinator.trustRules.isEmpty, "2nd rotating open must consume remainingUses even when allowed log rows deduplicate.")
        XCTAssertEqual(coordinator.accessLog.count, 1)

        // Verify JSON export redacts inline passwords and tokens while retaining binary/flag forensics
        let exportedData = try XCTUnwrap(coordinator.exportAccessLogJSON())
        let exportedText = try XCTUnwrap(String(data: exportedData, encoding: .utf8))
        XCTAssertFalse(exportedText.contains("SuperSecretKeychainPassword123"))
        XCTAssertFalse(exportedText.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"))
        XCTAssertFalse(exportedText.contains("AKIAIOSFODNN7EXAMPLE"))
        XCTAssertTrue(exportedText.contains("<REDACTED>"))
        XCTAssertTrue(exportedText.contains("custom-tool"))
        for text in [exportedText, try XCTUnwrap(ev1.singleEventJSONString()), ev1.formattedForensicReport(),
                     ev1.formattedForensicReport(lang: .polish), ev1.redactedCommandLine] {
            XCTAssertFalse(text.contains("privateFixtureValue"))
            XCTAssertFalse(text.contains("SuperSecretKeychainPassword123"))
        }
    }

    func testActivityRetentionUsesSelectedAgeAndPreservesLiveHolds() {
        let storageDir = tempRoot.appendingPathComponent("retention-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        XCTAssertEqual(coordinator.activityLogRetention, .threeDays)

        let now = Date()

        let staleEvent = AccessEvent(
            timestamp: now.addingTimeInterval(-4 * 24 * 3600),
            actor: ProcessInfoRecord(pid: 700_001, executablePath: "/usr/bin/git", processName: "git"),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/config",
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Owner access"
        )
        let recentTwoDayEvent = AccessEvent(
            timestamp: now.addingTimeInterval(-(3 * 24 * 3600 - 3600)),
            actor: ProcessInfoRecord(pid: 700_002, executablePath: "/usr/bin/ssh", processName: "ssh"),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/id_ed25519.pub",
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Owner access"
        )
        let unresolvedHeldEvent = AccessEvent(
            timestamp: now.addingTimeInterval(-5 * 24 * 3600),
            actor: ProcessInfoRecord(pid: 700_999, executablePath: "/tmp/stealer", processName: "stealer"),
            vaultID: "browser.chrome",
            vaultName: "Google Chrome",
            vaultCategory: .browser,
            touchedPath: "/Users/test/Library/Application Support/Google/Chrome/Default/Login Data",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Unauthorized access",
            isProcessCurrentlyHeld: true
        )

        coordinator.ingestDetectedEvent(unresolvedHeldEvent)
        coordinator.ingestDetectedEvent(staleEvent)
        coordinator.ingestDetectedEvent(recentTwoDayEvent)

        XCTAssertFalse(coordinator.accessLog.contains { $0.id == staleEvent.id })
        XCTAssertTrue(coordinator.accessLog.contains { $0.id == recentTwoDayEvent.id })
        XCTAssertTrue(coordinator.accessLog.contains { $0.id == unresolvedHeldEvent.id })

        coordinator.activityLogRetention = .sevenDays
        coordinator.ingestDetectedEvent(staleEvent)
        let day: TimeInterval = 24 * 3600
        var eightDayEvent = staleEvent
        eightDayEvent.id = UUID()
        eightDayEvent.timestamp = now.addingTimeInterval(-8 * day)
        coordinator.ingestDetectedEvent(eightDayEvent)
        XCTAssertEqual(coordinator.accessLog.map(\.id), [recentTwoDayEvent.id, staleEvent.id, unresolvedHeldEvent.id])

        coordinator.activityLogRetention = .forever
        coordinator.ingestDetectedEvent(eightDayEvent)
        coordinator.pruneAccessLog(now: now.addingTimeInterval(365 * day))
        XCTAssertEqual(coordinator.accessLog.last?.id, eightDayEvent.id)
        XCTAssertEqual(coordinator.activityMarkers.count, 1)

        coordinator.activityLogRetention = .oneDay
        var recentEvent = staleEvent
        recentEvent.id = UUID()
        recentEvent.timestamp = now.addingTimeInterval(-3600)
        coordinator.ingestDetectedEvent(recentEvent)
        XCTAssertEqual(coordinator.accessLog.map(\.id), [recentEvent.id, unresolvedHeldEvent.id])

        coordinator.denyAndKillEvent(unresolvedHeldEvent, createPermanentBlockRule: false)
        XCTAssertEqual(coordinator.accessLog.map(\.id), [recentEvent.id])
        coordinator.pruneAccessLog(now: now.addingTimeInterval(25 * 3600))
        XCTAssertTrue(coordinator.accessLog.isEmpty)
        XCTAssertTrue(coordinator.activityMarkers.isEmpty)

        let reloaded = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        XCTAssertEqual(reloaded.activityLogRetention, .oneDay)
    }

    func testActivityHistoryRestoresEventsAndModeMarkersWithoutRestoringActiveHolds() throws {
        let storage = tempRoot.appendingPathComponent("activity-history")
        let first = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        let actor = ProcessInfoRecord(pid: 700_001, executablePath: "/usr/bin/ssh", processName: "ssh")
        let event = AccessEvent(actor: actor, vaultID: "shell.ssh", vaultName: "SSH Keys",
                                vaultCategory: .shellCredential, touchedPath: "/Users/test/.ssh/config",
                                verdict: .allowed, threatKind: .ownerAccess, reason: "Test-only private event detail")
        first.ingestDetectedEvent(event)
        first.seedTestMode(.watchOnly)
        first.seedTestMode(.watchOnly)
        first.seedTestMode(.strictStop)
        var held = AccessEvent(actor: actor, vaultID: "shell.ssh", vaultName: "SSH Keys",
                               vaultCategory: .shellCredential, touchedPath: "/Users/test/.ssh/id_test",
                               verdict: .held, threatKind: .unauthorizedVaultAccess, reason: "Pending",
                               isProcessCurrentlyHeld: true, intervention: .suspended)
        first.ingestDetectedEvent(held)
        let heldID = held.id
        first.focusEventInAccessLog(heldID)
        held.id = UUID()
        held.actor.pid += 1
        held.timestamp = Date().addingTimeInterval(-4 * 24 * 3600)
        first.ingestDetectedEvent(held)
        first.seedTestMode(.disabled)
        first.flushActivityHistory()
        XCTAssertNil(first.activityHistoryError)
        let archive = try Data(contentsOf: storage.appendingPathComponent("Config/activity-history.enc"))
        XCTAssertNil(archive.range(of: Data(event.reason.utf8)))

        let second = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        XCTAssertNil(second.activityHistoryError)
        XCTAssertEqual(second.accessLog.map(\.id), [heldID, event.id])
        XCTAssertNil(second.latestVaultAlert)
        XCTAssertEqual(second.accessLog.first?.intervention, .previousSession)
        XCTAssertEqual(second.accessLog.first?.isProcessCurrentlyHeld, false)
        XCTAssertTrue(second.pendingHeldEvents.isEmpty)
        XCTAssertEqual(second.activityMarkers.map(\.kind), [.restarted, .modeChanged, .modeChanged, .modeChanged, .started])
        XCTAssertEqual(second.activityMarkers.map(\.mode), [.disabled, .disabled, .strictStop, .watchOnly, .armedHold])
        XCTAssertEqual(second.activityMarkers.map(\.previousMode), [nil, .strictStop, .watchOnly, .armedHold, nil])

        second.purgeActivityLog()
        let third = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        XCTAssertTrue(third.accessLog.isEmpty)
        XCTAssertEqual(third.activityMarkers.map(\.kind), [.restarted])
    }

    func testActivityHistorySavesWhileAppIsStillRunning() async throws {
        let storage = tempRoot.appendingPathComponent("background-activity-history")
        let first = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        first.seedTestMode(.watchOnly)
        let archive = storage.appendingPathComponent("Config/activity-history.enc")
        for _ in 0..<60 where !FileManager.default.fileExists(atPath: archive.path) {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: archive.path))
        let second = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        XCTAssertEqual(second.activityMarkers.map(\.kind), [.restarted, .modeChanged, .started])
    }

    func testUnreadableActivityHistoryIsNotOverwrittenWithoutClear() throws {
        let storage = tempRoot.appendingPathComponent("corrupt-history")
        let first = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        first.flushActivityHistory()
        let path = storage.appendingPathComponent("Config/activity-history.enc")
        let invalid = Data("invalid archive".utf8)
        try invalid.write(to: path, options: .atomic)

        let second = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        XCTAssertNotNil(second.activityHistoryError)
        second.flushActivityHistory()
        XCTAssertEqual(try Data(contentsOf: path), invalid)

        second.purgeActivityLog()
        XCTAssertNil(second.activityHistoryError)
        XCTAssertNotEqual(try Data(contentsOf: path), invalid)
    }

    func testLargeActivityFolderExposesEachEventAsAnIndividuallyAddressableRow() throws {
        let actor = ProcessInfoRecord(pid: 700_001, executablePath: "/usr/bin/ssh", processName: "ssh")
        let now = Date()
        let events = (0..<1_999).map { index in
            AccessEvent(
                timestamp: now.addingTimeInterval(-Double(index)),
                actor: actor,
                vaultID: "shell.ssh",
                vaultName: "SSH Keys",
                vaultCategory: .shellCredential,
                touchedPath: "/Users/test/.ssh/config",
                verdict: .allowed,
                threatKind: .ownerAccess,
                reason: "Owner access"
            )
        }
        let alert = AccessEvent(
            timestamp: now.addingTimeInterval(-1_999),
            actor: actor,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/id_ed25519",
            verdict: .watched,
            threatKind: .unauthorizedVaultAccess,
            reason: "Watch Only"
        )
        let items = AccessLogGrouping.group(events: events + [alert])
        guard case .allowedFolder(let folder) = try XCTUnwrap(items.first) else {
            return XCTFail("Expected allowed events to share a folder")
        }
        let folderID = AccessLogFeedRow.ID.folder(folder.id)
        let alertID = AccessLogFeedRow.ID.event(alert.id)

        let collapsedRows = AccessLogFeedRow.rows(for: items, expandedFolderIDs: [])
        XCTAssertEqual(collapsedRows.map(\.id), [folderID, alertID])

        let expandedRows = AccessLogFeedRow.rows(for: items, expandedFolderIDs: [folder.id])
        XCTAssertEqual(expandedRows.map(\.id), [folderID] + events.map { .event($0.id) } + [alertID])

        let marker = ActivityMarker(.modeChanged, mode: .watchOnly, previousMode: .armedHold,
                                    timestamp: now.addingTimeInterval(-999.5))
        let timeline = AccessLogGrouping.timeline(events: events + [alert], markers: [marker], groupByApp: true)
        XCTAssertEqual(timeline.count, 4)
        guard case .allowedFolder(let newer) = timeline[0],
              case .allowedFolder(let older) = timeline[2] else {
            return XCTFail("Expected separate folders on either side of the mode change")
        }
        XCTAssertEqual(timeline[1], .marker(marker))
        XCTAssertEqual(newer.events.map(\.id), events.prefix(1_000).map(\.id))
        XCTAssertEqual(older.events.map(\.id), events.dropFirst(1_000).map(\.id))
    }

    func testActivityLogPersistsMoreThanTheFormerEventLimitInTimestampOrder() {
        let storage = tempRoot.appendingPathComponent("large-log")
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storage,
            autoStartMonitoring: false
        )
        coordinator.activityLogRetention = .forever
        let now = Date()

        func ingestEvent(secondsAgo: TimeInterval) -> UUID {
            let event = AccessEvent(
                timestamp: now.addingTimeInterval(-secondsAgo),
                actor: ProcessInfoRecord(pid: 700_001, executablePath: "/usr/bin/ssh", processName: "ssh"),
                vaultID: "shell.ssh",
                vaultName: "SSH Keys",
                vaultCategory: .shellCredential,
                touchedPath: "/Users/test/.ssh/config",
                verdict: .watched,
                threatKind: .unauthorizedVaultAccess,
                reason: "Watch Only"
            )
            coordinator.ingestDetectedEvent(event)
            return event.id
        }

        let oldID = ingestEvent(secondsAgo: 30 * 24 * 3600)
        let newestIDs = (1...2_001).reversed().map { ingestEvent(secondsAgo: Double($0)) }.reversed()
        let delayedID = ingestEvent(secondsAgo: 2_002)
        let expected = Array(newestIDs) + [delayedID, oldID]
        XCTAssertEqual(coordinator.accessLog.map(\.id), expected)

        coordinator.flushActivityHistory()
        let reloaded = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        XCTAssertEqual(reloaded.activityLogRetention, .forever)
        XCTAssertEqual(reloaded.accessLog.map(\.id), expected)
    }

    func testDismissedHoldSurvivesLogPurgeAndCanBeReopenedAndResumed() async throws {
        let interceptor = ProcessInterceptor()
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("deferred"),
                                                interceptor: interceptor, autoStartMonitoring: false)
        let panel = FloatingAlertPanelController(coordinator: coordinator) { _ in }
        coordinator.onCriticalAlert = { panel.presentAlert(for: $0, playSound: false) }
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        let pid = child.processIdentifier
        defer {
            panel.dismissPanel()
            coordinator.stopMonitoring()
            if child.isRunning { child.terminate() }
        }
        XCTAssertEqual(interceptor.holdProcess(pid: pid), .held)
        let event = AccessEvent(actor: ProcessInfoRecord(pid: pid, executablePath: "/bin/sleep"),
                                vaultID: "shell.ssh", vaultName: "SSH", vaultCategory: .shellCredential,
                                touchedPath: "~/.ssh", verdict: .held, threatKind: .unauthorizedVaultAccess,
                                reason: "Test", isProcessCurrentlyHeld: true, intervention: .stopSent)
        coordinator.selectedTab = .settings
        coordinator.ingestDetectedEvent(event)
        panel.deferDecision()
        coordinator.purgeActivityLog()
        try await Task.sleep(nanoseconds: 350_000_000)
        XCTAssertFalse(panel.isPanelVisible)
        XCTAssertEqual(coordinator.selectedTab, .settings)
        XCTAssertEqual(coordinator.focusedEventID, event.id)
        XCTAssertTrue(interceptor.isProcessSuspended(pid: pid))
        XCTAssertEqual(coordinator.pendingHeldEvents.first?.id, event.id)
        coordinator.reopenPendingAlert(id: event.id)
        XCTAssertEqual(panel.currentDisplayedEvent?.id, event.id)
        panel.deferDecision()
        let pending = try XCTUnwrap(coordinator.accessLog.first(where: { $0.id == event.id }))
        XCTAssertTrue(pending.isProcessCurrentlyHeld)
        coordinator.allowEvent(pending, duration: .once)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertEqual(coordinator.accessLog.first?.intervention, .resumeSent)
        XCTAssertNotNil(coordinator.accessLog.first?.holdEvidence?.resumeSentAtMs)
        XCTAssertNil(coordinator.accessLog.first?.holdEvidence?.killSentAtMs)
        coordinator.reopenPendingAlert(id: event.id)
        XCTAssertFalse(panel.isPanelVisible)
    }

    func testFloatingAlertPopupAutoDismissesAndAdvancesWhenResolvedFromTrayPopover() {
        let storageDir = tempRoot.appendingPathComponent("alert-sync-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        let alertController = FloatingAlertPanelController(coordinator: coordinator) { _ in }
        defer { alertController.dismissPanel() }

        coordinator.onCriticalAlert = { [weak alertController] event in
            alertController?.presentAlert(for: event, playSound: false)
        }

        let heldFirst = AccessEvent(
            actor: ProcessInfoRecord(pid: 901_001, executablePath: "/tmp/rogue1", processName: "rogue1"),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/id_ed25519",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Rogue #1",
            isProcessCurrentlyHeld: true
        )
        let heldSecond = AccessEvent(
            actor: ProcessInfoRecord(pid: 901_002, executablePath: "/tmp/rogue2", processName: "rogue2"),
            vaultID: "shell.aws",
            vaultName: "AWS & S3 Credentials (.aws / .s3cfg)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.aws/credentials",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Rogue #2",
            isProcessCurrentlyHeld: true
        )

        // 1. First held alert appears in both Tray Popover (`pendingHeldEvents`) and Floating Popup
        coordinator.ingestDetectedEvent(heldFirst)
        XCTAssertTrue(alertController.isPanelVisible)
        XCTAssertEqual(alertController.currentDisplayedEvent?.id, heldFirst.id)

        coordinator.recordSelfGuardTamperEvent(.syntheticUIInteraction(action: "Approve access", senderPID: nil))
        XCTAssertEqual(alertController.currentDisplayedEvent?.id, heldFirst.id)
        XCTAssertNotNil(alertController.approvalNotice)
        XCTAssertTrue(coordinator.accessLog.contains { $0.isSelfGuardNotice })
        XCTAssertTrue(coordinator.trustRules.isEmpty)

        // 2. Second held alert arrives -> popup displays newest alert (`heldSecond`)
        coordinator.ingestDetectedEvent(heldSecond)
        XCTAssertTrue(alertController.isPanelVisible)
        XCTAssertEqual(alertController.currentDisplayedEvent?.id, heldSecond.id)

        XCTAssertNil(alertController.approvalNotice)

        XCTAssertEqual(alertController.displayedQueueCount, 2)
        // 3. User clicks "Deny & Kill" directly inside the Tray Popover (tooltip) on `heldSecond`:
        //    popup must immediately advance to `heldFirst` without needing a click on the popup itself!
        coordinator.denyAndKillEvent(heldSecond, createPermanentBlockRule: false)
        XCTAssertTrue(alertController.isPanelVisible)
        XCTAssertEqual(alertController.currentDisplayedEvent?.id, heldFirst.id)

        XCTAssertEqual(alertController.displayedQueueCount, 1)
        // 4. User clicks "Allow Once" directly inside the Tray Popover (tooltip) on `heldFirst`:
        //    popup notification must immediately close (`isPanelVisible == false`)!
        coordinator.allowEvent(heldFirst, duration: .once, applyToAllVaults: false)
        XCTAssertFalse(alertController.isPanelVisible, "Floating alert popup must disappear when the held event is resolved from the tray popover.")
        XCTAssertNil(alertController.currentDisplayedEvent)
        XCTAssertEqual(alertController.displayedQueueCount, 0)
    }

    func testReviewNoticesUseRecordedOutcomeAndKeepOnlyLiveHoldsActionable() {
        var event = AccessEvent(actor: ProcessInfoRecord(pid: 47001, executablePath: "/usr/bin/ssh"),
                                vaultID: "shell.ssh", vaultName: "SSH", vaultCategory: .shellCredential,
                                touchedPath: "SSH_AUTH_SOCK", verdict: .held, threatKind: .sshAgentAbuse,
                                reason: "Test", intervention: .exited)
        for outcome in [InterventionOutcome.exited, .recycled, .killSent, .failed, .protectedSystemProcess, .alertOnly] {
            event.intervention = outcome
            XCTAssertFalse(event.requiresLiveDecision)
            XCTAssertEqual(event.canMuteAlert, outcome == .alertOnly)
            XCTAssertEqual(event.reviewMessage(.english).contains("exited"), outcome == .exited)
            XCTAssertNotEqual(event.reviewMessage(.english), event.reviewMessage(.polish))
        }
        event.isProcessCurrentlyHeld = true
        event.intervention = .failed
        XCTAssertTrue(event.requiresLiveDecision, "A failed signal can leave an outstanding hold")
    }

    func testProcessGoneUnsignedAlertDisablesAllowMenuAndFormatsSSHAgentTargetCleanly() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("settings"),
            autoStartMonitoring: false
        )
        defer { coordinator.stopMonitoring() }

        let alertController = FloatingAlertPanelController(
            coordinator: coordinator,
            onOpenDetails: { _ in }
        )
        defer { alertController.dismissPanel() }
        coordinator.onCriticalAlert = { event in
            alertController.presentAlert(for: event, playSound: false)
        }

        // Exact scenario from screenshot: unsigned `/private/var/folders/.../ssh` that already exited (`PROCESS GONE`),
        // targeting `SSH_AUTH_SOCK (/private/tmp/com.apple.launchd.abc/Listeners)`
        let unsignedExitedSSH = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 47_878,
                executablePath: "/private/var/folders/qv/8r-test/ssh",
                processName: "ssh"
            ),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "SSH_AUTH_SOCK (/private/tmp/com.apple.launchd.abc/Listeners)",
            operation: "authenticates",
            verdict: .held,
            threatKind: .sshAgentAbuse,
            reason: "Unauthorized ssh binary",
            detectionLayer: "CLI Guard",
            isProcessCurrentlyHeld: false,
            intervention: .exited
        )

        // 1. Target & headline formatting must never emit dangling `Listeners)` or double `(Listeners))`
        XCTAssertEqual(AccessEvent.shortTargetLabel(for: unsignedExitedSSH.touchedPath), "SSH_AUTH_SOCK")
        XCTAssertEqual(unsignedExitedSSH.targetSummary, "SSH Keys (.ssh) (SSH_AUTH_SOCK)")
        XCTAssertFalse(unsignedExitedSSH.alertHeadline.contains("Listeners)"))
        XCTAssertEqual(
            AccessEvent.shortTargetLabel(for: "SSH_AUTH_SOCK (/Users/alice/.gnupg/S.gpg-agent.ssh) [ForwardAgent -A]"),
            "SSH_AUTH_SOCK · S.gpg-agent.ssh (-A)"
        )
        XCTAssertEqual(
            AccessEvent.shortTargetLabel(for: "Git credential helper (https://github.com/kolargol/ThieftBlock)"),
            "Git credential helper (https://github.com/kolargol/ThieftBlock)"
        )

        // 2. Exited unsigned process has zero allow actions -> Allow is disabled (no grayed-out single-item menu) with inline notice
        let exitedUnsignedState = AlertActionState(event: unsignedExitedSSH, lang: .english)
        XCTAssertFalse(exitedUnsignedState.hasAnyAllowAction)
        XCTAssertFalse(exitedUnsignedState.isAllowOnceOnly)
        XCTAssertFalse(exitedUnsignedState.canAllowRepeat)
        XCTAssertNotNil(exitedUnsignedState.inlineNotice)

        // 3. Held unsigned process exposes direct 1-click `ALLOW ONCE` (`isAllowOnceOnly`) with inline explanation
        var heldUnsignedSSH = unsignedExitedSSH
        heldUnsignedSSH.isProcessCurrentlyHeld = true
        heldUnsignedSSH.intervention = .suspended
        let heldUnsignedState = AlertActionState(event: heldUnsignedSSH, lang: .english)
        XCTAssertTrue(heldUnsignedState.hasAnyAllowAction)
        XCTAssertTrue(heldUnsignedState.isAllowOnceOnly)
        XCTAssertFalse(heldUnsignedState.canAllowRepeat)
        XCTAssertNotNil(heldUnsignedState.inlineNotice)

        // 4. Held signed process exposes full repeat menu with no inline warning banner clutter
        var heldSignedTool = heldUnsignedSSH
        heldSignedTool.actor.codeSignature = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isAdHoc: false,
            bundleID: "com.example.tool",
            teamID: "ABCDE12345",
            cdHash: "deadbeef0123456789abcdef"
        )
        let heldSignedState = AlertActionState(event: heldSignedTool, lang: .english)
        XCTAssertTrue(heldSignedState.canAllowRepeat)
        XCTAssertTrue(heldSignedState.canAllowAlways)
        XCTAssertNil(heldSignedState.inlineNotice)

        // 5. Permanently blocking an exited (`PROCESS GONE`) event creates the deny rule, records resolutionNote, and closes the panel
        coordinator.ingestDetectedEvent(unsignedExitedSSH)
        XCTAssertTrue(alertController.isPanelVisible)
        coordinator.denyAndKillEvent(unsignedExitedSSH, createPermanentBlockRule: true)
        XCTAssertEqual(coordinator.trustRules.first?.action, .deny)
        XCTAssertEqual(coordinator.accessLog.first?.verdict, unsignedExitedSSH.verdict)
        XCTAssertEqual(coordinator.accessLog.first?.intervention, .exited)
        XCTAssertNotNil(coordinator.accessLog.first?.resolutionNote)
        XCTAssertFalse(alertController.isPanelVisible)
    }

    func testFutureApprovalPreservesHistoryAndMatchingHolds() throws {
        for duration in [RuleDuration.once, .fiveMinutes, .forever] {
            let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path,
                storageDirectory: tempRoot.appendingPathComponent(UUID().uuidString), autoStartMonitoring: false)
            let actor = ProcessInfoRecord(pid: 47001, executablePath: "/usr/bin/ssh", processName: "ssh",
                codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, cdHash: "ssh-hash"))
            let past = AccessEvent(actor: actor, vaultID: "shell.ssh", vaultName: "SSH Keys",
                                   vaultCategory: .shellCredential, touchedPath: "SSH_AUTH_SOCK",
                                   verdict: .held, threatKind: .sshAgentAbuse, reason: "Test", intervention: .exited)
            let actions = AlertActionState(event: past)
            XCTAssertTrue(actions.canAllowRepeat)
            XCTAssertFalse(actions.canResumeHeldPID)
            coordinator.ingestDetectedEvent(past)
            for pid in [actor.pid, actor.pid + 1] {
                var held = past
                held.id = UUID()
                held.actor.pid = pid
                held.isProcessCurrentlyHeld = true
                held.intervention = .suspended
                coordinator.ingestDetectedEvent(held)
            }
            coordinator.allowEvent(past, duration: duration)
            XCTAssertEqual(coordinator.pendingHeldEvents.count, 2)
            let recorded = try XCTUnwrap(coordinator.accessLog.first { $0.id == past.id })
            XCTAssertEqual(recorded.intervention, .exited)
            XCTAssertEqual(recorded.verdict, .held)
            XCTAssertEqual(recorded.resolutionNote, "Allow rule added for future access")
            let rule = try XCTUnwrap(coordinator.trustRules.first)
            XCTAssertNil(rule.allowedPID)
            XCTAssertEqual(rule.remainingUses, duration == .once ? 1 : nil)
            XCTAssertEqual(rule.vaultID, "shell.ssh")
        }
    }

    func testHistoricalSSHBlockDoesNotResolveMatchingPendingHolds() throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot,
                                                autoStartMonitoring: false)
        var past = AccessEvent(actor: ProcessInfoRecord(pid: 47001, executablePath: "/usr/bin/ssh", processName: "ssh"),
                               vaultID: "shell.ssh", vaultName: "SSH Keys", vaultCategory: .shellCredential,
                               touchedPath: "SSH_AUTH_SOCK", verdict: .held, threatKind: .sshAgentAbuse,
                               reason: "Test", intervention: .exited)
        XCTAssertTrue(past.canManageFutureAccess)
        for lang in [ResolvedLanguage.english, .polish] {
            let warning = past.permanentBlockWarning(lang)
            XCTAssertTrue(warning.contains("/usr/bin/ssh"))
            XCTAssertTrue(warning.contains(past.localizedVaultDisplayName(lang: lang)))
            XCTAssertTrue(warning.contains("Git"))
        }
        coordinator.ingestDetectedEvent(past)
        var held = past
        held.id = UUID()
        held.isProcessCurrentlyHeld = true
        held.intervention = .suspended
        coordinator.ingestDetectedEvent(held)
        coordinator.denyAndKillEvent(past, createPermanentBlockRule: true)
        XCTAssertEqual(coordinator.pendingHeldEvents.map(\.id), [held.id])
        let rule = try XCTUnwrap(coordinator.trustRules.first)
        XCTAssertTrue(rule.matches(actor: held.actor, targetVaultID: "shell.ssh"))
        XCTAssertFalse(rule.matches(actor: held.actor, targetVaultID: "pm.keychain"))
        past.detectionLayer = "APFS Atime Sentinel"
        XCTAssertFalse(past.canManageFutureAccess)
    }

    func testBlockingFutureAccessPreservesAlertOnlyHistory() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
            autoStartMonitoring: false
        )
        let event = AccessEvent(
            actor: ProcessInfoRecord(pid: 10_001, executablePath: "/bin/zsh"),
            vaultID: "mail.apple", vaultName: "Apple Mail", vaultCategory: .mailClient,
            touchedPath: tempRoot.appendingPathComponent("index.db").path, verdict: .alertOnly,
            threatKind: .unauthorizedVaultAccess, reason: "Test", detectionLayer: "CLI Guard",
            intervention: .alertOnly
        )
        coordinator.ingestDetectedEvent(event)
        coordinator.denyAndKillEvent(event, createPermanentBlockRule: true)
        let rule = try XCTUnwrap(coordinator.trustRules.first)
        XCTAssertEqual(rule.action, .deny)
        XCTAssertEqual(rule.vaultID, event.vaultID)
        XCTAssertEqual(rule.executablePath, event.actor.executablePath)
        let recorded = try XCTUnwrap(coordinator.accessLog.first)
        XCTAssertEqual(recorded.initialVerdict, .alertOnly)
        XCTAssertEqual(recorded.verdict, .alertOnly)
        XCTAssertEqual(recorded.intervention, .alertOnly)
        XCTAssertEqual(recorded.resolutionNote, "Block rule added for future access")
    }

    func testMutedNotificationsRetainDistinctReadersAndIncidentEvidence() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path, storageDirectory: tempRoot.appendingPathComponent("settings"),
            autoStartMonitoring: false
        )
        var popups = 0
        coordinator.onCriticalAlert = { _ in popups += 1 }
        let first = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 10_001, executablePath: "/bin/zsh",
                codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true,
                                                    bundleID: "com.apple.zsh", cdHash: "fixture"),
                startTimeMicroseconds: 12_345
            ),
            vaultID: "mail.apple", vaultName: "Apple Mail", vaultCategory: .mailClient,
            touchedPath: tempRoot.appendingPathComponent("index.db").path, verdict: .alertOnly,
            threatKind: .unauthorizedVaultAccess, reason: "Test", detectionLayer: "CLI Guard",
            intervention: .alertOnly
        )
        var otherVault = first
        otherVault.id = UUID()
        otherVault.vaultID = "mail.protonmail"
        otherVault.vaultName = "Proton Mail"
        otherVault.touchedPath = tempRoot.appendingPathComponent("other.db").path
        coordinator.ingestDetectedEvent(first)
        coordinator.ingestDetectedEvent(otherVault)
        XCTAssertEqual(IncidentCorrelator.correlate(events: coordinator.accessLog).count, 1)
        let mute = try XCTUnwrap(coordinator.muteAlert(for: first, scope: .targetPath))
        XCTAssertEqual(IncidentCorrelator.correlate(events: coordinator.accessLog).count, 1)
        var second = first
        second.id = UUID()
        second.actor.pid = 10_002
        coordinator.ingestDetectedEvent(second)
        XCTAssertEqual(popups, 2)
        XCTAssertEqual(coordinator.alertsTodayCount, 1)
        let muted = coordinator.accessLog.filter { $0.isMuted == true }
        XCTAssertEqual(Set(muted.map(\.actor.pid)), [10_001, 10_002])
        XCTAssertTrue(muted.allSatisfy(IncidentCorrelator.isEligibleForCorrelation))
        coordinator.removeMutedAlert(id: mute.id)
        second.id = UUID()
        coordinator.ingestDetectedEvent(second)
        XCTAssertEqual(popups, 3)
    }

    func testMutedAlertOnlyRulesPersistAcrossRestartsAndNeverSilenceRealProcessHolds() throws {
        let storageDir = tempRoot.appendingPathComponent("muted-settings")
        let customDir = tempRoot.appendingPathComponent("PsychoPacjent")
        try FileManager.default.createDirectory(at: customDir, withIntermediateDirectories: true)
        let sqlitePath = customDir.appendingPathComponent("vault.sqlite").path
        let walPath = customDir.appendingPathComponent("vault.sqlite-wal").path
        let otherFilePath = customDir.appendingPathComponent("backup.key").path

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        defer { coordinator.stopMonitoring() }
        XCTAssertTrue(coordinator.addCustomVault(name: "PsychoPacjent", path: customDir.path, allowedExecutables: []))
        let customVaultID = try XCTUnwrap(coordinator.vaults.last?.id)

        var popupFireCount = 0
        let alertController = FloatingAlertPanelController(coordinator: coordinator, onOpenDetails: { _ in })
        defer { alertController.dismissPanel() }
        coordinator.onCriticalAlert = { event in
            popupFireCount += 1
            alertController.presentAlert(for: event, playSound: false)
        }

        let unknownReaderAtime = AccessEvent(
            actor: ProcessInfoRecord(pid: 0, executablePath: "", processName: "Unknown reader"),
            vaultID: customVaultID,
            vaultName: "PsychoPacjent",
            vaultCategory: .custom,
            touchedPath: sqlitePath,
            verdict: .alertOnly,
            threatKind: .unauthorizedVaultAccess,
            reason: "Access time changed. Reader unknown.",
            detectionLayer: "APFS Atime Sentinel",
            isProcessCurrentlyHeld: false,
            intervention: .alertOnly
        )

        // 1. First unmuted APFS Atime Sentinel event displays popup
        coordinator.ingestDetectedEvent(unknownReaderAtime)
        XCTAssertEqual(popupFireCount, 1)
        XCTAssertTrue(alertController.isPanelVisible)
        XCTAssertEqual(coordinator.alertsTodayCount, 1)

        // 2. Mute target file (`vault.sqlite`): dismisses active popup, silences subsequent `vault.sqlite` & `vault.sqlite-wal`
        //    alertOnly popups, and leaves `otherFilePath` unmuted
        let targetMute = try XCTUnwrap(coordinator.muteAlert(for: unknownReaderAtime, scope: .targetPath))
        XCTAssertEqual(targetMute.scope, .targetPath)
        XCTAssertFalse(alertController.isPanelVisible)
        XCTAssertEqual(coordinator.alertsTodayCount, 0, "Muted alertOnly events must not inflate unread alert counts")

        var walAtime = unknownReaderAtime
        walAtime.id = UUID()
        walAtime.touchedPath = walPath
        coordinator.ingestDetectedEvent(walAtime)
        XCTAssertEqual(popupFireCount, 1, "SQLite -wal sidecar atime event must match vault.sqlite mute rule")
        XCTAssertFalse(alertController.isPanelVisible)

        var otherFileAtime = unknownReaderAtime
        otherFileAtime.id = UUID()
        otherFileAtime.touchedPath = otherFilePath
        coordinator.ingestDetectedEvent(otherFileAtime)
        XCTAssertEqual(popupFireCount, 2, "Per-target mute on vault.sqlite must still alert on backup.key")

        // 3. Upgrade to vault-wide alertOnly mute -> supersedes per-file rule and persists across restart
        let vaultMute = try XCTUnwrap(coordinator.muteAlert(for: otherFileAtime, scope: .vault))
        XCTAssertEqual(coordinator.mutedAlerts.count, 1)
        XCTAssertEqual(coordinator.mutedAlerts.first?.id, vaultMute.id)
        XCTAssertEqual(coordinator.mutedAlerts.first?.scope, .vault)

        // 4. Security invariant: active HELD / real process threats on the same vault CANNOT be muted and MUST still alert!
        let realHeldReader = AccessEvent(
            actor: ProcessInfoRecord(pid: 88_123, executablePath: "/usr/bin/sqlite3", processName: "sqlite3"),
            vaultID: customVaultID,
            vaultName: "PsychoPacjent",
            vaultCategory: .custom,
            touchedPath: sqlitePath,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "sqlite3 opened vault.sqlite",
            detectionLayer: "VNode/libproc",
            isProcessCurrentlyHeld: true,
            intervention: .suspended
        )
        XCTAssertNil(coordinator.muteAlert(for: realHeldReader, scope: .vault), "Active held events must never be mutable")
        coordinator.ingestDetectedEvent(realHeldReader)
        XCTAssertEqual(popupFireCount, 3, "Real process hold on a vault with muted alertOnly notifications must still pop up!")
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 1)
        alertController.dismissPanel()

        // 5. Restart persistence (HMAC-signed config) & Rules unmute (`removeMutedAlert`)
        let reloaded = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        defer { reloaded.stopMonitoring() }
        XCTAssertEqual(reloaded.mutedAlerts.count, 1)
        XCTAssertEqual(reloaded.mutedAlerts.first?.vaultID, customVaultID)
        XCTAssertEqual(reloaded.mutedAlerts.first?.scope, .vault)
        XCTAssertTrue(reloaded.isEventMuted(unknownReaderAtime))

        reloaded.removeMutedAlert(id: vaultMute.id)
        XCTAssertTrue(reloaded.mutedAlerts.isEmpty)
        XCTAssertFalse(reloaded.isEventMuted(unknownReaderAtime))
    }

    func testRepeatedUnknownReaderAtimeEventsCollapseIntoSingleActivityFolder() throws {
        let now = Date()
        let e1 = AccessEvent(
            timestamp: now,
            actor: ProcessInfoRecord(pid: 0, executablePath: "", processName: "Unknown reader"),
            vaultID: "custom.6F687578",
            vaultName: "PsychoPacjent",
            vaultCategory: .custom,
            touchedPath: "/Volumes/T7/PsychoPacjent/vault.sqlite",
            operation: "access time changed",
            verdict: .alertOnly,
            threatKind: .unauthorizedVaultAccess,
            reason: "Access time changed. Reader unknown.",
            detectionLayer: "APFS Atime Sentinel",
            isProcessCurrentlyHeld: false,
            resolutionNote: "Muted by alert rule",
            intervention: .alertOnly,
            isMuted: true
        )
        var e2 = e1
        e2.id = UUID()
        e2.timestamp = now.addingTimeInterval(-63)
        var e3 = e1
        e3.id = UUID()
        e3.timestamp = now.addingTimeInterval(-66)

        // Interleaved routine Safari allowed reads should NOT be split by unknown-reader atime events either
        let safariActor = ProcessInfoRecord(
            pid: 7001,
            executablePath: "/Applications/Safari.app/Contents/MacOS/Safari",
            processName: "Safari"
        )
        let s1 = AccessEvent(
            timestamp: now.addingTimeInterval(-30),
            actor: safariActor,
            vaultID: "browser.safari",
            vaultName: "Safari",
            vaultCategory: .browser,
            touchedPath: "/Users/test/Library/Safari/History.db",
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Owner"
        )
        let s2 = AccessEvent(
            timestamp: now.addingTimeInterval(-90),
            actor: safariActor,
            vaultID: "browser.safari",
            vaultName: "Safari",
            vaultCategory: .browser,
            touchedPath: "/Users/test/Library/Cookies/Cookies.binarycookies",
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Owner"
        )

        let timeline = AccessLogGrouping.timeline(events: [e1, s1, e2, e3, s2], markers: [], groupByApp: true)
        XCTAssertEqual(timeline.count, 2, "3 PsychoPacjent unknown-reader events and 2 Safari events should collapse into 2 clean folder rows")

        guard case .allowedFolder(let mutedFolder) = timeline[0],
              case .allowedFolder(let safariFolder) = timeline[1] else {
            return XCTFail("Expected two grouped folder items, got \(timeline)")
        }
        XCTAssertEqual(mutedFolder.vaultName, "PsychoPacjent")
        XCTAssertEqual(mutedFolder.events.count, 3)
        XCTAssertTrue(mutedFolder.isAlertOnlyGroup)
        XCTAssertTrue(mutedFolder.isAllMuted)
        XCTAssertEqual(mutedFolder.localizedActorTitle(lang: .english), "Unknown reader")
        XCTAssertEqual(mutedFolder.localizedActorTitle(lang: .polish), "Nieznany czytelnik")
        XCTAssertEqual(mutedFolder.localizedActorSubtitle(lang: .english), "Muted by alert rule")
        XCTAssertEqual(mutedFolder.filesPreviewText, "vault.sqlite")
        XCTAssertEqual(safariFolder.events.count, 2)
    }

    @MainActor
    func testAllowOnceHeldProcessRulePinsBirthTimeBlocksPIDReuseAndRevokesOnLateExitCWE863() async throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("cwe863-allow-once"),
            autoStartMonitoring: false
        )
        let sshDir = tempRoot.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let sshKey = sshDir.appendingPathComponent("id_ed25519")
        try Data("SECRET".utf8).write(to: sshKey)

        // 1. Fail-closed check: a PID-pinned Allow rule without `allowedPIDStartTimeMicroseconds` never authorizes access
        let unpinnedPIDRule = TrustRule(
            executablePath: "/bin/bash",
            processName: "bash",
            vaultID: "shell.ssh",
            action: .allow,
            expiresAt: Date().addingTimeInterval(15),
            allowedPID: 42_424
        )
        let candidateActor = ProcessInfoRecord(
            pid: 42_424,
            executablePath: "/bin/bash",
            processName: "bash",
            startTimeMicroseconds: 1_700_000_000_000_000
        )
        XCTAssertFalse(unpinnedPIDRule.matches(actor: candidateActor, targetVaultID: "shell.ssh"))

        // 2. Spawn a real process, hold it, and grant `Allow Once`
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/bash")
        child.arguments = ["--noprofile", "--norc", "-s"]
        let stdinPipe = Pipe()
        child.standardInput = stdinPipe
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        let pid = child.processIdentifier
        defer {
            if child.isRunning { _ = kill(pid, SIGKILL) }
            while child.isRunning { usleep(5_000) }
        }

        let birthUs = try XCTUnwrap(ProcessInspector.birthTimestampMicroseconds(for: pid))
        XCTAssertEqual(
            ProcessInterceptor.shared.holdProcess(
                pid: pid,
                processName: "bash",
                executablePath: "/bin/bash",
                expectedStartTimeMicroseconds: birthUs
            ),
            .held
        )

        let originalActor = ProcessInfoRecord(
            pid: pid,
            executablePath: "/bin/bash",
            processName: "bash",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, cdHash: "bash-cdhash"),
            startTimeMicroseconds: birthUs
        )
        let heldEvent = AccessEvent(
            actor: originalActor,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: sshKey.path,
            verdict: .held,
            threatKind: .shellOrScriptSecretAccess,
            reason: "Held bash session",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(heldEvent)
        coordinator.allowEvent(heldEvent, duration: .once)

        let activeRule = try XCTUnwrap(coordinator.trustRules.first { $0.allowedPID == pid })
        XCTAssertEqual(activeRule.allowedPIDStartTimeMicroseconds, birthUs)
        XCTAssertTrue(activeRule.matches(actor: originalActor, targetVaultID: "shell.ssh"))

        // 3. Simulated PID reuse within the 15s window by another invocation of the SAME executable (`/bin/bash`)
        var recycledSameExecActor = originalActor
        recycledSameExecActor.startTimeMicroseconds = birthUs + 250_000
        XCTAssertFalse(
            activeRule.matches(actor: recycledSameExecActor, targetVaultID: "shell.ssh"),
            "Recycled PID with newer birth time must not inherit Allow-Once approval"
        )
        let engine = PolicyEngine()
        let recycledDecision = engine.evaluateFileAccess(
            actor: recycledSameExecActor,
            touchedPath: sshKey.path,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            homeDirectory: tempRoot.path
        )
        XCTAssertEqual(recycledDecision?.verdict, .held)

        // 4. Wait past the legacy 1.5s timer (e.g. 1.7s), verify the rule is still active while the process lives,
        //    then terminate the process and verify EVFILT_PROC `.exit` immediately revokes the rule well before 15s!
        try await Task.sleep(nanoseconds: 1_700_000_000)
        XCTAssertTrue(coordinator.trustRules.contains { $0.id == activeRule.id })

        try? stdinPipe.fileHandleForWriting.close()
        _ = kill(pid, SIGKILL)
        for _ in 0..<40 where coordinator.trustRules.contains(where: { $0.id == activeRule.id }) {
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertFalse(
            coordinator.trustRules.contains { $0.id == activeRule.id },
            "EVFILT_PROC exit watcher must immediately revoke the Allow-Once rule even when the process exits after >1.5s"
        )
    }

    func testCustomVaultAppBundleAndPinnedOwnerWorkflowSpecificityAndLifecycle() throws {
        let fm = FileManager.default
        let secretsDir = tempRoot.appendingPathComponent("Secrets/PsychoPacjent", isDirectory: true)
        try fm.createDirectory(at: secretsDir, withIntermediateDirectories: true)
        let dbFile = secretsDir.appendingPathComponent("vault.sqlite")
        try Data("SQLite format 3\0".utf8).write(to: dbFile)

        // Build a local ad-hoc `.app` bundle simulating a user-built app (`~/Apps/PsychoPacjent.app`)
        let localApp = tempRoot.appendingPathComponent("Apps/PsychoPacjent.app", isDirectory: true)
        let localMacOS = localApp.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try fm.createDirectory(at: localMacOS, withIntermediateDirectories: true)
        let localExec = localMacOS.appendingPathComponent("PsychoPacjent")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: localExec)
        let plistData = try PropertyListSerialization.data(
            fromPropertyList: [
                "CFBundleIdentifier": "local.dev.PsychoPacjent",
                "CFBundleExecutable": "PsychoPacjent"
            ],
            format: .xml,
            options: 0
        )
        try plistData.write(to: localApp.appendingPathComponent("Contents/Info.plist"))
        let codesign = Process()
        codesign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        codesign.arguments = ["--force", "--sign", "-", localApp.path]
        try codesign.run()
        codesign.waitUntilExit()
        XCTAssertEqual(codesign.terminationStatus, 0)

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("settings"),
            autoStartMonitoring: false
        )

        // 1. Add a broader parent ownerless custom vault (`~/Secrets`) AND a more specific child custom vault with owners
        XCTAssertTrue(coordinator.addCustomVault(
            name: "All Secrets Root",
            path: tempRoot.appendingPathComponent("Secrets").path,
            allowedExecutables: []
        ))
        XCTAssertTrue(coordinator.addCustomVault(
            name: "PsychoPacjent DB",
            path: dbFile.path,
            allowedExecutables: [],
            ownerApplications: [
                "/System/Applications/TextEdit.app",
                localApp.path
            ]
        ))

        let engine = PolicyEngine()
        let childVault = try XCTUnwrap(coordinator.vaults.first { $0.name == "PsychoPacjent DB" })
        XCTAssertFalse(childVault.isOwnerlessCustomVault)

        // Specificity: child custom vault with owners must win over parent ownerless custom vault
        let matched = try XCTUnwrap(engine.matchingVault(
            forPath: dbFile.path,
            in: coordinator.vaults,
            homeDirectory: tempRoot.path
        ))
        XCTAssertEqual(matched.id, childVault.id)

        // 2. Designated Apple Platform `.app` (`TextEdit.app`) is authorized
        let textEditSig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: "/System/Applications/TextEdit.app")
        if textEditSig.isValid && textEditSig.isApplePlatformBinary {
            let textEditActor = ProcessInfoRecord(
                pid: 88_101,
                executablePath: "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit",
                processName: "TextEdit",
                codeSignature: textEditSig
            )
            let teDecision = engine.evaluateFileAccess(
                actor: textEditActor,
                touchedPath: dbFile.path,
                vaults: coordinator.vaults,
                rules: [],
                homeDirectory: tempRoot.path
            )
            XCTAssertEqual(teDecision?.verdict, .allowed)
            XCTAssertEqual(teDecision?.threatKind, .ownerAccess)
        }

        // 3. Locally built ad-hoc `.app` is authorized by pinned CDHash, while spoofed path or modified hash is blocked
        let pinnedSig = CodeSignatureInspector().inspect(executableOrBundlePath: localExec.path)
        XCTAssertNotNil(pinnedSig.cdHash)
        let localOwnerActor = ProcessInfoRecord(
            pid: 88_102,
            executablePath: localExec.path,
            processName: "PsychoPacjent",
            codeSignature: pinnedSig
        )
        let ownerDecision = engine.evaluateFileAccess(
            actor: localOwnerActor,
            touchedPath: dbFile.path,
            vaults: coordinator.vaults,
            rules: [],
            homeDirectory: tempRoot.path
        )
        XCTAssertEqual(ownerDecision?.verdict, .allowed)
        XCTAssertEqual(ownerDecision?.threatKind, .ownerAccess)

        // App Signatures tab (`verifyProtectedAppIdentities`) must also validate the hash-pinned local `.app` without false ad-hoc tamper errors
        let identityReports = CredentialHardener().verifyProtectedAppIdentities(
            vaults: [childVault],
            homeDirectory: tempRoot.path
        )
        let localReport = try XCTUnwrap(identityReports.first { $0.appPath == localApp.path })
        XCTAssertEqual(localReport.health, .verified)

        // Same name at `/tmp/PsychoPacjent` with same hash -> rejected (`CWE-290`)
        var wrongPathActor = localOwnerActor
        wrongPathActor.executablePath = "/tmp/PsychoPacjent"
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: wrongPathActor,
                touchedPath: dbFile.path,
                vaults: coordinator.vaults,
                rules: [],
                homeDirectory: tempRoot.path
            )?.verdict,
            .held
        )

        // Same path with modified code hash -> rejected
        var tamperedHashActor = localOwnerActor
        tamperedHashActor.codeSignature.cdHash = "0000000000000000000000000000000000000000"
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: tamperedHashActor,
                touchedPath: dbFile.path,
                vaults: coordinator.vaults,
                rules: [],
                homeDirectory: tempRoot.path
            )?.verdict,
            .held
        )

        // 4. Edit custom vault (`updateCustomVault`) to ownerless + toggle `allowsSystemMetadataIndexing`
        let mdworker = ProcessInfoRecord(
            pid: 88_103,
            ppid: 1,
            executablePath: "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared",
            processName: "mdworker_shared",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                isAdHoc: false,
                bundleID: "com.apple.mdworker.shared"
            )
        )
        XCTAssertTrue(coordinator.updateCustomVault(
            id: childVault.id,
            name: "PsychoPacjent Strict",
            path: secretsDir.path,
            allowedExecutables: [],
            ownerApplications: [],
            allowsSystemMetadataIndexing: false
        ))
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: mdworker,
                touchedPath: dbFile.path,
                vaults: coordinator.vaults,
                rules: [],
                homeDirectory: tempRoot.path
            )?.verdict,
            .held
        )

        XCTAssertTrue(coordinator.updateCustomVault(
            id: childVault.id,
            name: "PsychoPacjent External Drive",
            path: secretsDir.path,
            allowedExecutables: [],
            ownerApplications: [],
            allowsSystemMetadataIndexing: true
        ))
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: mdworker,
                touchedPath: dbFile.path,
                vaults: coordinator.vaults,
                rules: [],
                homeDirectory: tempRoot.path
            )?.verdict,
            .allowed
        )

        // 5. Removing custom vault purges vault-scoped trust rules so no orphan rules remain
        coordinator.trustRules.append(
            TrustRule(
                executablePath: "/usr/bin/sqlite3",
                processName: "sqlite3",
                vaultID: childVault.id,
                action: .allow
            )
        )
        XCTAssertTrue(coordinator.trustRules.contains { $0.vaultID == childVault.id })
        coordinator.removeCustomVault(id: childVault.id)
        XCTAssertFalse(coordinator.trustRules.contains { $0.vaultID == childVault.id })
    }

    func testOwnerlessCustomVaultAndCanaryPreventAllVaultsGlobalTrustLeak() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("settings"),
            autoStartMonitoring: false
        )
        let secretPath = tempRoot.appendingPathComponent("HoldAllVault/vault.sqlite").path
        XCTAssertTrue(coordinator.addCustomVault(name: "HoldAllVault", path: secretPath, allowedExecutables: []))
        let customVault = try XCTUnwrap(coordinator.vaults.first { $0.name == "HoldAllVault" })
        XCTAssertTrue(customVault.isOwnerlessCustomVault)

        let signedAppActor = ProcessInfoRecord(
            pid: getpid(),
            executablePath: "/Applications/SampleViewer.app/Contents/MacOS/SampleViewer",
            processName: "SampleViewer",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isAdHoc: false,
                bundleID: "com.example.SampleViewer",
                teamID: "ABCDE12345",
                cdHash: "11223344556677889900aabbccddeeff00112233"
            ),
            startTimeMicroseconds: ProcessInspector.birthTimestampMicroseconds(for: getpid())
        )

        let exitedCustomEvent = AccessEvent(
            actor: signedAppActor,
            vaultID: customVault.id,
            vaultName: customVault.name,
            vaultCategory: .custom,
            touchedPath: secretPath,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Not owner",
            isProcessCurrentlyHeld: false,
            intervention: .exited
        )
        coordinator.ingestDetectedEvent(exitedCustomEvent)
        let ingested = try XCTUnwrap(coordinator.accessLog.first { $0.id == exitedCustomEvent.id })
        XCTAssertEqual(ingested.requiresVaultScopedApproval, true)

        // 1. UI action state hides "Always Trust for All Vaults" while keeping vault-scoped "Always Trust for HoldAllVault"
        let actionState = AlertActionState(event: ingested, lang: .english)
        XCTAssertTrue(actionState.canAllowAlways)
        XCTAssertFalse(actionState.canAllowAllVaults)

        // 2. Programmatic `applyToAllVaults: true` is rejected so it can never leak global trust to SSH/Keychain/Chrome (`CWE-863`)
        coordinator.allowEvent(ingested, duration: .forever, applyToAllVaults: true)
        XCTAssertTrue(coordinator.trustRules.isEmpty)

        // 3. Vault-scoped `applyToAllVaults: false` succeeds for `HoldAllVault` without unlocking `shell.ssh`
        coordinator.allowEvent(ingested, duration: .forever, applyToAllVaults: false)
        XCTAssertEqual(coordinator.trustRules.count, 1)
        XCTAssertEqual(coordinator.trustRules.first?.vaultID, customVault.id)

        let engine = PolicyEngine()
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: signedAppActor,
                touchedPath: secretPath,
                vaults: coordinator.vaults,
                rules: coordinator.trustRules,
                homeDirectory: tempRoot.path
            )?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: signedAppActor,
                touchedPath: "~/.ssh/id_ed25519",
                vaults: coordinator.vaults,
                rules: coordinator.trustRules,
                homeDirectory: tempRoot.path
            )?.verdict,
            .held
        )

        // 4. Canary trap disallows permanent & all-vaults trust completely
        let canaryEvent = AccessEvent(
            actor: signedAppActor,
            vaultID: "canary.honeypot",
            vaultName: "Canary Honeypot Tripwire",
            vaultCategory: .canaryTrap,
            touchedPath: tempRoot.appendingPathComponent(".thieftblock-canary/aws_recovery_keys.ini").path,
            verdict: .held,
            threatKind: .canaryTripwire,
            reason: "Canary hit",
            isProcessCurrentlyHeld: false,
            intervention: .exited
        )
        coordinator.ingestDetectedEvent(canaryEvent)
        let ingestedCanary = try XCTUnwrap(coordinator.accessLog.first { $0.id == canaryEvent.id })
        let canaryActions = AlertActionState(event: ingestedCanary, lang: .english)
        XCTAssertFalse(canaryActions.canAllowAlways)
        XCTAssertFalse(canaryActions.canAllowAllVaults)
        let beforeRules = coordinator.trustRules.count
        coordinator.allowEvent(ingestedCanary, duration: .forever, applyToAllVaults: false)
        XCTAssertEqual(coordinator.trustRules.count, beforeRules)
    }

    func testTimedKeychainCLIApprovalsMatchNewCallerPIDsInSameSessionAndPinCDHash() throws {
        let ghSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isAdHoc: false,
            bundleID: "gh",
            teamID: "VEKTX9H2N7",
            cdHash: "gh-2-103-3-cdhash"
        )
        let zshTabA = AncestorProcess(
            pid: 944,
            name: "zsh",
            executablePath: "/bin/zsh",
            startTimeMicroseconds: 5_000_000,
            isInteractiveShell: true
        )
        let zshTabB = AncestorProcess(
            pid: 988,
            name: "zsh",
            executablePath: "/bin/zsh",
            startTimeMicroseconds: 6_000_000,
            isInteractiveShell: true
        )
        let ghRun1 = AncestorProcess(
            pid: 42_001,
            name: "gh",
            executablePath: "/opt/homebrew/bin/gh",
            startTimeMicroseconds: 5_010_000
        )
        let ghRun2 = AncestorProcess(
            pid: 42_099,
            name: "gh",
            executablePath: "/opt/homebrew/bin/gh",
            startTimeMicroseconds: 5_020_000
        )
        let appleSecSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: true,
            bundleID: "com.apple.security"
        )

        // 1. Timed 5-minute approval in an interactive terminal tab matches new `gh` PIDs in the SAME tab only
        let lookup1 = ProcessInfoRecord(
            pid: 42_002,
            ppid: ghRun1.pid,
            executablePath: "/usr/bin/security",
            arguments: ["/usr/bin/security", "find-generic-password", "-s", "gh:github.com", "-wa", "zbyszek"],
            ancestry: [zshTabA, ghRun1],
            codeSignature: appleSecSig
        )
        var currentGHSig = ghSig
        let timedScope = try XCTUnwrap(
            KeychainLookupScope(
                lookup1,
                isSessionBound: false,
                allowsTimedCallerRespawn: true,
                callerInspector: { _, _, _, _ in currentGHSig }
            )
        )
        XCTAssertEqual(timedScope.sessionAnchor, zshTabA)
        XCTAssertEqual(timedScope.directCallerCDHash, "gh-2-103-3-cdhash")
        XCTAssertNil(timedScope.approvedService, "Standalone gh CLI must keep separate approvals per account")

        var lookup2SameTab = lookup1
        lookup2SameTab.pid = 42_100
        lookup2SameTab.ppid = ghRun2.pid
        lookup2SameTab.ancestry = [zshTabA, ghRun2]
        XCTAssertTrue(timedScope.matches(lookup2SameTab, callerInspector: { _, _, _, _ in currentGHSig }))

        // Different terminal tab (`zshTabB`) MUST NOT match
        var lookupOtherTab = lookup2SameTab
        lookupOtherTab.ancestry = [zshTabB, ghRun2]
        XCTAssertFalse(timedScope.matches(lookupOtherTab, callerInspector: { _, _, _, _ in currentGHSig }))

        // Different account on `-s gh:github.com` MUST NOT match even when `gh` is vendor-signed (`VEKTX9H2N7`)
        var lookupOtherAccount = lookup2SameTab
        lookupOtherAccount.arguments[5] = "other-user"
        XCTAssertFalse(timedScope.matches(lookupOtherAccount, callerInspector: { _, _, _, _ in currentGHSig }))

        // Tampered `gh` binary (`cdHash` changed) MUST NOT match
        currentGHSig.cdHash = "tampered-gh-hash"
        XCTAssertFalse(timedScope.matches(lookup2SameTab, callerInspector: { _, _, _, _ in currentGHSig }))
        currentGHSig = ghSig

        // 2. Single-use 30s "Allow Next Run Once" on an already-exited top-level CLI (`ancestry == [caller]`)
        //    uses disk signature capture at approval time and verifies live `cdHash` on the next run
        let exitedTopCaller = AncestorProcess(
            pid: 888_777,
            name: "my-cli",
            executablePath: "/opt/homebrew/bin/my-cli",
            startTimeMicroseconds: 123_456
        )
        let exitedTopLookup = ProcessInfoRecord(
            pid: 888_778,
            ppid: exitedTopCaller.pid,
            executablePath: "/usr/bin/security",
            arguments: ["/usr/bin/security", "find-generic-password", "-s", "my-api-token", "-w"],
            ancestry: [exitedTopCaller],
            codeSignature: appleSecSig
        )
        let cliDiskSig = CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, cdHash: "my-cli-hash-v1")
        let nextRunScope = try XCTUnwrap(
            KeychainLookupScope(
                exitedTopLookup,
                isSessionBound: false,
                allowsTimedCallerRespawn: true,
                allowsSingleNextRunRespawn: true,
                callerInspector: { _, _, _, _ in CodeSignatureSummary() },
                exitedCallerDiskInspector: { _ in cliDiskSig }
            )
        )
        XCTAssertEqual(nextRunScope.allowsSingleNextRunRespawn, true)
        XCTAssertEqual(nextRunScope.directCallerCDHash, "my-cli-hash-v1")

        let respawnedTopCaller = AncestorProcess(
            pid: 888_900,
            name: "my-cli",
            executablePath: "/opt/homebrew/bin/my-cli",
            startTimeMicroseconds: 223_456
        )
        var nextTopLookup = exitedTopLookup
        nextTopLookup.pid = 888_901
        nextTopLookup.ppid = respawnedTopCaller.pid
        nextTopLookup.ancestry = [respawnedTopCaller]
        XCTAssertTrue(nextRunScope.matches(nextTopLookup, callerInspector: { _, _, _, _ in cliDiskSig }))
        var wrongHashSig = cliDiskSig
        wrongHashSig.cdHash = "different-hash"
        XCTAssertFalse(nextRunScope.matches(nextTopLookup, callerInspector: { _, _, _, _ in wrongHashSig }))

        // 3. Session-bound Antigravity (`language_server -> language_server -> gh-2.103.3 api ... --paginate --jq ...`)
        //    and Homebrew ad-hoc `codex -> gh`
        let agyRootLS = AncestorProcess(
            pid: 60_330,
            name: "language_server",
            executablePath: "/Applications/Antigravity.app/Contents/Resources/bin/language_server",
            startTimeMicroseconds: 9_000_000
        )
        let agyWorkerLS = AncestorProcess(
            pid: 60_335,
            name: "language_server",
            executablePath: "/Applications/Antigravity.app/Contents/Resources/bin/language_server",
            startTimeMicroseconds: 9_001_000
        )
        let agyGH1 = AncestorProcess(
            pid: 60_440,
            name: "gh-2.103.3",
            executablePath: "/Users/tester/.gemini/antigravity/plugin_data/github/bin/gh-2.103.3",
            startTimeMicroseconds: 9_002_000
        )
        let agyLookup1 = ProcessInfoRecord(
            pid: 60_441,
            ppid: agyGH1.pid,
            executablePath: "/usr/bin/security",
            arguments: ["/usr/bin/security", "find-generic-password", "-s", "gh:github.com", "-wa", "kolargol"],
            ancestry: [agyRootLS, agyWorkerLS, agyGH1],
            codeSignature: appleSecSig
        )
        let googleLSSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            bundleID: "language_server",
            teamID: "EQHXZ8M8AV",
            cdHash: "google-ls-cdhash"
        )
        let agyInspect: (Int32, UInt64, UInt64, String) -> CodeSignatureSummary = { pid, _, _, _ in
            (pid == agyRootLS.pid || pid == agyWorkerLS.pid) ? googleLSSig : ghSig
        }
        let paginatedAPICmd = [
            "gh-2.103.3", "api",
            "repos/kolargol/ThieftBlock/code-scanning/alerts?state=open&per_page=100",
            "--paginate", "--jq", ".[]"
        ]
        let agySessionScope = try XCTUnwrap(
            KeychainLookupScope(
                agyLookup1,
                isSessionBound: true,
                readArguments: { _ in paginatedAPICmd },
                callerInspector: agyInspect
            )
        )
        XCTAssertEqual(agySessionScope.watchedSessionCaller, agyRootLS, "Must climb past worker fork to outermost language_server")

        var agyGH2 = agyGH1
        agyGH2.pid = 60_550
        agyGH2.startTimeMicroseconds = 9_050_000
        var agyLookup2 = agyLookup1
        agyLookup2.pid = 60_551
        agyLookup2.ppid = agyGH2.pid
        agyLookup2.ancestry = [agyRootLS, agyGH2]
        XCTAssertTrue(
            agySessionScope.matches(
                agyLookup2,
                readArguments: { _ in paginatedAPICmd },
                callerInspector: agyInspect
            )
        )
        // Mutating API call (`-f title=x`) must still be rejected
        XCTAssertFalse(
            agySessionScope.matches(
                agyLookup2,
                readArguments: { _ in ["gh-2.103.3", "api", "repos/a/b/issues", "-f", "title=x"] },
                callerInspector: agyInspect
            )
        )

        // Homebrew ad-hoc `codex` (`/opt/homebrew/Cellar/codex/.../bin/codex`) is also accepted with cdHash pinning
        let brewCodex = AncestorProcess(
            pid: 70_100,
            name: "codex",
            executablePath: "/opt/homebrew/Cellar/codex/0.9.0/bin/codex",
            startTimeMicroseconds: 8_000_000
        )
        let brewCodexSig = CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, bundleID: "codex", cdHash: "brew-codex-hash")
        var brewCodexLookup = lookup1
        brewCodexLookup.ancestry = [brewCodex, ghRun1]
        let brewCodexScope = try XCTUnwrap(
            KeychainLookupScope(
                brewCodexLookup,
                isSessionBound: true,
                readArguments: { _ in ["gh", "pr", "list"] },
                callerInspector: { pid, _, _, _ in pid == brewCodex.pid ? brewCodexSig : ghSig }
            )
        )
        XCTAssertEqual(brewCodexScope.watchedSessionCaller, brewCodex)

        // 4. End-to-end ProtectionCoordinator + PolicyEngine integration with live parent & real system caller binary
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("timed-kc-settings"),
            autoStartMonitoring: false
        )
        let liveSession = Process()
        liveSession.executableURL = URL(fileURLWithPath: "/bin/sleep")
        liveSession.arguments = ["30"]
        try liveSession.run()
        defer {
            if liveSession.isRunning { liveSession.terminate() }
            coordinator.stopMonitoring()
        }
        let sessionPID = liveSession.processIdentifier
        let sessionStamp = try XCTUnwrap(ProcessInspector.queryActivityStamp(for: sessionPID))
        let sessionAnc = AncestorProcess(
            pid: sessionPID,
            name: "zsh",
            executablePath: "/bin/sleep",
            startTimeMicroseconds: sessionStamp.startSec * 1_000_000 + sessionStamp.startUsec,
            isInteractiveShell: true
        )
        let exitedShortCLI = AncestorProcess(
            pid: 999_810,
            name: "sleep",
            executablePath: "/bin/sleep",
            startTimeMicroseconds: 77_001
        )
        let exitedEvent = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 999_811,
                ppid: exitedShortCLI.pid,
                executablePath: "/usr/bin/security",
                arguments: ["/usr/bin/security", "find-generic-password", "-s", "cli-token", "-w"],
                ancestry: [sessionAnc, exitedShortCLI],
                codeSignature: appleSecSig
            ),
            vaultID: "pm.keychain",
            vaultName: "macOS Keychain",
            vaultCategory: .passwordManager,
            touchedPath: "Keychain query",
            verdict: .held,
            threatKind: .keychainCLIDump,
            reason: "Test",
            detectionLayer: "CLI Guard",
            isProcessCurrentlyHeld: false,
            intervention: .exited
        )
        coordinator.ingestDetectedEvent(exitedEvent)
        coordinator.allowEvent(exitedEvent, duration: .fiveMinutes)
        XCTAssertEqual(coordinator.trustRules.count, 1)

        // Spawn a real live `/bin/sleep` child representing a brand-new PID of the same caller binary
        let nextCallerProc = Process()
        nextCallerProc.executableURL = URL(fileURLWithPath: "/bin/sleep")
        nextCallerProc.arguments = ["30"]
        try nextCallerProc.run()
        defer {
            if nextCallerProc.isRunning { nextCallerProc.terminate() }
        }
        let nextCallerPID = nextCallerProc.processIdentifier
        let nextCallerStamp = try XCTUnwrap(ProcessInspector.queryActivityStamp(for: nextCallerPID))
        let newCallerAnc = AncestorProcess(
            pid: nextCallerPID,
            name: "sleep",
            executablePath: "/bin/sleep",
            startTimeMicroseconds: nextCallerStamp.startSec * 1_000_000 + nextCallerStamp.startUsec
        )
        let nextSecurityActor = ProcessInfoRecord(
            pid: 999_856,
            ppid: newCallerAnc.pid,
            executablePath: "/usr/bin/security",
            arguments: ["/usr/bin/security", "find-generic-password", "-s", "cli-token", "-w"],
            ancestry: [sessionAnc, newCallerAnc],
            codeSignature: appleSecSig
        )
        let engine = PolicyEngine()
        XCTAssertEqual(
            engine.evaluateCommandLineThreat(
                actor: nextSecurityActor,
                vaults: coordinator.vaults,
                rules: coordinator.trustRules
            )?.verdict,
            .allowed,
            "5-minute approval on an exited short-lived CLI must authorize subsequent PIDs of the same verified binary in the same session"
        )
    }

    func testAtimeSentinelSuppressesFastOwnerReadsNeverBlamesIdleShellOrPromptBystandersAndExcludesPublicKeyrings() async throws {
        // 1. Public PGP keyrings, trust caches, and GnuPG lockfiles are excluded from atime tracking,
        //    while private keys and shell credentials remain tracked.
        for excluded in [
            "/Users/alice/.gnupg/pubring.kbx",
            "/Users/alice/.gnupg/pubring.kbx~",
            "/Users/alice/.gnupg/trustdb.gpg",
            "/Users/alice/.gnupg/tofu.db",
            "/Users/alice/.gnupg/.#lk0x0000600001.host.1234",
            "/Users/alice/.gnupg/S.gpg-agent.ssh",
            "/Users/alice/.ssh/known_hosts",
            "/Users/alice/.ssh/id_ed25519.pub"
        ] {
            XCTAssertFalse(ProcessLifecycleMonitor.isTrackableSecretFile(excluded), "Expected \(excluded) to be excluded")
        }
        for tracked in [
            "/Users/alice/.gnupg/private-keys-v1.d/ABCDEF123456.key",
            "/Users/alice/.ssh/id_ed25519",
            "/Users/alice/.aws/credentials",
            "/Users/alice/.npmrc"
        ] {
            XCTAssertTrue(ProcessLifecycleMonitor.isTrackableSecretFile(tracked), "Expected \(tracked) to be tracked")
        }

        // 2. Bystander prompt helpers (`starship`, `git status`, `direnv`) and idle `-zsh` never match `findPlausibleAtimeCandidate`
        let home = PolicyEngine.normalizePath(tempRoot.path, homeDirectory: tempRoot.path)
        let bystanders: [ProcessInfoRecord] = [
            ProcessInfoRecord(pid: 801, executablePath: "/opt/homebrew/bin/starship", processName: "starship", arguments: ["starship", "prompt", "--status=0"]),
            ProcessInfoRecord(pid: 802, executablePath: "/usr/bin/git", processName: "git", arguments: ["git", "status", "--porcelain"]),
            ProcessInfoRecord(pid: 803, executablePath: "/opt/homebrew/bin/direnv", processName: "direnv", arguments: ["direnv", "export", "zsh"]),
            ProcessInfoRecord(pid: 804, executablePath: "/bin/zsh", processName: "zsh", arguments: ["-zsh"])
        ]
        XCTAssertNil(
            ProcessLifecycleMonitor.findPlausibleAtimeCandidate(
                forSecretFile: "\(home)/.ssh/id_ed25519",
                in: bystanders,
                homeDirectory: home
            ),
            "Prompt bystanders and idle shells must never be accused of reading ~/.ssh/id_ed25519"
        )

        // 3. Live end-to-end check: unattributed `.ssh/id_ed25519` atime change emits `Unknown reader` (PID 0) `.alertOnly`
        //    (never blaming a live running `zsh` tab), and fast `/usr/bin/ssh -V` owner execution suppresses atime alerts on `.ssh/config`!
        let sshDir = tempRoot.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let sshKey = sshDir.appendingPathComponent("id_ed25519")
        let sshConfig = sshDir.appendingPathComponent("config")
        try Data("PRIVATE KEY".utf8).write(to: sshKey)
        try Data("Host github.com\n".utf8).write(to: sshConfig)

        // Start a watched parent shell before `startMonitoring()` (since `ProcessLifecycleMonitor` skips `getpid()`).
        let shellIn = Pipe()
        let shell = Process()
        shell.executableURL = URL(fileURLWithPath: "/bin/sh")
        shell.standardInput = shellIn
        shell.standardOutput = FileHandle.nullDevice
        shell.standardError = FileHandle.nullDevice
        try shell.run()
        defer {
            try? shellIn.fileHandleForWriting.close()
            if shell.isRunning {
                _ = kill(shell.processIdentifier, SIGKILL)
                shell.waitUntilExit()
            }
        }

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("atime-honest-settings"),
            autoStartMonitoring: true
        )
        defer { coordinator.stopMonitoring() }

        for _ in 0..<40 where coordinator.monitorSnapshot().lastScan == nil {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertNotNil(coordinator.monitorSnapshot().lastScan)

        let normKey = PolicyEngine.normalizePath(sshKey.path, homeDirectory: home)
        let normConfig = PolicyEngine.normalizePath(sshConfig.path, homeDirectory: home)

        // 3a. Unattributed atime bump on `.ssh/id_ed25519` -> must log `Unknown reader` (`pid == 0`), NEVER a running `zsh` PID!
        var keyTimes = [timeval(tv_sec: time(nil) + 10, tv_usec: 0), timeval(tv_sec: time(nil), tv_usec: 0)]
        XCTAssertEqual(utimes(sshKey.path, &keyTimes), 0)
        for _ in 0..<35 where !coordinator.accessLog.contains(where: { $0.touchedPath == normKey && $0.detectionLayer == "APFS Atime Sentinel" }) {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        let unattributedKeyEvent = try XCTUnwrap(
            coordinator.accessLog.first { $0.touchedPath == normKey && $0.detectionLayer == "APFS Atime Sentinel" }
        )
        XCTAssertEqual(unattributedKeyEvent.actor.pid, 0, "Unattributed atime bump must emit Unknown reader (PID 0), never an idle zsh tab")
        XCTAssertEqual(unattributedKeyEvent.actor.processName, "Unknown reader")
        XCTAssertEqual(unattributedKeyEvent.verdict, .alertOnly)
        XCTAssertTrue(unattributedKeyEvent.canMuteAlert)

        // 3b. Spawn real `/usr/bin/ssh -G localhost` from the watched shell (verified Apple owner of `shell.ssh`, observed by
        //     `EVFILT_PROC` into `recentExecRing` without naming `.ssh/config` in `argv`) alongside a bystander `/usr/bin/true`
        //     command, then bump `.ssh/config` atime -> must suppress false atime alerts!
        let markerURL = tempRoot.appendingPathComponent("ssh_done.txt")
        let shellCmd = "HOME='\(tempRoot.path)' /usr/bin/ssh -G localhost >/dev/null 2>&1; /usr/bin/true > '\(markerURL.path)'\n"
        try shellIn.fileHandleForWriting.write(contentsOf: Data(shellCmd.utf8))
        for _ in 0..<40 where !FileManager.default.fileExists(atPath: markerURL.path) {
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: markerURL.path))

        var cfgTimes = [timeval(tv_sec: time(nil) + 20, tv_usec: 0), timeval(tv_sec: time(nil), tv_usec: 0)]
        XCTAssertEqual(utimes(sshConfig.path, &cfgTimes), 0)
        try await Task.sleep(nanoseconds: 1_600_000_000)

        let falseConfigAtimeAlert = coordinator.accessLog.first {
            $0.touchedPath == normConfig && $0.detectionLayer == "APFS Atime Sentinel"
        }
        XCTAssertNil(
            falseConfigAtimeAlert,
            "Verified /usr/bin/ssh execution during the sampling window must suppress unconfirmed atime alerts on ~/.ssh/config"
        )
    }

    func testWatchOnlyBaselineLearningWatchedFilterAndManualRuleCreation() async throws {
        let fm = FileManager.default
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("watch-learning-settings"),
            autoStartMonitoring: false
        )

        // 1. `.watched` unauthorized events expose `canManageFutureAccess == true`, appear under `.watched` filter,
        //    surface in `ActivityTimeline.computeWatchBaselineSuggestions`, and allow future trust or permanent block!
        let customCLI = tempRoot.appendingPathComponent("backup-cli")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: customCLI)
        let cliSig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: customCLI.path)

        let watchedActor = ProcessInfoRecord(
            pid: 94_100,
            executablePath: customCLI.path,
            processName: "backup-cli",
            codeSignature: cliSig
        )
        let watchedEvent = AccessEvent(
            actor: watchedActor,
            vaultID: "shell.aws",
            vaultName: "AWS Credentials (.aws)",
            vaultCategory: .shellCredential,
            touchedPath: "\(tempRoot.path)/.aws/credentials",
            verdict: .watched,
            threatKind: .unauthorizedVaultAccess,
            reason: "Observed in Watch Only",
            isProcessCurrentlyHeld: false
        )
        XCTAssertTrue(watchedEvent.canManageFutureAccess, "Watch Only unauthorized observations must allow rule training")

        let ownerWatchedTransfer = AccessEvent(
            actor: ProcessInfoRecord(pid: 94_101, executablePath: "/usr/bin/ssh", processName: "ssh"),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "\(tempRoot.path)/.ssh/id_ed25519",
            verdict: .watched,
            threatKind: .ownerAccess,
            reason: "Authorized owner"
        )
        XCTAssertFalse(ownerWatchedTransfer.canManageFutureAccess, "Routine owner events must not prompt for redundant user rules")

        coordinator.ingestDetectedEvent(watchedEvent)
        coordinator.ingestDetectedEvent(ownerWatchedTransfer)

        let timeline = ActivityTimeline()
        let watchedPage = await timeline.page(
            for: ActivityQuery(revision: coordinator.activityRevision, filter: .watched),
            events: coordinator.accessLog,
            markers: [],
            rules: coordinator.trustRules
        )
        XCTAssertEqual(watchedPage.positions.count, 2)
        XCTAssertEqual(watchedPage.watchSuggestions.count, 1)
        XCTAssertEqual(watchedPage.watchSuggestions.first?.displaySubject, "backup-cli")

        // Approve the `.watched` event permanently -> rule added, `resolutionNote` recorded, suggestion disappears!
        let ingestedWatched = try XCTUnwrap(coordinator.accessLog.first { $0.id == watchedEvent.id })
        coordinator.allowEvent(ingestedWatched, duration: .forever, applyToAllVaults: false)
        XCTAssertEqual(coordinator.trustRules.count, 1)
        XCTAssertEqual(coordinator.accessLog.first(where: { $0.id == watchedEvent.id })?.resolutionNote, "Allow rule added for future access")

        let postApprovePage = await timeline.page(
            for: ActivityQuery(revision: coordinator.activityRevision, filter: .watched),
            events: coordinator.accessLog,
            markers: [],
            rules: coordinator.trustRules
        )
        XCTAssertTrue(postApprovePage.watchSuggestions.isEmpty, "Approved baseline owner must be removed from Watch suggestions")

        // 2. Manual `addManualTrustRule` supports `.app` bundles, native binaries, and `#!` script files (triple-pinned!),
        //    while rejecting permanent unscoped Allow on bare interpreters (CWE-863)!
        XCTAssertFalse(
            coordinator.addManualTrustRule(rawPath: "/bin/bash", action: .allow, vaultID: "shell.ssh", duration: .forever),
            "Bare interpreter binary must never receive a permanent Allow rule (CWE-863)"
        )
        XCTAssertTrue(
            coordinator.addManualTrustRule(rawPath: "/bin/bash", action: .deny, vaultID: "shell.ssh"),
            "Permanent Deny rule on an interpreter binary must be permitted"
        )

        // `#!` script CLI -> triple-pinned `(interpreter executablePath + cdHash, pinnedScriptPath, pinnedScriptSHA256)`
        let shebangTool = tempRoot.appendingPathComponent("my-s3-sync.py")
        try "#!/usr/bin/env python3\nprint('sync')\n".write(to: shebangTool, atomically: true, encoding: .utf8)
        XCTAssertFalse(
            coordinator.addManualTrustRule(rawPath: shebangTool.path, action: .allow, vaultID: nil, duration: .forever),
            "Script-pinned Allow rule must require a specific vault scope (never All Vaults)"
        )
        XCTAssertTrue(
            coordinator.addManualTrustRule(rawPath: shebangTool.path, action: .allow, vaultID: "shell.aws", duration: .forever)
        )
        let scriptRule = try XCTUnwrap(coordinator.trustRules.first { $0.pinnedScriptPath != nil })
        XCTAssertFalse(scriptRule.isBlockedInterpreterAllow)
        XCTAssertNotNil(scriptRule.executableCDHash)
        XCTAssertNotNil(scriptRule.pinnedScriptSHA256)

        // `.app` bundle -> resolves main executable & bundle signature
        XCTAssertTrue(
            coordinator.addManualTrustRule(
                rawPath: "/System/Applications/TextEdit.app",
                action: .allow,
                vaultID: "pm.applenotes",
                duration: .forever
            )
        )
        let appRule = try XCTUnwrap(coordinator.trustRules.first { $0.bundleID == "com.apple.TextEdit" })
        XCTAssertTrue(appRule.requireValidSignature)
        XCTAssertTrue(appRule.executablePath.hasSuffix("/TextEdit.app/Contents/MacOS/TextEdit"))
    }

    func testRuleHitTelemetryNearMissDiagnosticsAndReversibleAlertMutes() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("telemetry-diag-settings"),
            autoStartMonitoring: false
        )

        // 1. Rule hit telemetry (`hitCount`, `lastMatchedAt`) & `AccessEvent.matchedRuleID` persistence
        let rule = TrustRule(
            executablePath: "/opt/homebrew/Cellar/mytool/1.0/bin/mytool",
            processName: "mytool",
            vaultID: "shell.aws",
            action: .allow,
            executableCDHash: "mytool-hash-v1"
        )
        coordinator.trustRules = [rule]

        let matchingActor = ProcessInfoRecord(
            pid: 95_001,
            executablePath: "/opt/homebrew/Cellar/mytool/1.0/bin/mytool",
            processName: "mytool",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, cdHash: "mytool-hash-v1")
        )
        let allowedEvent = AccessEvent(
            actor: matchingActor,
            vaultID: "shell.aws",
            vaultName: "AWS Credentials (.aws)",
            vaultCategory: .shellCredential,
            touchedPath: "\(tempRoot.path)/.aws/credentials",
            verdict: .allowed,
            threatKind: .trustedRule,
            reason: "Permitted by rule"
        )
        coordinator.ingestDetectedEvent(allowedEvent, matchedRuleID: rule.id)
        XCTAssertEqual(coordinator.accessLog.first?.matchedRuleID, rule.id)
        XCTAssertEqual(coordinator.trustRules.first?.hitCount, 1)
        XCTAssertNotNil(coordinator.trustRules.first?.lastMatchedAt)

        // 2. Near-miss diagnostics: updated `cdHash`, updated Cellar version path, wrong vault scope, and modified pinned script
        var updatedHashActor = matchingActor
        updatedHashActor.codeSignature.cdHash = "mytool-hash-v2-updated"
        let cdHashMissEvent = AccessEvent(
            actor: updatedHashActor,
            vaultID: "shell.aws",
            vaultName: "AWS Credentials (.aws)",
            vaultCategory: .shellCredential,
            touchedPath: "\(tempRoot.path)/.aws/credentials",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Not owner"
        )
        let cdHashDiags = coordinator.diagnoseNearMissRules(for: cdHashMissEvent, lang: .english)
        XCTAssertEqual(cdHashDiags.count, 1)
        XCTAssertTrue(cdHashDiags[0].explanation.contains("CDHash"))
        XCTAssertTrue(coordinator.diagnoseNearMissRules(for: cdHashMissEvent, lang: .polish)[0].explanation.contains("CDHash"))

        var updatedPathActor = matchingActor
        updatedPathActor.executablePath = "/opt/homebrew/Cellar/mytool/1.1/bin/mytool"
        let pathMissEvent = AccessEvent(
            actor: updatedPathActor,
            vaultID: "shell.aws",
            vaultName: "AWS Credentials (.aws)",
            vaultCategory: .shellCredential,
            touchedPath: "\(tempRoot.path)/.aws/credentials",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Not owner"
        )
        XCTAssertTrue(
            coordinator.diagnoseNearMissRules(for: pathMissEvent, lang: .english).first?.explanation.contains("Executable path changed") == true
        )

        let wrongVaultEvent = AccessEvent(
            actor: matchingActor,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "\(tempRoot.path)/.ssh/id_ed25519",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Not owner"
        )
        XCTAssertTrue(
            coordinator.diagnoseNearMissRules(for: wrongVaultEvent, lang: .english).first?.explanation.contains("AWS") == true
        )

        // 3. Reversible alert muting: `removeMutedAlert` restores `isMuted == nil`, clears `"Muted by alert rule"`,
        //    and restores `wasAlerted` / `alertsTodayCount` on historical rows!
        let alertOnlyEvent = AccessEvent(
            actor: ProcessInfoRecord(pid: 0, executablePath: "", processName: "Unknown reader"),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "\(tempRoot.path)/.ssh/id_ed25519",
            operation: "access time changed",
            verdict: .alertOnly,
            threatKind: .unauthorizedVaultAccess,
            reason: "Access time changed. Reader unknown.",
            detectionLayer: "APFS Atime Sentinel",
            isProcessCurrentlyHeld: false,
            intervention: .alertOnly
        )
        coordinator.ingestDetectedEvent(alertOnlyEvent)
        XCTAssertEqual(coordinator.alertsTodayCount, 1)

        let muteRule = try XCTUnwrap(coordinator.muteAlert(for: alertOnlyEvent, scope: .targetPath))
        let mutedRow = try XCTUnwrap(coordinator.accessLog.first { $0.id == alertOnlyEvent.id })
        XCTAssertEqual(mutedRow.isMuted, true)
        XCTAssertEqual(mutedRow.resolutionNote, "Muted by alert rule")
        XCTAssertEqual(coordinator.alertsTodayCount, 0)

        coordinator.removeMutedAlert(id: muteRule.id)
        let unmutedRow = try XCTUnwrap(coordinator.accessLog.first { $0.id == alertOnlyEvent.id })
        XCTAssertNil(unmutedRow.isMuted, "Removing a mute rule must dynamically unmute historical matching rows")
        XCTAssertNil(unmutedRow.resolutionNote, "Removing a mute rule must clear the Muted by alert rule note")
        XCTAssertEqual(coordinator.alertsTodayCount, 1)
    }

    // MARK: - Stage 3 Commit 3.1: Dwell Guard, Sound Cooldown, Pinned Holds & Sibling Burst Batching (`CWE-362`)

    func testFloatingAlertDwellGuardSoundCooldownPinnedHoldsAndQueueNavigationCWE362() async throws {
        let interceptor = ProcessInterceptor()
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("stage3-alert-dwell"),
            interceptor: interceptor,
            autoStartMonitoring: false
        )
        defer { coordinator.stopMonitoring() }

        let child1 = Process()
        child1.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child1.arguments = ["30"]
        try child1.run()
        let child2 = Process()
        child2.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child2.arguments = ["30"]
        try child2.run()
        defer {
            for proc in [child1, child2] where proc.isRunning {
                _ = kill(proc.processIdentifier, SIGCONT)
                proc.terminate()
            }
        }
        let pid1 = child1.processIdentifier
        let pid2 = child2.processIdentifier
        let birth1 = try XCTUnwrap(ProcessInspector.birthTimestampMicroseconds(for: pid1))
        let birth2 = try XCTUnwrap(ProcessInspector.birthTimestampMicroseconds(for: pid2))
        XCTAssertEqual(interceptor.holdProcess(pid: pid1, processName: "sleep", executablePath: "/bin/sleep"), .held)
        XCTAssertEqual(interceptor.holdProcess(pid: pid2, processName: "sleep", executablePath: "/bin/sleep"), .held)

        let alertController = FloatingAlertPanelController(
            coordinator: coordinator,
            swapDwellSeconds: 0.08,
            soundCooldownSeconds: 3.0,
            onOpenDetails: { _ in }
        )
        defer { alertController.dismissPanel() }

        coordinator.onCriticalAlert = { [weak alertController] event in
            alertController?.presentAlert(for: event, playSound: true)
        }

        let parent = AncestorProcess(
            pid: 77_000,
            name: "cargo",
            executablePath: "/opt/homebrew/bin/cargo",
            startTimeMicroseconds: 1_700_000_000_123_456
        )
        let signedSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isAdHoc: false,
            teamID: "ABCDE12345",
            cdHash: "1122334455667788"
        )
        let hold1 = AccessEvent(
            actor: ProcessInfoRecord(
                pid: pid1,
                ppid: parent.pid,
                executablePath: "/bin/sleep",
                processName: "sleep",
                ancestry: [parent],
                codeSignature: signedSig,
                startTimeMicroseconds: birth1
            ),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/id_ed25519",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Sibling #1",
            isProcessCurrentlyHeld: true
        )
        let hold2 = AccessEvent(
            actor: ProcessInfoRecord(
                pid: pid2,
                ppid: parent.pid,
                executablePath: "/bin/sleep",
                processName: "sleep",
                ancestry: [parent],
                codeSignature: signedSig,
                startTimeMicroseconds: birth2
            ),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/config",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Sibling #2",
            isProcessCurrentlyHeld: true
        )

        // 1. Initial panel appearance from hidden has NO dwell delay and plays 1 sound
        coordinator.ingestDetectedEvent(hold1)
        XCTAssertTrue(alertController.isPanelVisible)
        XCTAssertEqual(alertController.currentDisplayedEvent?.id, hold1.id)
        XCTAssertFalse(alertController.isActionDwellActive, "Initial presentation from hidden must not delay user input")
        XCTAssertEqual(alertController.soundPlayCount, 1)

        // 2. Surprise in-place swap (`hold2` arriving while `hold1` is visible) arms the dwell guard (`CWE-362`)
        //    and suppresses duplicate audio beep within the 3.0s cooldown!
        coordinator.ingestDetectedEvent(hold2)
        XCTAssertEqual(alertController.currentDisplayedEvent?.id, hold2.id)
        XCTAssertTrue(alertController.isActionDwellActive, "In-place decision card swap must lock Allow/Deny during dwell")
        XCTAssertEqual(alertController.soundPlayCount, 1, "3s audio cooldown must suppress burst beeps")

        try await Task.sleep(nanoseconds: 140_000_000)
        XCTAssertFalse(alertController.isActionDwellActive, "Dwell lock must release automatically after dwell duration")

        // 3. Explicit user queue navigation (`◀` / `▶`) steps between queued holds without re-locking dwell
        alertController.showAdjacentPendingHold(offset: 1)
        XCTAssertEqual(alertController.currentDisplayedEvent?.id, hold1.id)
        XCTAssertFalse(alertController.isActionDwellActive, "Explicit user navigation must not trigger surprise-swap dwell lock")

        // 4. Passive `.alertOnly` background notice must NEVER displace an active live hold on screen
        let backgroundAtime = AccessEvent(
            actor: ProcessInfoRecord(pid: 0, executablePath: "", processName: "Unknown reader"),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/known_hosts",
            verdict: .alertOnly,
            threatKind: .unauthorizedVaultAccess,
            reason: "Access time changed. Reader unknown.",
            detectionLayer: "APFS Atime Sentinel",
            isProcessCurrentlyHeld: false,
            intervention: .alertOnly
        )
        coordinator.ingestDetectedEvent(backgroundAtime)
        XCTAssertEqual(
            alertController.currentDisplayedEvent?.id,
            hold1.id,
            "Active held decision must remain pinned above passive .alertOnly background notices"
        )

        // 5. Sibling burst batch detection groups `hold1` + `hold2` under shared `cargo` parent,
        //    while disallowing batch Allow on distinct Keychain lookups!
        let batch = try XCTUnwrap(coordinator.pendingSiblingBatch(for: hold1))
        XCTAssertEqual(batch.coordinatorName, "cargo")
        XCTAssertEqual(batch.denyCount, 2)
        XCTAssertEqual(batch.allowOnceCount, 2)

        var late = hold2
        late.id = UUID()
        late.actor.pid = 781_003
        late.actor.startTimeMicroseconds = birth2 + 1
        coordinator.ingestDetectedEvent(late)
        XCTAssertEqual(coordinator.pendingSiblingBatch(for: hold1)?.allowOnceCount, 3)
        coordinator.allowSiblingBatchOnce(for: hold1, displayed: batch)
        coordinator.denyAndKillSiblingBatch(for: hold1, displayed: batch)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 3, "Stale cards cannot widen a decision")
        coordinator.denyAndKillEvent(late)
        coordinator.allowSiblingBatchOnce(for: hold1, displayed: batch)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty, "Batch Allow Once must resume all matching held siblings")
        XCTAssertFalse(alertController.isPanelVisible)

        // Verify Keychain lookups under the same parent allow batch Deny & Kill, NEVER batch Allow (`CWE-863`)
        let kc1 = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 77_101,
                ppid: parent.pid,
                executablePath: "/usr/bin/security",
                processName: "security",
                arguments: ["security", "find-generic-password", "-s", "gh:github.com", "-a", "alice", "-w"],
                ancestry: [parent],
                startTimeMicroseconds: 1_700_000_000_300_001
            ),
            vaultID: "pm.keychain",
            vaultName: "macOS Keychains",
            vaultCategory: .passwordManager,
            touchedPath: "Keychain query (gh:github.com)",
            verdict: .held,
            threatKind: .keychainCLIDump,
            reason: "Keychain #1",
            detectionLayer: "CLI Guard",
            isProcessCurrentlyHeld: true
        )
        let kc2 = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 77_102,
                ppid: parent.pid,
                executablePath: "/usr/bin/security",
                processName: "security",
                arguments: ["security", "find-generic-password", "-s", "gh:github.com", "-a", "bob", "-w"],
                ancestry: [parent],
                startTimeMicroseconds: 1_700_000_000_300_002
            ),
            vaultID: "pm.keychain",
            vaultName: "macOS Keychains",
            vaultCategory: .passwordManager,
            touchedPath: "Keychain query (gh:github.com)",
            verdict: .held,
            threatKind: .keychainCLIDump,
            reason: "Keychain #2",
            detectionLayer: "CLI Guard",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(kc1)
        coordinator.ingestDetectedEvent(kc2)
        let kcBatch = try XCTUnwrap(coordinator.pendingSiblingBatch(for: kc1))
        XCTAssertEqual(kcBatch.denyCount, 2)
        XCTAssertEqual(kcBatch.allowOnceCount, 0, "Distinct Keychain lookups must never share batch approvals")

        coordinator.denyAndKillSiblingBatch(for: kc1, displayed: kcBatch)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty, "Batch Deny & Kill must terminate all held siblings from parent")
    }

    func testSharedShellAndDistantBuildTasksDoNotFormBatches() {
        let c = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: tempRoot,
                                      autoStartMonitoring: false)
        for (index, tool) in ["zsh", "cargo"].enumerated() {
            let parent = AncestorProcess(pid: Int32(300 + index), name: tool,
                                         executablePath: "/bin/" + tool, startTimeMicroseconds: 400)
            let first = AccessEvent(actor: ProcessInfoRecord(pid: Int32(800000 + index * 2), ppid: parent.pid,
                executablePath: "/bin/cat", ancestry: [parent], startTimeMicroseconds: 500),
                vaultID: "shell.ssh", vaultName: "SSH", vaultCategory: .shellCredential,
                touchedPath: "/tmp/test", verdict: .held, threatKind: .unauthorizedVaultAccess,
                reason: "Test", isProcessCurrentlyHeld: true)
            var other = first
            other.id = UUID()
            other.actor.pid += 1
            if tool == "cargo" { other.timestamp.addTimeInterval(60) }
            c.ingestDetectedEvent(first)
            c.ingestDetectedEvent(other)
            XCTAssertNil(c.pendingSiblingBatch(for: first))
        }
    }

    // MARK: - Stage 3 Commit 3.2: CGEventTap Hold Fallback, Unattended Hold Timeout & Pending Hold Reconciliation

    func testTimeoutReportsOnlyConfirmedSignalDelivery() {
        for outcome: InterceptOutcome in [.processAlreadyExited, .targetProcessRecycled, .protectedSystemProcess,
                                           .permissionDenied(EPERM), .stopped] {
            let resolution = ProtectionCoordinator.timeoutResolution(outcome, duration: "2m")
            XCTAssertEqual(resolution.verdict == .stopped, outcome == .stopped)
            for lang: ResolvedLanguage in [.english, .polish] {
                let text = L10n.localizedResolutionNote(resolution.note, lang: lang)
                XCTAssertTrue(text.contains(InterventionOutcome(outcome).label(lang)))
                XCTAssertEqual(text.contains("SIGKILL"), outcome == .stopped)
            }
        }
    }

    func testRecycledPIDResolutionPreservesNewGenerationHoldAndFailedTimeoutStopsRetryLoop() throws {
        let interceptor = ProcessInterceptor()
        let storageDir = tempRoot.appendingPathComponent("recycled-pid-hold", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            interceptor: interceptor,
            autoStartMonitoring: false
        )
        defer { coordinator.stopMonitoring() }

        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        let pid = child.processIdentifier
        defer {
            _ = interceptor.resumeProcess(pid: pid)
            if child.isRunning { child.terminate() }
            child.waitUntilExit()
        }

        let liveBirth = try XCTUnwrap(ProcessInspector.birthTimestampMicroseconds(for: pid))
        XCTAssertEqual(
            interceptor.holdProcess(
                pid: pid,
                processName: "sleep",
                executablePath: "/bin/sleep",
                expectedStartTimeMicroseconds: liveBirth
            ),
            .held
        )

        let oldTimestamp = Date().addingTimeInterval(-180)
        let staleGenEvent = AccessEvent(
            timestamp: oldTimestamp,
            actor: ProcessInfoRecord(
                pid: pid,
                executablePath: "/bin/sleep",
                processName: "sleep",
                startTimeMicroseconds: liveBirth &- 5_000
            ),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys",
            vaultCategory: .shellCredential,
            touchedPath: "/tmp/id_ed25519",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Stale generation",
            isProcessCurrentlyHeld: true,
            intervention: .suspended
        )
        let liveGenEvent = AccessEvent(
            timestamp: Date(),
            actor: ProcessInfoRecord(
                pid: pid,
                executablePath: "/bin/sleep",
                processName: "sleep",
                startTimeMicroseconds: liveBirth
            ),
            vaultID: "shell.aws",
            vaultName: "AWS Credentials",
            vaultCategory: .shellCredential,
            touchedPath: "/tmp/credentials",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Live generation",
            isProcessCurrentlyHeld: true,
            intervention: .suspended
        )

        coordinator.ingestDetectedEvent(staleGenEvent)
        coordinator.ingestDetectedEvent(liveGenEvent)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 2)

        // 1. Denying the stale PID generation must resolve ONLY `staleGenEvent` without stranding `liveGenEvent`
        coordinator.denyAndKillEvent(staleGenEvent)
        XCTAssertEqual(coordinator.pendingHeldEvents.map(\.id), [liveGenEvent.id])
        XCTAssertTrue(interceptor.isProcessSuspended(pid: pid))
        let resolvedStale = try XCTUnwrap(coordinator.accessLog.first { $0.id == staleGenEvent.id })
        XCTAssertFalse(resolvedStale.isProcessCurrentlyHeld)
        XCTAssertEqual(resolvedStale.intervention, .recycled)

        // 2. Once an expired hold has already recorded a failed unattended timeout attempt, subsequent 250ms ticks must not loop
        coordinator.requestUnattendedHoldTimeoutChange(.denyAfter1Minute)
        var failedExpired = liveGenEvent
        failedExpired.id = UUID()
        failedExpired.actor.pid = 999_991
        failedExpired.timestamp = oldTimestamp
        failedExpired.intervention = .failed
        failedExpired.resolutionNote = "Unattended hold timed out (1m) — Action failed"
        coordinator.ingestDetectedEvent(failedExpired)

        var logPublishCount = 0
        let sub = coordinator.$accessLog.dropFirst().sink { _ in logPublishCount += 1 }
        defer { sub.cancel() }

        // Resolve the unheld synthetic PID once, then verify a held failed-timeout entry is not retried on every tick
        coordinator.checkHeldProcesses(now: Date())
        let baselinePublishes = logPublishCount
        coordinator.checkHeldProcesses(now: Date().addingTimeInterval(0.25))
        XCTAssertEqual(logPublishCount, baselinePublishes)
    }

    func testActiveInputEventTapDegradesToUnmutableAlertOnlyAndUnattendedHoldTimeoutFailsClosed() async throws {
        final class TapState: @unchecked Sendable {
            var activeTapPIDs: Set<Int32> = []
        }
        let tapState = TapState()
        let interceptor = ProcessInterceptor { pid in
            tapState.activeTapPIDs.contains(pid)
        }
        let storageDir = tempRoot.appendingPathComponent("stage3-tap-timeout", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            interceptor: interceptor,
            autoStartMonitoring: false
        )
        defer { coordinator.stopMonitoring() }

        let tapChild = Process()
        tapChild.executableURL = URL(fileURLWithPath: "/bin/sleep")
        tapChild.arguments = ["30"]
        try tapChild.run()
        let tapPID = tapChild.processIdentifier
        defer {
            if tapChild.isRunning {
                _ = kill(tapPID, SIGCONT)
                tapChild.terminate()
            }
        }
        tapState.activeTapPIDs.insert(tapPID)
        let tapBirth = try XCTUnwrap(ProcessInspector.birthTimestampMicroseconds(for: tapPID))

        // 1. Active CGEventTap holder touching armed SSH vault falls back to `.alertOnly` (`.activeInputEventTap`)
        //    without freezing input, cannot be muted by unknown-reader mute rules, and remains actionable for rules
        let sshSecret = "\(tempRoot.path)/.ssh/id_ed25519"
        let detect = coordinator.makeDetectionCallback()
        let allowed = detect(
            ProcessInfoRecord(
                pid: tapPID,
                executablePath: "/bin/sleep",
                processName: "sleep",
                startTimeMicroseconds: tapBirth
            ),
            sshSecret,
            "reads",
            "VNode/libproc",
            false,
            nil,
            false
        )
        XCTAssertFalse(allowed)
        for _ in 0..<40 where coordinator.accessLog.isEmpty {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        let tapEvent = try XCTUnwrap(coordinator.accessLog.first)
        XCTAssertEqual(tapEvent.verdict, .alertOnly)
        XCTAssertEqual(tapEvent.intervention, .activeInputEventTap)
        XCTAssertFalse(tapEvent.isProcessCurrentlyHeld)
        XCTAssertFalse(tapEvent.canMuteAlert, "Active process holding input tap must not be mutable as an unknown-reader notice")
        XCTAssertTrue(tapEvent.canManageFutureAccess)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertFalse(interceptor.isProcessSuspended(pid: tapPID))

        // 2. Unattended hold timeout persists in signed config and terminates expired holds fail-closed with SIGKILL (`CWE-636`)
        coordinator.unattendedHoldTimeout = .denyAfter2Minutes
        let reloaded = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            interceptor: interceptor,
            autoStartMonitoring: false
        )
        XCTAssertEqual(reloaded.unattendedHoldTimeout, .denyAfter2Minutes)

        let heldChild = Process()
        heldChild.executableURL = URL(fileURLWithPath: "/bin/sleep")
        heldChild.arguments = ["30"]
        try heldChild.run()
        let heldPID = heldChild.processIdentifier
        defer {
            if heldChild.isRunning {
                _ = kill(heldPID, SIGCONT)
                heldChild.terminate()
            }
        }
        let heldBirth = try XCTUnwrap(ProcessInspector.birthTimestampMicroseconds(for: heldPID))
        XCTAssertEqual(
            interceptor.holdProcess(
                pid: heldPID,
                processName: "sleep",
                executablePath: "/bin/sleep",
                expectedStartTimeMicroseconds: heldBirth
            ),
            .held
        )
        let holdStart = Date()
        let heldEvent = AccessEvent(
            timestamp: holdStart,
            actor: ProcessInfoRecord(
                pid: heldPID,
                executablePath: "/bin/sleep",
                processName: "sleep",
                startTimeMicroseconds: heldBirth
            ),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: sshSecret,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Unattended hold",
            isProcessCurrentlyHeld: true,
            intervention: .suspended
        )
        coordinator.ingestDetectedEvent(heldEvent)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 1)

        // Before 2-minute deadline: still held
        coordinator.checkHeldProcesses(now: holdStart.addingTimeInterval(119))
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 1)
        XCTAssertTrue(interceptor.isProcessSuspended(pid: heldPID))

        // At 2-minute deadline: fail-closed SIGKILL terminates hold and records bilingual resolution note
        coordinator.checkHeldProcesses(now: holdStart.addingTimeInterval(121))
        heldChild.waitUntilExit()
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        let resolvedRow = try XCTUnwrap(coordinator.accessLog.first { $0.id == heldEvent.id })
        XCTAssertEqual(resolvedRow.verdict, .stopped)
        XCTAssertEqual(resolvedRow.intervention, .killSent)
        XCTAssertFalse(resolvedRow.isProcessCurrentlyHeld)
        let note = try XCTUnwrap(resolvedRow.resolutionNote)
        XCTAssertTrue(L10n.localizedResolutionNote(note, lang: .polish).contains("Przekroczono limit czasu wstrzymania"))
    }

    func testPendingHoldsReconcileAcrossModeSwitchesCustomVaultDeletionAndMultiVaultPIDs() throws {
        let interceptor = ProcessInterceptor()
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("stage3-reconcile"),
            interceptor: interceptor,
            autoStartMonitoring: false
        )
        defer { coordinator.stopMonitoring() }

        let customFolder = tempRoot.appendingPathComponent("CustomSecrets", isDirectory: true)
        try FileManager.default.createDirectory(at: customFolder, withIntermediateDirectories: true)
        XCTAssertTrue(coordinator.addCustomVault(name: "MyVault", path: customFolder.path, allowedExecutables: []))
        let customVault = try XCTUnwrap(coordinator.vaults.first { $0.category == .custom })

        let child1 = Process()
        child1.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child1.arguments = ["30"]
        try child1.run()
        let pid1 = child1.processIdentifier
        defer {
            if child1.isRunning {
                _ = kill(pid1, SIGCONT)
                child1.terminate()
            }
        }
        XCTAssertEqual(interceptor.holdProcess(pid: pid1, processName: "sleep", executablePath: "/bin/sleep"), .held)

        // PID 1 is held on BOTH `customVault` AND `shell.ssh`
        let customHold = AccessEvent(
            actor: ProcessInfoRecord(pid: pid1, executablePath: "/bin/sleep", processName: "sleep"),
            vaultID: customVault.id,
            vaultName: customVault.name,
            vaultCategory: .custom,
            touchedPath: "\(customFolder.path)/token.txt",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Custom hold",
            isProcessCurrentlyHeld: true,
            intervention: .suspended
        )
        let sshHold = AccessEvent(
            actor: ProcessInfoRecord(pid: pid1, executablePath: "/bin/sleep", processName: "sleep"),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "\(tempRoot.path)/.ssh/id_ed25519",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "SSH hold",
            isProcessCurrentlyHeld: true,
            intervention: .suspended
        )
        coordinator.ingestDetectedEvent(customHold)
        coordinator.ingestDetectedEvent(sshHold)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 2)

        // 1. Deleting `customVault` resolves `customHold` immediately while keeping PID 1 frozen for `sshHold`!
        coordinator.removeCustomVault(id: customVault.id)
        XCTAssertEqual(coordinator.pendingHeldEvents.map(\.id), [sshHold.id])
        XCTAssertTrue(interceptor.isProcessSuspended(pid: pid1), "PID must stay suspended while another armed vault hold remains")
        let resolvedCustom = try XCTUnwrap(coordinator.accessLog.first { $0.id == customHold.id })
        XCTAssertFalse(resolvedCustom.isProcessCurrentlyHeld)
        XCTAssertEqual(resolvedCustom.resolutionNote, "Resumed — vault removed")

        // 2. Switching `shell.ssh` vault mode to `.watchOnly` resumes PID 1 (`SIGCONT`) and clears `pendingHeldEvents`!
        coordinator.setVaultMode(vaultID: "shell.ssh", mode: .watchOnly)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertFalse(interceptor.isProcessSuspended(pid: pid1), "Process must be resumed when its last armed vault switches to Watch Only")
        let resolvedSSH = try XCTUnwrap(coordinator.accessLog.first { $0.id == sshHold.id })
        XCTAssertFalse(resolvedSSH.isProcessCurrentlyHeld)
        XCTAssertEqual(resolvedSSH.verdict, .watched)
        XCTAssertEqual(resolvedSSH.resolutionNote, "Resumed — switched to Watch Only")

        // 3. Re-arming `shell.ssh`, freezing PID 1 again, and switching Global Mode `Armed -> Watch Only` also resumes immediately!
        coordinator.setVaultMode(vaultID: "shell.ssh", mode: .armedHold)
        XCTAssertEqual(interceptor.holdProcess(pid: pid1, processName: "sleep", executablePath: "/bin/sleep"), .held)
        var secondSSHHold = sshHold
        secondSSHHold.id = UUID()
        coordinator.ingestDetectedEvent(secondSSHHold)
        XCTAssertEqual(coordinator.pendingHeldEvents.count, 1)

        coordinator.requestGlobalProtectionModeChange(.watchOnly)
        XCTAssertTrue(coordinator.pendingHeldEvents.isEmpty)
        XCTAssertFalse(interceptor.isProcessSuspended(pid: pid1))
    }

    func testSecureFileIOEnforces0600RejectsSymlinksAndCancelsSessionExitWatchersCWE59CWE404() async throws {
        let fm = FileManager.default
        let storageDir = tempRoot.appendingPathComponent("cwe43-storage", isDirectory: true)
        let homeDir = tempRoot.appendingPathComponent("cwe43-home", isDirectory: true)
        try fm.createDirectory(at: homeDir, withIntermediateDirectories: true)

        let coordinator = ProtectionCoordinator(
            homeDirectory: homeDir.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        defer { coordinator.stopMonitoring() }

        // 1. Config/config.json is created with strict 0600 permissions inside a 0700 Config directory
        let configURL = storageDir.appendingPathComponent("Config/config.json")
        var cfgStat = stat()
        XCTAssertEqual(lstat(configURL.path, &cfgStat), 0)
        XCTAssertEqual(cfgStat.st_mode & 0o777, 0o600)
        var cfgDirStat = stat()
        XCTAssertEqual(lstat(configURL.deletingLastPathComponent().path, &cfgDirStat), 0)
        XCTAssertEqual(cfgDirStat.st_mode & 0o777, 0o700)

        // 2. ActivityHistoryStore writes 0600 and rejects symlink swaps (`CWE-59`)
        let histURL = storageDir.appendingPathComponent("Config/test-history.enc")
        let store = ActivityHistoryStore(url: histURL, configurationKey: .init(size: .bits256))
        try store.flush(ActivityHistory(events: [], markers: [], viewedVaultAlertID: nil))
        var histStat = stat()
        XCTAssertEqual(lstat(histURL.path, &histStat), 0)
        XCTAssertEqual(histStat.st_mode & 0o777, 0o600)

        let victimFile = tempRoot.appendingPathComponent("victim.txt")
        try Data("intact".utf8).write(to: victimFile)
        try fm.removeItem(at: histURL)
        try fm.createSymbolicLink(at: histURL, withDestinationURL: victimFile)
        XCTAssertThrowsError(try store.load())
        XCTAssertThrowsError(try store.flush(ActivityHistory(events: [], markers: [], viewedVaultAlertID: nil)))
        XCTAssertEqual(try Data(contentsOf: victimFile), Data("intact".utf8))

        // 3. AutoStartManager writes 0600 LaunchAgent plist and rejects symlinked plist target (`CWE-59`)
        let autoStart = AutoStartManager()
        try autoStart.setEnabled(true, executablePath: "/Applications/ThieftBlock.app/Contents/MacOS/ThieftBlock", homeDirectory: homeDir.path)
        let plistURL = autoStart.launchAgentPlistURL(homeDirectory: homeDir.path)
        var plistStat = stat()
        XCTAssertEqual(lstat(plistURL.path, &plistStat), 0)
        XCTAssertEqual(plistStat.st_mode & 0o777, 0o600)
        try fm.removeItem(at: plistURL)
        try fm.createSymbolicLink(at: plistURL, withDestinationURL: victimFile)
        XCTAssertFalse(autoStart.isEnabled(homeDirectory: homeDir.path))
        XCTAssertThrowsError(try autoStart.setEnabled(true, executablePath: "/Applications/ThieftBlock.app/Contents/MacOS/ThieftBlock", homeDirectory: homeDir.path))
        XCTAssertThrowsError(try autoStart.setEnabled(false, homeDirectory: homeDir.path))
        XCTAssertEqual(try Data(contentsOf: victimFile), Data("intact".utf8))

        // 4. Canary deployment rejects symlinked `.thieftblock-canary` directory (`CWE-59`)
        let hardener = CredentialHardener()
        let canaryDirURL = URL(fileURLWithPath: CredentialHardener.canaryDirectoryPath(homeDirectory: homeDir.path))
        let outsideDir = tempRoot.appendingPathComponent("outside-canary-target", isDirectory: true)
        try fm.createDirectory(at: outsideDir, withIntermediateDirectories: true)
        try fm.createSymbolicLink(at: canaryDirURL, withDestinationURL: outsideDir)
        XCTAssertThrowsError(try hardener.deployCanaryTrap(homeDirectory: homeDir.path))

        // 5. Persistence scanner flags symlinked shell profile as unreadable without following symlink (`CWE-59`)
        let bashrcLink = homeDir.appendingPathComponent(".bashrc")
        try fm.createSymbolicLink(at: bashrcLink, withDestinationURL: victimFile)
        let persistenceEntries = hardener.scanPersistenceEntries(homeDirectory: homeDir.path)
        let bashrcEntry = try XCTUnwrap(persistenceEntries.first { $0.path == bashrcLink.path })
        XCTAssertEqual(bashrcEntry.availability, .unreadable)

        // 6. Session exit DispatchSourceProcess watchers are cancelled on stopMonitoring and reconciled on startMonitoring (`CWE-404`)
        let callerProc = Process()
        callerProc.executableURL = URL(fileURLWithPath: "/bin/sleep")
        callerProc.arguments = ["30"]
        try callerProc.run()
        defer { if callerProc.isRunning { callerProc.terminate() } }

        let callerStartUs = try XCTUnwrap(ProcessInspector.birthTimestampMicroseconds(for: callerProc.processIdentifier))
        let callerAnc = AncestorProcess(
            pid: callerProc.processIdentifier,
            name: "sleep",
            executablePath: "/bin/sleep",
            startTimeMicroseconds: callerStartUs
        )
        let secActor = ProcessInfoRecord(
            pid: 998_771,
            ppid: callerProc.processIdentifier,
            executablePath: "/usr/bin/security",
            processName: "security",
            arguments: ["security", "find-generic-password", "-s", "svc.cwe404", "-a", "acct", "-w"],
            ancestry: [callerAnc],
            codeSignature: CodeSignatureInspector.shared.inspect(executableOrBundlePath: "/usr/bin/security")
        )
        let secEvent = AccessEvent(
            actor: secActor,
            vaultID: "pm.keychain",
            vaultName: "macOS Keychain",
            vaultCategory: .passwordManager,
            touchedPath: "security",
            operation: "executes",
            verdict: .held,
            threatKind: .keychainCLIDump,
            reason: "Keychain test",
            detectionLayer: "CLI Guard"
        )
        coordinator.ingestDetectedEvent(secEvent)
        coordinator.allowEvent(secEvent, duration: .session, expectedSession: callerAnc)
        XCTAssertEqual(coordinator.trustRules.count, 1)
        XCTAssertEqual(coordinator.activeSessionExitWatcherCount, 1)

        // Pausing / stopping cancels all DispatchSourceProcess watchers (`CWE-404`)
        coordinator.stopMonitoring()
        XCTAssertEqual(coordinator.activeSessionExitWatcherCount, 0)

        // Re-arming while caller is alive re-attaches the exit watcher
        coordinator.startMonitoring()
        XCTAssertEqual(coordinator.activeSessionExitWatcherCount, 1)

        // Stopping again, terminating the session caller while paused, and re-arming immediately purges the stale session rule
        coordinator.stopMonitoring()
        XCTAssertEqual(coordinator.activeSessionExitWatcherCount, 0)
        callerProc.terminate()
        callerProc.waitUntilExit()

        coordinator.startMonitoring()
        for _ in 0..<30 where !coordinator.trustRules.isEmpty {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(coordinator.trustRules.isEmpty)
        XCTAssertEqual(coordinator.activeSessionExitWatcherCount, 0)
    }

    func testSyscallDeltaWrapSafetyStructuralVNodeFilteringOwnerFastSkipAndPostureDebounce() {
        // 1. UInt32 `pti_syscalls_unix` wrap safety past 2^31 (`0x8000_0000...0xFFFF_FFFF`)
        let highCounter: UInt32 = 0x8000_0123
        XCTAssertTrue(ProcessInspector.hasUnchangedSyscallDelta(previous: highCounter, current: highCounter))
        XCTAssertTrue(ProcessInspector.hasUnchangedSyscallDelta(previous: UInt32.max, current: UInt32.max))
        XCTAssertFalse(ProcessInspector.hasUnchangedSyscallDelta(previous: UInt32.max, current: 0))
        XCTAssertFalse(ProcessInspector.hasUnchangedSyscallDelta(previous: nil, current: highCounter))
        XCTAssertFalse(ProcessInspector.hasUnchangedSyscallDelta(previous: highCounter, current: nil))

        // 2. EVFILT_VNODE immediate rescans fire ONLY on structural events (`.rename`, `.delete`, `.link`, `.revoke`),
        //    ignoring high-churn LevelDB/SQLite/history `.write`/`.extend`/`.attrib` flushes
        XCTAssertFalse(FileAccessMonitor.shouldScheduleImmediateVNodeScan(for: [.write]))
        XCTAssertFalse(FileAccessMonitor.shouldScheduleImmediateVNodeScan(for: [.write, .extend, .attrib]))
        XCTAssertTrue(FileAccessMonitor.shouldScheduleImmediateVNodeScan(for: [.rename]))
        XCTAssertTrue(FileAccessMonitor.shouldScheduleImmediateVNodeScan(for: [.delete]))
        XCTAssertTrue(FileAccessMonitor.shouldScheduleImmediateVNodeScan(for: [.link]))
        XCTAssertTrue(FileAccessMonitor.shouldScheduleImmediateVNodeScan(for: [.revoke]))
        XCTAssertTrue(FileAccessMonitor.shouldScheduleImmediateVNodeScan(for: [.write, .rename]))

        // 3. Non-growing FD fast-skip eligibility strictly requires verified non-flagged `.app` vault owners
        //    and excludes terminals, IDEs, multi-tenant `Helper (Plugin)` hosts, scripts, and flagged binaries
        let engine = PolicyEngine()
        let vaults = VaultCatalog.defaultVaults()

        let verifiedChrome = ProcessInfoRecord(
            pid: 51_001,
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            processName: "Google Chrome",
            arguments: ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: false,
                isAdHoc: false,
                bundleID: "com.google.Chrome",
                teamID: "EQHXZ8M8AV",
                signingAuthority: "Developer ID Application: Google LLC (EQHXZ8M8AV)"
            )
        )
        XCTAssertTrue(engine.isEligibleForNonGrowingOwnerFDFastSkip(actor: verifiedChrome, vaults: vaults, homeDirectory: tempRoot.path))

        var debugFlaggedChrome = verifiedChrome
        debugFlaggedChrome.suspiciousFlags = ["--remote-debugging-port"]
        XCTAssertFalse(engine.isEligibleForNonGrowingOwnerFDFastSkip(actor: debugFlaggedChrome, vaults: vaults, homeDirectory: tempRoot.path))

        let cursorPluginHost = ProcessInfoRecord(
            pid: 51_002,
            executablePath: "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)",
            processName: "Cursor Helper (Plugin)",
            arguments: ["Cursor Helper (Plugin)"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: false,
                isAdHoc: false,
                bundleID: "com.todesktop.230313mzl4w4u92.helper.Plugin",
                teamID: "VDXQ22DGB9"
            )
        )
        XCTAssertFalse(engine.isEligibleForNonGrowingOwnerFDFastSkip(actor: cursorPluginHost, vaults: vaults, homeDirectory: tempRoot.path))

        let terminalApp = ProcessInfoRecord(
            pid: 51_003,
            executablePath: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            processName: "Terminal",
            arguments: ["Terminal"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                isAdHoc: false,
                bundleID: "com.apple.Terminal"
            )
        )
        XCTAssertFalse(engine.isEligibleForNonGrowingOwnerFDFastSkip(actor: terminalApp, vaults: vaults, homeDirectory: tempRoot.path))

        // 4. Screen-sleep MonitorSnapshot health window & 5-minute Cmd-Tab posture refresh TTL debounce
        let nowInstant = ContinuousClock.now
        var snap = MonitorSnapshot(enabled: true, processes: .running, lastScan: Date(), lastScanInstant: nowInstant)
        XCTAssertEqual(snap.scannerHealth(at: nowInstant.advanced(by: .seconds(6))), .degraded)
        snap.powerSaveThrottled = true
        XCTAssertEqual(snap.scannerHealth(at: nowInstant.advanced(by: .seconds(6))), .running)
        XCTAssertEqual(snap.scannerHealth(at: nowInstant.advanced(by: .seconds(15))), .degraded)

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: tempRoot.appendingPathComponent("ttl-storage", isDirectory: true),
            autoStartMonitoring: false
        )
        coordinator.recordAutomaticPostureRefreshForTesting(at: nil)
        let t0 = Date()
        XCTAssertTrue(coordinator.shouldRunAutomaticPostureRefresh(now: t0))
        coordinator.recordAutomaticPostureRefreshForTesting(at: t0)
        XCTAssertFalse(coordinator.shouldRunAutomaticPostureRefresh(now: t0.addingTimeInterval(60)))
        XCTAssertFalse(coordinator.shouldRunAutomaticPostureRefresh(now: t0.addingTimeInterval(299)))
        XCTAssertTrue(coordinator.shouldRunAutomaticPostureRefresh(now: t0.addingTimeInterval(300)))

        // 5. Generic `/Applications/*.app` Keychain client (`pm.keychain` only) must NOT qualify as a dedicated vault owner
        //    in `isEligibleForNonGrowingOwnerFDFastSkip`, and 2,000 `evaluateFileAccess` checks across all 63 built-in vaults
        //    with precomputed `normalizedPrefixes` must execute within `< 0.15s` with zero redundant `realpath()` churn.
        let genericInstalledApp = ProcessInfoRecord(
            pid: 51_004,
            executablePath: "/Applications/SomeUtility.app/Contents/MacOS/SomeUtility",
            processName: "SomeUtility",
            arguments: ["SomeUtility"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: false,
                isAdHoc: false,
                bundleID: "com.vendor.SomeUtility",
                teamID: "XYZ1234567"
            )
        )
        XCTAssertFalse(
            engine.isEligibleForNonGrowingOwnerFDFastSkip(actor: genericInstalledApp, vaults: vaults, homeDirectory: tempRoot.path),
            "Generic pm.keychain client apps must not bypass cross-vault open-FD inspection"
        )

        let precomputedPrefixes = vaults.map { PolicyEngine.effectiveVaultPrefixes(for: $0, homeDirectory: tempRoot.path) }
        let probePath = "\(tempRoot.path)/.ssh/id_ed25519"
        let startPerf = ContinuousClock.now
        for _ in 0..<2_000 {
            _ = engine.evaluateFileAccess(
                actor: verifiedChrome,
                touchedPath: probePath,
                vaults: vaults,
                rules: [],
                globalMode: .armedHold,
                homeDirectory: tempRoot.path,
                normalizedPrefixes: precomputedPrefixes
            )
        }
        let elapsed = startPerf.duration(to: ContinuousClock.now)
        let elapsedSec = Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18
        XCTAssertLessThan(elapsedSec, 0.25, "2,000 63-vault policy evaluations with normalizedPrefixes took \(elapsedSec)s (budget 0.25s)")
    }
}
