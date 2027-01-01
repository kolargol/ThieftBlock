import Foundation
import XCTest
@testable import ThieftBlock

@MainActor
final class AgentProtectionTests: XCTestCase {
    private var tempRoot: URL!
    private var tempHome: URL!
    private var storageDir: URL!
    private var workspaceADir: URL!
    private var workspaceBDir: URL!
    private var personalDocsDir: URL!
    private var sshDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        let fm = FileManager.default
        tempRoot = fm.temporaryDirectory.appendingPathComponent("tb-agent-tests-\(UUID().uuidString)", isDirectory: true)
        tempHome = tempRoot.appendingPathComponent("home", isDirectory: true)
        storageDir = tempRoot.appendingPathComponent("storage", isDirectory: true)
        workspaceADir = tempHome.appendingPathComponent("Work/repo-alpha", isDirectory: true)
        workspaceBDir = tempHome.appendingPathComponent("Work/repo-beta", isDirectory: true)
        personalDocsDir = tempHome.appendingPathComponent("Documents", isDirectory: true)
        sshDir = tempHome.appendingPathComponent(".ssh", isDirectory: true)

        for dir in [tempHome!, storageDir!, workspaceADir!, workspaceBDir!, personalDocsDir!, sshDir!] {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        try Data("# Repo Alpha\n".utf8).write(to: workspaceADir.appendingPathComponent("README.md"))
        try Data("SECRET_BETA=1\n".utf8).write(to: workspaceBDir.appendingPathComponent("config.swift"))
        try Data("Personal tax notes\n".utf8).write(to: personalDocsDir.appendingPathComponent("taxes.txt"))
        try Data("PRIVATE KEY MATERIAL\n".utf8).write(to: sshDir.appendingPathComponent("id_ed25519"))
    }

    override func tearDownWithError() throws {
        LocalizationManager.shared.setPreference(.system)
        if let tempRoot {
            try? FileManager.default.removeItem(at: tempRoot)
        }
        try super.tearDownWithError()
    }

    private func appleSigned(_ bundleID: String = "com.apple.tool") -> CodeSignatureSummary {
        CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: true,
            isAdHoc: false,
            bundleID: bundleID,
            cdHash: "apple-\(bundleID)"
        )
    }

    private func adHocSigned(_ hash: String) -> CodeSignatureSummary {
        CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: false,
            isAdHoc: true,
            cdHash: hash
        )
    }

    func testInterpreterOptionsEndAtEntrypoint() {
        XCTAssertEqual(ProcessInspector.extractInterpreterEntrypoint(from: ["node", "/project/task.js", "-p", "x"]), "/project/task.js")
        XCTAssertNil(ProcessInspector.extractInterpreterEntrypoint(from: ["node", "--eval=x", "/project/task.js"]))
    }

    func testActivityAgentSearchRefreshesAfterLanguageChange() async {
        let actor = ProcessInfoRecord(pid: 100, executablePath: "/opt/homebrew/bin/claude", startTimeMicroseconds: 500)
        let events = (0..<1_000).map { i in
            AccessEvent(actor: actor, vaultID: "project", vaultName: "Project", vaultCategory: .agentWorkspace,
                        touchedPath: "/project/file\(i)", verdict: .watched, threatKind: .unauthorizedVaultAccess, reason: "Observed")
        }
        let timeline = ActivityTimeline()
        var query = ActivityQuery(revision: 1)
        _ = await timeline.page(for: query, events: events, markers: [])
        query.searchQuery = "coding assis"
        let start = ContinuousClock.now
        let first = await timeline.page(for: query, events: events, markers: [])
        let loaded = ContinuousClock.now
        query.searchQuery = "coding assistant"
        let next = await timeline.page(for: query, events: events, markers: [])
        print("AGENT 1k search: first \(start.duration(to: loaded)), next \(loaded.duration(to: .now))")
        XCTAssertEqual(first.positions.count, events.count)
        XCTAssertEqual(next.positions.count, events.count)
        query.lang = .polish
        let changed = await timeline.page(for: query, events: events, markers: [])
        XCTAssertTrue(changed.positions.isEmpty)
    }

    func testWorkspaceWatcherRejectsReplacementLinkAndRecoversWhenRestored() async throws {
        let c = ProtectionCoordinator(homeDirectory: tempHome.path, storageDirectory: storageDir, autoStartMonitoring: false)
        let workspace = try XCTUnwrap(c.addAgentWorkspace(name: "Alpha", path: workspaceADir.path))
        let monitor = FileAccessMonitor()
        let fm = FileManager.default
        let moved = tempHome.appendingPathComponent("moved")
        try fm.moveItem(at: workspaceADir, to: moved)
        try fm.createSymbolicLink(at: workspaceADir, withDestinationURL: personalDocsDir)
        monitor.start(vaults: [workspace], homeDirectory: tempHome.path) { _, _, _, _, _, _, _, _ in true }
        defer { monitor.stop() }
        for _ in 0..<30 where monitor.snapshot().unavailableWatchers == 0 {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertEqual(monitor.snapshot().watcherCount, 0)
        XCTAssertEqual(monitor.snapshot().unavailableWatchers, 1)
        try fm.removeItem(at: workspaceADir)
        try fm.moveItem(at: moved, to: workspaceADir)
        for _ in 0..<30 where monitor.snapshot().watcherCount == 0 {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertEqual(monitor.snapshot().watcherCount, 1)
        XCTAssertEqual(monitor.snapshot().unavailableWatchers, 0)
    }

    func testReplacedWorkspaceRootDoesNotAdoptUnrelatedDirectory() throws {
        let c = ProtectionCoordinator(homeDirectory: tempHome.path, storageDirectory: storageDir, autoStartMonitoring: false)
        let workspace = try XCTUnwrap(c.addAgentWorkspace(name: "Alpha", path: workspaceADir.path, mode: .armedHold))
        let fm = FileManager.default
        try fm.moveItem(at: workspaceADir, to: tempHome.appendingPathComponent("old"))
        try fm.createSymbolicLink(at: workspaceADir, withDestinationURL: personalDocsDir)
        let file = personalDocsDir.appendingPathComponent("taxes.txt").resolvingSymlinksInPath().path
        let engine = PolicyEngine()
        let prefixes = PolicyEngine.effectiveVaultPrefixes(for: workspace, homeDirectory: tempHome.path)
        XCTAssertEqual(prefixes, workspace.monitoredPaths)
        XCTAssertNil(engine.matchingVault(forPath: file, in: [workspace], homeDirectory: tempHome.path))
        XCTAssertNil(engine.matchingVault(forPath: file, in: [workspace], homeDirectory: tempHome.path,
                                          normalizedPrefixes: [prefixes]))
        let linked = workspaceADir.appendingPathComponent("taxes.txt").path
        let actor = ProcessInfoRecord(pid: 777000, executablePath: "/bin/cat")
        let decision = engine.evaluateFileAccess(actor: actor, touchedPath: linked, vaults: [workspace],
                                                 rules: [], homeDirectory: tempHome.path)
        XCTAssertEqual(decision?.threatKind, .symlinkOrAliasBypass)
    }

    func testWorkspaceRequiresDirectoryAndResolvedTarget() throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempHome.path, storageDirectory: storageDir, autoStartMonitoring: false)
        XCTAssertNil(coordinator.addAgentWorkspace(name: "File", path: workspaceADir.path + "/README.md"))
        XCTAssertNil(coordinator.addAgentWorkspace(name: "Absent", path: workspaceADir.path + "/absent"))
        let link = workspaceADir.appendingPathComponent("linked")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: personalDocsDir)
        let root = try XCTUnwrap(AgentWorkspacePathPolicy.canonicalPath(for: workspaceADir.path))
        XCTAssertFalse(AgentWorkspacePathPolicy.isStrictlyInsideWorkspace(
            touchedPath: link.path + "/../Documents/taxes.txt", canonicalWorkspaceRoot: root))
        XCTAssertFalse(AgentWorkspacePathPolicy.isStrictlyInsideWorkspace(
            touchedPath: workspaceADir.path + "/absent", canonicalWorkspaceRoot: root))
    }

    func testUnattributedTimedTaskRequiresSameSessionAndSignedTool() throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempHome.path, storageDirectory: storageDir, autoStartMonitoring: false)
        let vault = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Project", path: workspaceADir.path))
        var signature = appleSigned("org.example.tool")
        signature.isApplePlatformBinary = false
        signature.teamID = "EXAMPLETEAM"
        var tool = ProcessInfoRecord(pid: 401, ppid: 400, executablePath: "/opt/tool", ancestry: [
            AncestorProcess(pid: 400, name: "zsh", executablePath: "/bin/zsh", startTimeMicroseconds: 100)
        ], codeSignature: signature, startTimeMicroseconds: 200)
        let path = workspaceADir.path + "/README.md"
        let event = AccessEvent(actor: tool, vaultID: vault.id, vaultName: vault.name, vaultCategory: .agentWorkspace,
                                touchedPath: path, verdict: .watched, threatKind: .unauthorizedVaultAccess, reason: "Observed")
        coordinator.allowEvent(event, duration: .fiveMinutes)
        let rule = try XCTUnwrap(coordinator.trustRules.first)
        func matches(_ actor: ProcessInfoRecord) -> Bool {
            rule.matches(actor: actor, targetVaultID: vault.id, touchedPath: path)
        }
        XCTAssertTrue(matches(tool))
        tool.executablePath = "/different/tool"
        XCTAssertFalse(matches(tool))
        tool.executablePath = "/opt/tool"
        tool.codeSignature.cdHash = "updated"
        XCTAssertFalse(matches(tool))
        tool.codeSignature = signature
        tool.ancestry[0].startTimeMicroseconds = 101
        XCTAssertFalse(matches(tool))
    }

    // MARK: - 1. Role Separation Across Agent Categories

    func testRoleSeparationForCodingAssistantsIDEAgentsLocalAgentsAndMCPServers() {
        // 1) Coding Assistant inside IDE integrated terminal: Cursor -> zsh -> claude -> git
        let claudeGit = ProcessInfoRecord(
            pid: 3104,
            ppid: 3103,
            executablePath: "/usr/bin/git",
            processName: "git",
            arguments: ["git", "status"],
            ancestry: [
                AncestorProcess(pid: 3100, name: "Cursor", executablePath: "/Applications/Cursor.app/Contents/MacOS/Cursor", startTimeMicroseconds: 100_001),
                AncestorProcess(pid: 3102, name: "zsh", executablePath: "/bin/zsh", startTimeMicroseconds: 100_002, isInteractiveShell: true),
                AncestorProcess(pid: 3103, name: "node", executablePath: "/opt/homebrew/bin/node", scriptPath: "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js", startTimeMicroseconds: 100_003)
            ],
            codeSignature: appleSigned("com.apple.git"),
            startTimeMicroseconds: 100_004
        )
        let attrCoding = AgentAttribution.analyze(claudeGit)
        XCTAssertEqual(attrCoding.application?.name, "Cursor")
        XCTAssertEqual(attrCoding.application?.pid, 3100)
        XCTAssertNil(attrCoding.pluginHost)
        XCTAssertEqual(attrCoding.terminal?.name, "zsh")
        XCTAssertEqual(attrCoding.terminal?.pid, 3102)
        XCTAssertEqual(attrCoding.child.name, "git")
        XCTAssertEqual(attrCoding.child.pid, 3104)
        if case .identified(let category, let name, let coord) = attrCoding.agentState {
            XCTAssertEqual(category, .codingAssistant)
            XCTAssertEqual(name, "Claude Code")
            XCTAssertEqual(coord.pid, 3103)
        } else {
            XCTFail("Expected identified coding assistant, got \(attrCoding.agentState)")
        }

        // 2) MCP Server spawned by Claude Desktop: innermost MCP server wins over outer desktop app
        let mcpCat = ProcessInfoRecord(
            pid: 4102,
            ppid: 4101,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", "README.md"],
            ancestry: [
                AncestorProcess(pid: 4100, name: "Claude", executablePath: "/Applications/Claude.app/Contents/MacOS/Claude", startTimeMicroseconds: 200_001),
                AncestorProcess(pid: 4101, name: "node", executablePath: "/opt/homebrew/bin/node", scriptPath: "/opt/homebrew/lib/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js", startTimeMicroseconds: 200_002)
            ],
            codeSignature: appleSigned("com.apple.cat"),
            startTimeMicroseconds: 200_003
        )
        let attrMCP = AgentAttribution.analyze(mcpCat)
        XCTAssertEqual(attrMCP.application?.name, "Claude")
        if case .identified(let category, let name, let coord) = attrMCP.agentState {
            XCTAssertEqual(category, .mcpServer)
            XCTAssertEqual(name, "MCP (filesystem)")
            XCTAssertEqual(coord.pid, 4101)
        } else {
            XCTFail("Expected MCP server attribution, got \(attrMCP.agentState)")
        }

        // 3) Dedicated IDE Agent extension worker under VS Code Plugin Host
        let clineRg = ProcessInfoRecord(
            pid: 5103,
            ppid: 5102,
            executablePath: "/opt/homebrew/bin/rg",
            processName: "rg",
            arguments: ["rg", "TODO"],
            ancestry: [
                AncestorProcess(pid: 5100, name: "Electron", executablePath: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron", startTimeMicroseconds: 300_001),
                AncestorProcess(pid: 5101, name: "Code Helper (Plugin)", executablePath: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", startTimeMicroseconds: 300_002),
                AncestorProcess(pid: 5102, name: "node", executablePath: "/opt/homebrew/bin/node", scriptPath: "/Users/test/.vscode/extensions/saoudrizwan.claude-dev-3.4.0/dist/worker.js", startTimeMicroseconds: 300_003)
            ],
            codeSignature: adHocSigned("hash-rg"),
            startTimeMicroseconds: 300_004
        )
        let attrIDE = AgentAttribution.analyze(clineRg)
        XCTAssertEqual(attrIDE.application?.name, "Visual Studio Code")
        XCTAssertEqual(attrIDE.pluginHost?.name, "Code Helper (Plugin)")
        XCTAssertEqual(attrIDE.pluginHost?.isSharedHost, true)
        if case .identified(let category, let name, let coord) = attrIDE.agentState {
            XCTAssertEqual(category, .ideAgent)
            XCTAssertEqual(name, "Cline")
            XCTAssertEqual(coord.pid, 5102)
        } else {
            XCTFail("Expected dedicated IDE agent attribution, got \(attrIDE.agentState)")
        }

        // 4) Local Agent runtime (`ollama`)
        let ollama = ProcessInfoRecord(
            pid: 6100,
            ppid: 1,
            executablePath: "/opt/homebrew/bin/ollama",
            processName: "ollama",
            arguments: ["ollama", "serve"],
            ancestry: [],
            codeSignature: adHocSigned("hash-ollama"),
            startTimeMicroseconds: 400_001
        )
        let attrLocal = AgentAttribution.analyze(ollama)
        if case .identified(let category, let name, _) = attrLocal.agentState {
            XCTAssertEqual(category, .localAgent)
            XCTAssertEqual(name, "Ollama")
        } else {
            XCTFail("Expected local agent attribution, got \(attrLocal.agentState)")
        }
    }

    // MARK: - 2. Workspace Isolation (Unrelated Repos, Personal Files, Credentials & Nested Custom Secrets)

    func testWorkspaceGrantDoesNotAuthorizeUnrelatedRepositoriesPersonalFilesOrCredentials() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        let wsA = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Repo Alpha", path: workspaceADir.path, mode: .armedHold))
        let wsB = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Repo Beta", path: workspaceBDir.path, mode: .armedHold))

        // Also protect a personal file outside workspaces AND a nested `.env.production` secret file INSIDE Repo Alpha
        let personalVaultFile = personalDocsDir.appendingPathComponent("taxes.txt").path
        coordinator.addCustomVault(name: "Personal Taxes", path: personalVaultFile, allowedExecutables: [])

        let nestedEnvPath = workspaceADir.appendingPathComponent(".env.production").path
        try Data("STRIPE_LIVE_SECRET=sk_test_example\n".utf8).write(to: URL(fileURLWithPath: nestedEnvPath))
        coordinator.addCustomVault(name: "Alpha Prod Env", path: nestedEnvPath, allowedExecutables: [])

        let claudeAncestry = [
            AncestorProcess(pid: 7001, name: "Terminal", executablePath: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", startTimeMicroseconds: 700_001),
            AncestorProcess(pid: 7002, name: "zsh", executablePath: "/bin/zsh", startTimeMicroseconds: 700_002, isInteractiveShell: true),
            AncestorProcess(pid: 7003, name: "claude", executablePath: "/opt/homebrew/bin/claude", startTimeMicroseconds: 700_003)
        ]

        let rgInAlpha = ProcessInfoRecord(
            pid: 7010,
            ppid: 7003,
            executablePath: "/opt/homebrew/bin/rg",
            processName: "rg",
            arguments: ["rg", "main", workspaceADir.path],
            ancestry: claudeAncestry,
            codeSignature: adHocSigned("hash-rg-1"),
            startTimeMicroseconds: 700_010
        )

        let readmeAlpha = workspaceADir.appendingPathComponent("README.md").path
        let engine = PolicyEngine()
        let now = Date()

        // Before grant: Armed workspace holds the agent tool
        let initialDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: rgInAlpha,
            touchedPath: readmeAlpha,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now
        ))
        XCTAssertEqual(initialDecision.vault.id, wsA.id)
        XCTAssertEqual(initialDecision.verdict, .held)

        // Grant a temporary 15-minute workspace task approval for Repo Alpha
        let heldEvent = AccessEvent(
            actor: rgInAlpha,
            vaultID: wsA.id,
            vaultName: wsA.name,
            vaultCategory: .agentWorkspace,
            touchedPath: readmeAlpha,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: initialDecision.reason,
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(heldEvent)
        coordinator.removeAgentWorkspace(id: wsA.id)
        XCTAssertNotNil(coordinator.workspaceActionError)
        XCTAssertTrue(coordinator.agentWorkspaces.contains { $0.id == wsA.id })
        coordinator.allowEvent(heldEvent, duration: .fifteenMinutes)
        XCTAssertEqual(coordinator.trustRules.count, 1)
        XCTAssertNotNil(coordinator.trustRules[0].workspaceScope)

        // 1) Descendant tool (`cat`) of the same Claude Code generation reading inside Repo Alpha IS allowed
        let catInAlpha = ProcessInfoRecord(
            pid: 7011,
            ppid: 7003,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", readmeAlpha],
            ancestry: claudeAncestry,
            codeSignature: appleSigned("com.apple.cat"),
            startTimeMicroseconds: 700_011
        )
        let allowedAlpha = try XCTUnwrap(engine.evaluateFileAccess(
            actor: catInAlpha,
            touchedPath: readmeAlpha,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now.addingTimeInterval(60)
        ))
        XCTAssertEqual(allowedAlpha.verdict, .allowed)
        XCTAssertEqual(allowedAlpha.threatKind, .trustedRule)

        var nested = catInAlpha
        nested.ancestry.append(AncestorProcess(pid: 7004, name: "codex", executablePath: "/opt/codex", startTimeMicroseconds: 700_004))
        nested.ppid = 7004
        XCTAssertFalse(coordinator.trustRules[0].matches(actor: nested, targetVaultID: wsA.id, touchedPath: readmeAlpha))

        // 2) Same Claude Code session reading unrelated repository Repo Beta is NOT authorized
        let betaFile = workspaceBDir.appendingPathComponent("config.swift").path
        let betaDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: catInAlpha,
            touchedPath: betaFile,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now.addingTimeInterval(60)
        ))
        XCTAssertEqual(betaDecision.vault.id, wsB.id)
        XCTAssertEqual(betaDecision.verdict, .held)

        // 3) Same Claude Code session reading personal protected file is NOT authorized
        let personalDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: catInAlpha,
            touchedPath: personalVaultFile,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now.addingTimeInterval(60)
        ))
        XCTAssertEqual(personalDecision.verdict, .held)

        // 4) Same Claude Code session reading SSH private key or Keychain CLI is NOT authorized
        let sshKeyPath = sshDir.appendingPathComponent("id_ed25519").path
        let sshDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: catInAlpha,
            touchedPath: sshKeyPath,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now.addingTimeInterval(60)
        ))
        XCTAssertEqual(sshDecision.vault.id, "shell.ssh")
        XCTAssertEqual(sshDecision.verdict, .held)

        let secDump = ProcessInfoRecord(
            pid: 7012,
            ppid: 7003,
            executablePath: "/usr/bin/security",
            processName: "security",
            arguments: ["security", "find-generic-password", "-w", "-s", "Chrome Safe Storage"],
            ancestry: claudeAncestry,
            codeSignature: appleSigned("com.apple.security"),
            startTimeMicroseconds: 700_012
        )
        let keychainDecision = try XCTUnwrap(engine.evaluateCommandLineThreat(
            actor: secDump,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            now: now.addingTimeInterval(60)
        ))
        XCTAssertEqual(keychainDecision.verdict, .held)

        // 5) Nested custom secret `.env.production` INSIDE Repo Alpha overrides workspace boundary and is NOT authorized
        let nestedEnvDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: catInAlpha,
            touchedPath: nestedEnvPath,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now.addingTimeInterval(60)
        ))
        XCTAssertEqual(nestedEnvDecision.vault.category, .custom)
        XCTAssertEqual(nestedEnvDecision.verdict, .held)
    }

    // MARK: - 3. Shared IDE Helpers (Unknown Attribution, No Sibling Tool Bleed, Generation Pinning)

    func testSharedIDEHelperShowsUnknownAttributionAndDoesNotAuthorizeSiblingToolsOrRestartedHost() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        let wsA = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Repo Alpha", path: workspaceADir.path, mode: .armedHold))
        let readmeAlpha = workspaceADir.appendingPathComponent("README.md").path

        let sharedHostAncestry: (UInt64) -> [AncestorProcess] = { hostBirth in
            [
                AncestorProcess(
                    pid: 8100,
                    name: "Electron",
                    executablePath: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
                    startTimeMicroseconds: 800_001
                ),
                AncestorProcess(
                    pid: 8101,
                    name: "Code Helper (Plugin)",
                    executablePath: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
                    startTimeMicroseconds: hostBirth
                )
            ]
        }

        let rgChild = ProcessInfoRecord(
            pid: 8110,
            ppid: 8101,
            executablePath: "/opt/homebrew/bin/rg",
            processName: "rg",
            arguments: ["rg", "needle", readmeAlpha],
            ancestry: sharedHostAncestry(800_002),
            codeSignature: adHocSigned("hash-rg-verified"),
            startTimeMicroseconds: 800_010
        )

        // Must show Unknown attribution (shared plugin host) rather than guessing Copilot/Cline
        let attribution = AgentAttribution.analyze(rgChild)
        XCTAssertEqual(attribution.application?.name, "Visual Studio Code")
        XCTAssertEqual(attribution.pluginHost?.name, "Code Helper (Plugin)")
        XCTAssertTrue(attribution.agentState.isSharedHostWithoutAgentIdentity)
        XCTAssertFalse(attribution.agentState.isIdentifiedAgent)
        XCTAssertTrue(attribution.agentState.displaySummary(lang: .english).contains("Unknown"))
        XCTAssertTrue(attribution.agentState.displaySummary(lang: .polish).contains("Nieznany"))

        let event = AccessEvent(
            actor: rgChild,
            vaultID: wsA.id,
            vaultName: wsA.name,
            vaultCategory: .agentWorkspace,
            touchedPath: readmeAlpha,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Shared plugin host access",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(event)
        coordinator.allowEvent(event, duration: .fifteenMinutes)

        let rule = try XCTUnwrap(coordinator.trustRules.first)
        XCTAssertEqual(rule.workspaceScope?.isSharedHostScope, true)
        XCTAssertEqual(rule.workspaceScope?.allowDescendantToolsOfIdentifiedAgent, false)

        let engine = PolicyEngine()
        let now = Date()

        // Same `rg` binary (`hash-rg-verified`) under the same `Code Helper (Plugin)` generation in Repo Alpha -> allowed
        let rgNext = ProcessInfoRecord(
            pid: 8111,
            ppid: 8101,
            executablePath: "/opt/homebrew/bin/rg",
            processName: "rg",
            arguments: ["rg", "other", readmeAlpha],
            ancestry: sharedHostAncestry(800_002),
            codeSignature: adHocSigned("hash-rg-verified"),
            startTimeMicroseconds: 800_011
        )
        let allowedSameTool = try XCTUnwrap(engine.evaluateFileAccess(
            actor: rgNext,
            touchedPath: readmeAlpha,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now.addingTimeInterval(15)
        ))
        XCTAssertEqual(allowedSameTool.verdict, .allowed)

        // Different tool (`cat`) spawned by another extension inside the SAME `Code Helper (Plugin)` -> NOT authorized!
        let siblingCat = ProcessInfoRecord(
            pid: 8112,
            ppid: 8101,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", readmeAlpha],
            ancestry: sharedHostAncestry(800_002),
            codeSignature: appleSigned("com.apple.cat"),
            startTimeMicroseconds: 800_012
        )
        let siblingDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: siblingCat,
            touchedPath: readmeAlpha,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now.addingTimeInterval(15)
        ))
        XCTAssertEqual(siblingDecision.verdict, .held)

        // Tampered/replaced `rg` binary with different `cdHash` -> NOT authorized!
        let replacedRg = ProcessInfoRecord(
            pid: 8113,
            ppid: 8101,
            executablePath: "/opt/homebrew/bin/rg",
            processName: "rg",
            arguments: ["rg", "other", readmeAlpha],
            ancestry: sharedHostAncestry(800_002),
            codeSignature: adHocSigned("hash-rg-TAMPERED"),
            startTimeMicroseconds: 800_013
        )
        let replacedDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: replacedRg,
            touchedPath: readmeAlpha,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now.addingTimeInterval(15)
        ))
        XCTAssertEqual(replacedDecision.verdict, .held)

        // Same `rg` after `Code Helper (Plugin)` restarts with reused PID 8101 but new birth timestamp -> NOT authorized!
        let restartedHostRg = ProcessInfoRecord(
            pid: 8114,
            ppid: 8101,
            executablePath: "/opt/homebrew/bin/rg",
            processName: "rg",
            arguments: ["rg", "other", readmeAlpha],
            ancestry: sharedHostAncestry(999_999),
            codeSignature: adHocSigned("hash-rg-verified"),
            startTimeMicroseconds: 800_014
        )
        let restartedDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: restartedHostRg,
            touchedPath: readmeAlpha,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now.addingTimeInterval(15)
        ))
        XCTAssertEqual(restartedDecision.verdict, .held)
    }

    // MARK: - 4. Workspace Links (Symlink Escapes vs Intra-Workspace Links)

    func testWorkspaceLinksEscapeDetectionRejectsSymlinksToCredentialsOtherReposAndPersonalFiles() throws {
        let fm = FileManager.default
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        let wsA = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Repo Alpha", path: workspaceADir.path, mode: .armedHold))
        let wsB = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Repo Beta", path: workspaceBDir.path, mode: .armedHold))

        // Create 4 symlinks inside Repo Alpha:
        // 1) Valid intra-workspace symlink -> Repo Alpha/README.md
        let intraLink = workspaceADir.appendingPathComponent("docs-readme-link.md")
        try fm.createSymbolicLink(at: intraLink, withDestinationURL: workspaceADir.appendingPathComponent("README.md"))

        // 2) Escaping symlink -> ~/.ssh/id_ed25519
        let sshLink = workspaceADir.appendingPathComponent("link-to-ssh-key")
        try fm.createSymbolicLink(at: sshLink, withDestinationURL: sshDir.appendingPathComponent("id_ed25519"))

        // 3) Escaping symlink -> Repo Beta/config.swift
        let betaLink = workspaceADir.appendingPathComponent("link-to-beta")
        try fm.createSymbolicLink(at: betaLink, withDestinationURL: workspaceBDir.appendingPathComponent("config.swift"))

        // 4) Escaping symlink -> unlisted personal file ~/Documents/taxes.txt (NOT registered as any vault!)
        let personalLink = workspaceADir.appendingPathComponent("link-to-personal-taxes")
        try fm.createSymbolicLink(at: personalLink, withDestinationURL: personalDocsDir.appendingPathComponent("taxes.txt"))

        let codexAncestry = [
            AncestorProcess(pid: 9100, name: "codex", executablePath: "/opt/homebrew/bin/codex", startTimeMicroseconds: 910_001)
        ]
        let codexCat = ProcessInfoRecord(
            pid: 9105,
            ppid: 9100,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", workspaceADir.appendingPathComponent("README.md").path],
            ancestry: codexAncestry,
            codeSignature: appleSigned("com.apple.cat"),
            startTimeMicroseconds: 910_005
        )

        // Approve Codex CLI for 15 minutes in Repo Alpha
        let baseEvent = AccessEvent(
            actor: codexCat,
            vaultID: wsA.id,
            vaultName: wsA.name,
            vaultCategory: .agentWorkspace,
            touchedPath: workspaceADir.appendingPathComponent("README.md").path,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Codex workspace request",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(baseEvent)
        coordinator.allowEvent(baseEvent, duration: .fifteenMinutes)

        let engine = PolicyEngine()
        let now = Date()

        // 1) Intra-workspace symlink stays inside Repo Alpha -> allowed!
        let intraDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: codexCat,
            touchedPath: intraLink.path,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now
        ))
        XCTAssertEqual(intraDecision.verdict, .allowed)
        XCTAssertEqual(intraDecision.vault.id, wsA.id)

        // 2) Workspace link to `~/.ssh/id_ed25519` routes to `shell.ssh` and blocks as `.symlinkOrAliasBypass`
        let sshEscape = try XCTUnwrap(engine.evaluateFileAccess(
            actor: codexCat,
            touchedPath: sshLink.path,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now
        ))
        XCTAssertEqual(sshEscape.vault.id, "shell.ssh")
        XCTAssertEqual(sshEscape.verdict, .held)
        XCTAssertEqual(sshEscape.threatKind, .symlinkOrAliasBypass)

        // 3) Workspace link to `Repo Beta` routes to `wsB` and blocks as `.symlinkOrAliasBypass`
        let betaEscape = try XCTUnwrap(engine.evaluateFileAccess(
            actor: codexCat,
            touchedPath: betaLink.path,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now
        ))
        XCTAssertEqual(betaEscape.vault.id, wsB.id)
        XCTAssertEqual(betaEscape.verdict, .held)
        XCTAssertEqual(betaEscape.threatKind, .symlinkOrAliasBypass)

        // 4) Workspace link to unlisted `~/Documents/taxes.txt` fails closed as `.symlinkOrAliasBypass`
        let personalEscape = try XCTUnwrap(engine.evaluateFileAccess(
            actor: codexCat,
            touchedPath: personalLink.path,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: now
        ))
        XCTAssertEqual(personalEscape.vault.id, wsA.id)
        XCTAssertEqual(personalEscape.verdict, .held)
        XCTAssertEqual(personalEscape.threatKind, .symlinkOrAliasBypass)

        // Escaping link events cannot be used to mint a timed workspace task rule
        let escapeEvent = AccessEvent(
            actor: codexCat,
            vaultID: wsA.id,
            vaultName: wsA.name,
            vaultCategory: .agentWorkspace,
            touchedPath: personalLink.path,
            verdict: .held,
            threatKind: .symlinkOrAliasBypass,
            reason: personalEscape.reason,
            isProcessCurrentlyHeld: true
        )
        XCTAssertFalse(coordinator.canCreateTimedWorkspaceApproval(for: escapeEvent))
    }

    // MARK: - 5. Ambiguous Ancestry Fails Closed & Never Guesses

    func testAmbiguousAncestryShowsUnknownAndFailsClosedForWorkspaceRules() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        let wsA = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Repo Alpha", path: workspaceADir.path, mode: .armedHold))
        let readmeAlpha = workspaceADir.appendingPathComponent("README.md").path

        // Case A: Parent exited before inspection (`ppid = 4444`, empty `ancestry`)
        let orphanedChild = ProcessInfoRecord(
            pid: 4445,
            ppid: 4444,
            executablePath: "/opt/homebrew/bin/rg",
            processName: "rg",
            arguments: ["rg", "foo", readmeAlpha],
            ancestry: [],
            codeSignature: adHocSigned("hash-rg"),
            startTimeMicroseconds: 440_005
        )
        let orphanAttr = AgentAttribution.analyze(orphanedChild)
        XCTAssertTrue(orphanAttr.hasAmbiguousAncestry)
        XCTAssertEqual(orphanAttr.agentState, .unknownAmbiguousAncestry(reason: .missingParentChain))

        // Case B: Broken intermediate parent link (`ppid = 5554`, but `ancestry.last` is `5551`)
        let brokenChainChild = ProcessInfoRecord(
            pid: 5555,
            ppid: 5554,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", readmeAlpha],
            ancestry: [
                AncestorProcess(pid: 5551, name: "claude", executablePath: "/opt/homebrew/bin/claude", startTimeMicroseconds: 550_001)
            ],
            codeSignature: appleSigned("com.apple.cat"),
            startTimeMicroseconds: 550_005
        )
        let brokenAttr = AgentAttribution.analyze(brokenChainChild)
        XCTAssertTrue(brokenAttr.hasAmbiguousAncestry)
        XCTAssertFalse(brokenAttr.agentState.isIdentifiedAgent)

        // Case C: Ancestor missing verified generation (`startTimeMicroseconds == nil`)
        let unverifiedGenChild = ProcessInfoRecord(
            pid: 6662,
            ppid: 6661,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", readmeAlpha],
            ancestry: [
                AncestorProcess(pid: 6661, name: "claude", executablePath: "/opt/homebrew/bin/claude", startTimeMicroseconds: nil)
            ],
            codeSignature: appleSigned("com.apple.cat"),
            startTimeMicroseconds: 660_002
        )
        let unverifiedAttr = AgentAttribution.analyze(unverifiedGenChild)
        XCTAssertTrue(unverifiedAttr.hasAmbiguousAncestry)

        // Verify coordinator refuses timed/session workspace grants on ambiguous ancestry
        var newerParent = unverifiedGenChild
        newerParent.ancestry[0].startTimeMicroseconds = 660_003
        for ambiguousActor in [orphanedChild, brokenChainChild, unverifiedGenChild, newerParent] {
            let ev = AccessEvent(
                actor: ambiguousActor,
                vaultID: wsA.id,
                vaultName: wsA.name,
                vaultCategory: .agentWorkspace,
                touchedPath: readmeAlpha,
                verdict: .held,
                threatKind: .unauthorizedVaultAccess,
                reason: "Ambiguous access",
                isProcessCurrentlyHeld: true
            )
            XCTAssertFalse(coordinator.canCreateTimedWorkspaceApproval(for: ev))
            coordinator.allowEvent(ev, duration: .fifteenMinutes)
            XCTAssertTrue(coordinator.trustRules.isEmpty)
        }

        // Even if a valid rule already exists for `claude` (PID 5551, birth 550_001), `brokenChainChild` MUST NOT match it
        let validClaudeChild = ProcessInfoRecord(
            pid: 5552,
            ppid: 5551,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", readmeAlpha],
            ancestry: [
                AncestorProcess(pid: 5551, name: "claude", executablePath: "/opt/homebrew/bin/claude", startTimeMicroseconds: 550_001)
            ],
            codeSignature: appleSigned("com.apple.cat"),
            startTimeMicroseconds: 550_002
        )
        let validEvent = AccessEvent(
            actor: validClaudeChild,
            vaultID: wsA.id,
            vaultName: wsA.name,
            vaultCategory: .agentWorkspace,
            touchedPath: readmeAlpha,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Valid access",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(validEvent)
        coordinator.allowEvent(validEvent, duration: .fifteenMinutes)
        XCTAssertEqual(coordinator.trustRules.count, 1)

        let engine = PolicyEngine()
        let brokenDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: brokenChainChild,
            touchedPath: readmeAlpha,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: Date()
        ))
        XCTAssertEqual(brokenDecision.verdict, .held)
    }

    // MARK: - 6. Watch Only Default, First-Access Notices, Expired Approvals & Persistence

    func testWatchOnlyFirstAccessNoticesExpiredApprovalsAndBoundaryValidation() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )

        // Reject overly broad or credential directories as workspace roots
        XCTAssertNil(coordinator.addAgentWorkspace(name: "Entire Home", path: tempHome.path))
        XCTAssertNotNil(coordinator.workspaceActionError)
        XCTAssertNil(coordinator.addAgentWorkspace(name: "Documents", path: personalDocsDir.path))
        XCTAssertNil(coordinator.addAgentWorkspace(name: "SSH Keys", path: sshDir.path))

        // Valid workspace defaults to `.watchOnly` and is excluded from `CredentialHardener` chmod targets
        let wsA = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Repo Alpha", path: workspaceADir.path))
        XCTAssertEqual(wsA.mode, .watchOnly)
        let wsB = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Repo Beta", path: workspaceBDir.path))
        XCTAssertEqual(wsB.mode, .watchOnly)

        let hardener = CredentialHardener()
        let auditItems = hardener.auditShellCredentials(homeDirectory: tempHome.path, vaults: coordinator.vaults, includeCustomDescendants: true)
        XCTAssertFalse(auditItems.contains(where: { $0.path.hasPrefix(workspaceADir.path) }))

        // Detection callback in Watch Only emits First-Access Notice once per agent session + workspace without stopping
        let detection = coordinator.makeDetectionCallback()
        let readmeAlpha = workspaceADir.appendingPathComponent("README.md").path
        let betaFile = workspaceBDir.appendingPathComponent("config.swift").path

        let aiderCat = ProcessInfoRecord(
            pid: 3302,
            ppid: 3301,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", readmeAlpha],
            ancestry: [
                AncestorProcess(pid: 3301, name: "aider", executablePath: "/opt/homebrew/bin/aider", startTimeMicroseconds: 330_001)
            ],
            codeSignature: appleSigned("com.apple.cat"),
            startTimeMicroseconds: 330_002
        )

        XCTAssertTrue(detection(aiderCat, readmeAlpha, "reads", "VNode/libproc", false, nil, false))
        // Second read in the same Watch Only workspace by the same Aider session is suppressed within cooldown
        XCTAssertTrue(detection(aiderCat, readmeAlpha, "reads", "VNode/libproc", false, nil, false))
        // First read in Repo Beta by the same Aider session STILL emits a separate First-Access Notice
        XCTAssertTrue(detection(aiderCat, betaFile, "reads", "VNode/libproc", false, nil, false))

        let exp = expectation(description: "MainActor ingests first-access notices")
        Task { @MainActor in exp.fulfill() }
        wait(for: [exp], timeout: 2.0)

        let wsEvents = coordinator.accessLog.filter { $0.vaultCategory == .agentWorkspace }
        XCTAssertEqual(wsEvents.count, 2)
        XCTAssertTrue(wsEvents.allSatisfy { $0.verdict == .watched && $0.isFirstWorkspaceAccess == true && !$0.isProcessCurrentlyHeld })

        // Switch Repo Alpha to Armed and verify permanent / all-vault approvals are rejected and timed rules expire
        coordinator.setVaultMode(vaultID: wsA.id, mode: .armedHold)
        let heldEvent = AccessEvent(
            actor: aiderCat,
            vaultID: wsA.id,
            vaultName: wsA.name,
            vaultCategory: .agentWorkspace,
            touchedPath: readmeAlpha,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Armed workspace check",
            isProcessCurrentlyHeld: true
        )
        coordinator.allowEvent(heldEvent, duration: .forever, applyToAllVaults: false)
        XCTAssertTrue(coordinator.trustRules.isEmpty, "Permanent workspace rules must be rejected")
        coordinator.allowEvent(heldEvent, duration: .fifteenMinutes, applyToAllVaults: true)
        XCTAssertTrue(coordinator.trustRules.isEmpty, "All-vaults workspace rules must be rejected")

        // Valid 15-minute grant matches before expiry and fails closed once expired
        coordinator.allowEvent(heldEvent, duration: .fifteenMinutes, applyToAllVaults: false)
        XCTAssertEqual(coordinator.trustRules.count, 1)
        let engine = PolicyEngine()
        let activeTime = coordinator.trustRules[0].createdAt.addingTimeInterval(14 * 60)
        let expiredTime = coordinator.trustRules[0].createdAt.addingTimeInterval(15 * 60 + 1)

        let activeVerdict = try XCTUnwrap(engine.evaluateFileAccess(
            actor: aiderCat,
            touchedPath: readmeAlpha,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: activeTime
        )).verdict
        XCTAssertEqual(activeVerdict, .allowed)

        let expiredVerdict = try XCTUnwrap(engine.evaluateFileAccess(
            actor: aiderCat,
            touchedPath: readmeAlpha,
            vaults: coordinator.vaults,
            rules: coordinator.trustRules,
            globalMode: .armedHold,
            homeDirectory: tempHome.path,
            now: expiredTime
        )).verdict
        XCTAssertEqual(expiredVerdict, .held)

        // Reload configuration: `.agentWorkspace` boundaries and non-expired timed rules persist, while `.session` rules do not
        let reloaded = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        XCTAssertEqual(reloaded.agentWorkspaces.count, 2)
        XCTAssertEqual(reloaded.trustRules.count, 1)
        XCTAssertEqual(reloaded.trustRules[0].workspaceScope?.attributedAgentName, "Aider")
    }

    // MARK: - 7. System Services Exemption, Bilingual Forensics & Redacted Report Aliasing

    func testVerifiedFinderServiceExemptionBilingualForensicsAndRedactedExport() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        let wsA = try XCTUnwrap(coordinator.addAgentWorkspace(name: "SecretProjectName", path: workspaceADir.path, mode: .armedHold))
        let readmeAlpha = workspaceADir.appendingPathComponent("README.md").path

        // Verified Apple Finder browsing an Armed workspace is allowed without prompting
        let finder = ProcessInfoRecord(
            pid: 450,
            ppid: 1,
            executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            processName: "Finder",
            arguments: ["/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"],
            ancestry: [],
            codeSignature: appleSigned("com.apple.finder"),
            startTimeMicroseconds: 50_001
        )
        let engine = PolicyEngine()
        let finderDecision = try XCTUnwrap(engine.evaluateFileAccess(
            actor: finder,
            touchedPath: readmeAlpha,
            vaults: coordinator.vaults,
            rules: [],
            globalMode: .armedHold,
            homeDirectory: tempHome.path
        ))
        XCTAssertEqual(finderDecision.verdict, .allowed)
        XCTAssertEqual(finderDecision.threatKind, .ownerAccess)

        // Verify EN/PL forensic report & redacted IncidentReportExporter workspace aliasing
        let mcpActor = ProcessInfoRecord(
            pid: 9402,
            ppid: 9401,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", readmeAlpha],
            ancestry: [
                AncestorProcess(pid: 9401, name: "node", executablePath: "/opt/homebrew/bin/node", scriptPath: "/opt/homebrew/lib/node_modules/@modelcontextprotocol/server-git/index.js", startTimeMicroseconds: 940_001)
            ],
            codeSignature: appleSigned("com.apple.cat"),
            startTimeMicroseconds: 940_002
        )
        let ev1 = AccessEvent(
            timestamp: Date(),
            actor: mcpActor,
            vaultID: wsA.id,
            vaultName: wsA.name,
            vaultCategory: .agentWorkspace,
            touchedPath: readmeAlpha,
            verdict: .watched,
            threatKind: .unauthorizedVaultAccess,
            reason: "MCP workspace read",
            isFirstWorkspaceAccess: true
        )
        let ev2 = AccessEvent(
            timestamp: Date().addingTimeInterval(1),
            actor: mcpActor,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: sshDir.appendingPathComponent("id_ed25519").path,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "MCP ssh touch",
            isProcessCurrentlyHeld: true
        )

        let enReport = ev1.formattedForensicReport(lang: .english)
        let plReport = ev1.formattedForensicReport(lang: .polish)
        XCTAssertTrue(enReport.contains("First workspace access"))
        XCTAssertTrue(enReport.contains("MCP (git)"))
        XCTAssertTrue(plReport.contains("Pierwszy dostęp do obszaru"))
        XCTAssertTrue(plReport.contains("Serwer MCP"))

        let index = IncidentCorrelator.index(events: [ev2, ev1], markers: [])
        let incident = try XCTUnwrap(index.incidents.values.first)
        let investigation = IncidentInvestigation(incident: incident)
        for language in [ResolvedLanguage.english, .polish] {
            let exporter = IncidentReportExporter(investigation, lang: language)
            for output in [exporter.text(), String(decoding: try exporter.json(), as: UTF8.self)] {
                XCTAssertFalse(output.contains("SecretProjectName"))
                XCTAssertFalse(output.contains("repo-alpha"))
                XCTAssertTrue(output.contains("workspace-"))
            }
        }
    }

    func testCacheNamedDirectoriesInsideAgentWorkspaceRemainProtected() throws {
        let fm = FileManager.default
        let engine = PolicyEngine()
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        let ws = try XCTUnwrap(
            coordinator.addAgentWorkspace(name: "Repo Alpha", path: workspaceADir.path, mode: .armedHold)
        )

        for cacheDirName in ["Code Cache", "GPUCache", "ShaderCache", "Crashpad"] {
            let subdir = workspaceADir.appendingPathComponent(cacheDirName, isDirectory: true)
            try fm.createDirectory(at: subdir, withIntermediateDirectories: true)
            let targetFile = subdir.appendingPathComponent("notes.env")
            try Data("TOKEN=123\n".utf8).write(to: targetFile)

            let actor = ProcessInfoRecord(
                pid: 9301,
                executablePath: "/bin/cat",
                processName: "cat",
                arguments: ["cat", targetFile.path],
                codeSignature: appleSigned("com.apple.cat"),
                startTimeMicroseconds: 930_001
            )

            // 1. Direct file-access evaluation must match the Agent Workspace and return `.held` (CWE-863)
            let fileDecision = try XCTUnwrap(
                engine.evaluateFileAccess(
                    actor: actor,
                    touchedPath: targetFile.path,
                    vaults: coordinator.vaults,
                    rules: [],
                    globalMode: .armedHold,
                    homeDirectory: tempHome.path
                ),
                "Workspace subdirectory '\(cacheDirName)' must not be skipped by runtime-cache exclusions"
            )
            XCTAssertEqual(fileDecision.vault.id, ws.id)
            XCTAssertEqual(fileDecision.verdict, .held)

            // 2. Command payload extraction (`cat .../Code Cache/notes.env`) must also detect and enforce workspace policy
            let watched = ws.resolvedPaths(homeDirectory: tempHome.path)
                .map { PolicyEngine.normalizePath($0, homeDirectory: tempHome.path) }
            let payloadMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                actor: actor,
                cwd: workspaceADir.path,
                watchedPrefixes: watched,
                homeDirectory: tempHome.path
            )
            let payloadMatch = try XCTUnwrap(payloadMatches.first)
            let payloadDecision = try XCTUnwrap(
                engine.evaluatePayloadMatch(
                    actor: actor,
                    match: payloadMatch,
                    vaults: coordinator.vaults,
                    rules: [],
                    globalMode: .armedHold,
                    homeDirectory: tempHome.path
                )
            )
            XCTAssertEqual(payloadDecision.vault.id, ws.id)
            XCTAssertEqual(payloadDecision.verdict, .held)
        }
    }

    func testAntigravityWindsurfJunieNpxMCPAttributionAndIntegratedTerminalHelperSeparation() {
        // 1. Dynamic package runners (`npx -y`, `uvx`, `bunx`, `pnpm dlx`) extract MCP server & coding-agent package names
        XCTAssertEqual(
            ProcessInspector.extractInterpreterEntrypoint(
                from: ["node", "/opt/homebrew/bin/npx", "-y", "@modelcontextprotocol/server-github@0.6.2"]
            ),
            "pkg:@modelcontextprotocol/server-github"
        )
        XCTAssertEqual(
            ProcessInspector.extractPackageRunnerTarget(
                executableName: "uvx",
                arguments: ["uvx", "--from", "mcp-server-sqlite", "mcp-server-sqlite", "--db-path", "/tmp/a.db"]
            ),
            "pkg:mcp-server-sqlite"
        )
        XCTAssertEqual(
            ProcessInspector.extractInterpreterEntrypoint(
                from: ["/opt/homebrew/bin/bun", "x", "-y", "@modelcontextprotocol/server-memory"]
            ),
            "pkg:@modelcontextprotocol/server-memory"
        )

        // Dynamic package runner `npx-cli.js` must NEVER qualify for permanent script pinning (CWE-863)
        let npxActor = ProcessInfoRecord(
            pid: 92_001,
            executablePath: "/opt/homebrew/bin/node",
            processName: "node",
            arguments: ["node", "/opt/homebrew/lib/node_modules/npm/bin/npx-cli.js", "-y", "@modelcontextprotocol/server-github"],
            codeSignature: adHocSigned("node-hash")
        )
        XCTAssertFalse(npxActor.canPinScriptForPermanentApproval)
        XCTAssertEqual(npxActor.effectiveDisplayName, "node (@modelcontextprotocol/server-github)")

        // 2. Google Antigravity (`Antigravity.app` -> `language_server` -> `language_server` -> `gh-2.103.3`) across >6 hops
        let deepAntigravityAncestry: [AncestorProcess] = [
            AncestorProcess(pid: 59_987, name: "Antigravity", executablePath: "/Applications/Antigravity.app/Contents/MacOS/Antigravity", startTimeMicroseconds: 100, bundleID: "com.google.antigravity"),
            AncestorProcess(pid: 60_100, name: "language_server", executablePath: "/Applications/Antigravity.app/Contents/Resources/bin/language_server", startTimeMicroseconds: 200),
            AncestorProcess(pid: 60_200, name: "language_server", executablePath: "/Applications/Antigravity.app/Contents/Resources/bin/language_server", startTimeMicroseconds: 300),
            AncestorProcess(pid: 60_210, name: "zsh", executablePath: "/bin/zsh", startTimeMicroseconds: 400, isInteractiveShell: false),
            AncestorProcess(pid: 60_220, name: "sh", executablePath: "/bin/sh", startTimeMicroseconds: 500, isInteractiveShell: false),
            AncestorProcess(pid: 60_230, name: "git", executablePath: "/usr/bin/git", startTimeMicroseconds: 600),
            AncestorProcess(pid: 60_240, name: "git-remote-https", executablePath: "/usr/libexec/git-core/git-remote-https", startTimeMicroseconds: 700)
        ]
        let agyLeaf = ProcessInfoRecord(
            pid: 60_440,
            ppid: 60_240,
            executablePath: "/Users/tester/.gemini/antigravity/plugin_data/github/bin/gh-2.103.3",
            processName: "gh-2.103.3",
            arguments: ["gh-2.103.3", "pr", "list"],
            ancestry: deepAntigravityAncestry,
            codeSignature: appleSigned("gh"),
            startTimeMicroseconds: 800
        )
        let agyAttr = AgentAttribution.analyze(agyLeaf)
        XCTAssertEqual(agyAttr.application?.name, "Antigravity")
        if case .identified(let cat, let name, let coord) = agyAttr.agentState {
            XCTAssertEqual(cat, .ideAgent)
            XCTAssertEqual(name, "Google Antigravity")
            XCTAssertEqual(coord.pid, 60_200)
        } else {
            XCTFail("Expected Google Antigravity attribution, got \(agyAttr.agentState)")
        }

        // 3. `npx -y @modelcontextprotocol/server-github` MCP server child
        let npxMCPChild = ProcessInfoRecord(
            pid: 61_002,
            ppid: 61_001,
            executablePath: "/usr/bin/git",
            processName: "git",
            arguments: ["git", "status"],
            ancestry: [
                AncestorProcess(pid: 61_000, name: "Claude", executablePath: "/Applications/Claude.app/Contents/MacOS/Claude", startTimeMicroseconds: 100),
                AncestorProcess(pid: 61_001, name: "node", executablePath: "/opt/homebrew/bin/node", scriptPath: "pkg:@modelcontextprotocol/server-github", startTimeMicroseconds: 200)
            ],
            codeSignature: appleSigned("com.apple.git"),
            startTimeMicroseconds: 300
        )
        let mcpAttr = AgentAttribution.analyze(npxMCPChild)
        if case .identified(let cat, let name, _) = mcpAttr.agentState {
            XCTAssertEqual(cat, .mcpServer)
            XCTAssertEqual(name, "MCP (github)")
        } else {
            XCTFail("Expected MCP (github) attribution, got \(mcpAttr.agentState)")
        }

        // 4. Windsurf `language_server_macos_arm`, Cursor `cursor-agent-exec`, JetBrains `junie`, and Antigravity `agy`
        let agentFixtures: [(name: String, path: String, expectedCat: AgentCategory, expectedLabel: String)] = [
            ("agy", "/Users/tester/.gemini/bin/agy", .codingAssistant, "Google Antigravity (agy)"),
            ("language_server_macos_arm", "/Applications/Windsurf.app/Contents/Resources/app/extensions/windsurf/bin/language_server_macos_arm", .ideAgent, "Windsurf / Cascade"),
            ("cursor-agent-exec", "/Applications/Cursor.app/Contents/Resources/app/bin/cursor-agent-exec", .ideAgent, "Cursor Agent"),
            ("junie", "/Users/tester/Library/Application Support/JetBrains/IntelliJIdea2026.1/plugins/junie/bin/junie", .ideAgent, "JetBrains Junie"),
            ("lldb-mcp", "/Applications/Xcode.app/Contents/Developer/usr/bin/lldb-mcp", .mcpServer, "Xcode LLDB MCP")
        ]
        for item in agentFixtures {
            let rec = ProcessInfoRecord(
                pid: 62_001,
                ppid: 1,
                executablePath: item.path,
                processName: item.name,
                codeSignature: adHocSigned("h"),
                startTimeMicroseconds: 500
            )
            let attr = AgentAttribution.analyze(rec)
            if case .identified(let cat, let label, _) = attr.agentState {
                XCTAssertEqual(cat, item.expectedCat, item.path)
                XCTAssertEqual(label, item.expectedLabel, item.path)
            } else {
                XCTFail("Expected \(item.expectedLabel) for \(item.path), got \(attr.agentState)")
            }
        }

        // 5. Human command typed into an IDE integrated terminal (`Antigravity IDE -> Antigravity IDE Helper -> zsh [interactive] -> git`)
        //    must NOT be misattributed as `unknownSharedHost`!
        let humanIDETerminalGit = ProcessInfoRecord(
            pid: 63_004,
            ppid: 63_003,
            executablePath: "/usr/bin/git",
            processName: "git",
            arguments: ["git", "status"],
            ancestry: [
                AncestorProcess(pid: 63_001, name: "Electron", executablePath: "/Applications/Antigravity IDE.app/Contents/MacOS/Electron", startTimeMicroseconds: 100),
                AncestorProcess(pid: 63_002, name: "Antigravity IDE Helper", executablePath: "/Applications/Antigravity IDE.app/Contents/Frameworks/Antigravity IDE Helper.app/Contents/MacOS/Antigravity IDE Helper", startTimeMicroseconds: 200),
                AncestorProcess(pid: 63_003, name: "zsh", executablePath: "/bin/zsh", startTimeMicroseconds: 300, isInteractiveShell: true)
            ],
            codeSignature: appleSigned("com.apple.git"),
            startTimeMicroseconds: 400
        )
        let humanTermAttr = AgentAttribution.analyze(humanIDETerminalGit)
        XCTAssertEqual(humanTermAttr.application?.name, "Antigravity IDE")
        XCTAssertNil(humanTermAttr.pluginHost)
        XCTAssertEqual(humanTermAttr.agentState, .unknown)
    }
}
