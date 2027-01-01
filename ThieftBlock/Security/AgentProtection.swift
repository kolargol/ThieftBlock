import Darwin
import Foundation

// MARK: - AI Agent & MCP Server Role Attribution (Zero Guessing)

public enum AgentCategory: String, Codable, CaseIterable, Identifiable, Sendable {
    case codingAssistant = "Coding Assistant"
    case ideAgent = "IDE Agent"
    case localAgent = "Local Agent"
    case mcpServer = "MCP Server"

    public var id: String { rawValue }

    public var symbolName: String {
        switch self {
        case .codingAssistant: return "chevron.left.forwardslash.chevron.right"
        case .ideAgent: return "sparkles.rectangle.stack"
        case .localAgent: return "desktopcomputer"
        case .mcpServer: return "server.rack"
        }
    }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .codingAssistant: return "Asystent kodowania"
        case .ideAgent: return "Agent IDE"
        case .localAgent: return "Agent lokalny"
        case .mcpServer: return "Serwer MCP"
        }
    }
}

public struct AgentProcessRole: Codable, Equatable, Sendable {
    public var pid: Int32
    public var name: String
    public var executablePath: String
    public var scriptPath: String?
    public var startTimeMicroseconds: UInt64?
    public var isSharedHost: Bool

    public init(
        pid: Int32,
        name: String,
        executablePath: String,
        scriptPath: String? = nil,
        startTimeMicroseconds: UInt64? = nil,
        isSharedHost: Bool = false
    ) {
        self.pid = pid
        self.name = name
        self.executablePath = executablePath
        self.scriptPath = scriptPath
        self.startTimeMicroseconds = startTimeMicroseconds
        self.isSharedHost = isSharedHost
    }

    public func summaryLabel(lang: ResolvedLanguage = L10n.current) -> String {
        let base: String
        if let script = scriptPath, !script.isEmpty {
            let shortScript: String
            if script.hasPrefix("module:") {
                shortScript = String(script.dropFirst("module:".count))
            } else if script.hasPrefix("pkg:") {
                shortScript = String(script.dropFirst("pkg:".count))
            } else {
                shortScript = ProcessInspector.fastLastPathComponent(script)
            }
            base = shortScript.isEmpty || shortScript == name ? name : "\(name) (\(shortScript))"
        } else {
            base = name
        }
        let pidText = pid > 0 ? " · PID \(pid)" : ""
        if isSharedHost {
            let sharedTag = L10n.tr("shared host", "współdzielony host", lang: lang)
            return "\(base)\(pidText) [\(sharedTag)]"
        }
        return "\(base)\(pidText)"
    }
}

public enum AmbiguousAncestryReason: String, Codable, Equatable, Sendable {
    case unconfirmedReader
    case missingParentChain
    case unverifiedGeneration

    public func localizedExplanation(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .unconfirmedReader:
            return L10n.tr("Unknown (reader unconfirmed)", "Nieznany (niepotwierdzony czytelnik)", lang: lang)
        case .missingParentChain:
            return L10n.tr("Unknown (parent exited — ambiguous ancestry)", "Nieznany (rodzic zakończony — niejednoznaczne pochodzenie)", lang: lang)
        case .unverifiedGeneration:
            return L10n.tr("Unknown (unverified process generation)", "Nieznany (niezweryfikowana generacja procesu)", lang: lang)
        }
    }
}

public enum AgentAttributionState: Equatable, Sendable {
    case identified(category: AgentCategory, agentName: String, coordinator: AncestorProcess)
    case unknownSharedHost(host: AgentProcessRole)
    case unknownAmbiguousAncestry(reason: AmbiguousAncestryReason)
    case unknown

    public var isIdentifiedAgent: Bool {
        if case .identified = self { return true }
        return false
    }

    public var hasAmbiguousAncestry: Bool {
        if case .unknownAmbiguousAncestry = self { return true }
        return false
    }

    public var isSharedHostWithoutAgentIdentity: Bool {
        if case .unknownSharedHost = self { return true }
        return false
    }

    public func displaySummary(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .identified(let category, let agentName, let coordinator):
            return "\(agentName) · \(category.localizedTitle(lang: lang)) (PID \(coordinator.pid))"
        case .unknownSharedHost(let host):
            return L10n.tr(
                "Unknown (shared plugin host: \(host.name))",
                "Nieznany (współdzielony host wtyczek: \(host.name))",
                lang: lang
            )
        case .unknownAmbiguousAncestry(let reason):
            return reason.localizedExplanation(lang: lang)
        case .unknown:
            return L10n.tr("Unknown / Unattributed", "Nieznany / Brak przypisania", lang: lang)
        }
    }

    public func compactBadgeText(lang: ResolvedLanguage = L10n.current) -> String? {
        switch self {
        case .identified(_, let agentName, _):
            return agentName
        case .unknownSharedHost:
            return L10n.tr("Unknown agent (shared host)", "Nieznany agent (host wtyczek)", lang: lang)
        case .unknownAmbiguousAncestry:
            return L10n.tr("Unknown (ambiguous ancestry)", "Nieznany (niejednoznaczny łańcuch)", lang: lang)
        case .unknown:
            return nil
        }
    }
}

public struct AgentAttribution: Equatable, Sendable {
    public var application: AgentProcessRole?
    public var pluginHost: AgentProcessRole?
    public var terminal: AgentProcessRole?
    public var agentState: AgentAttributionState
    public var child: AgentProcessRole

    public var hasAmbiguousAncestry: Bool {
        agentState.hasAmbiguousAncestry
    }

    public var hasRoleSeparationContext: Bool {
        switch agentState {
        case .identified, .unknownSharedHost:
            return true
        case .unknownAmbiguousAncestry, .unknown:
            return pluginHost != nil
        }
    }

    /// Stable session key used for workspace first-access notices and `.watchOnly` visibility deduplication.
    public var sessionNoticeKey: String {
        switch agentState {
        case .identified(_, _, let coord):
            return "agent:\(coord.pid):\(coord.startTimeMicroseconds ?? 0):\(coord.executablePath):\(coord.scriptPath ?? "")"
        case .unknownSharedHost(let host):
            return "shared:\(host.pid):\(host.startTimeMicroseconds ?? 0):\(child.executablePath):\(child.scriptPath ?? "")"
        case .unknownAmbiguousAncestry:
            return "ambiguous:\(child.pid):\(child.startTimeMicroseconds ?? 0):\(child.executablePath)"
        case .unknown:
            if let app = application {
                return "app:\(app.pid):\(app.startTimeMicroseconds ?? 0):\(child.executablePath):\(child.scriptPath ?? "")"
            }
            if let term = terminal {
                return "term:\(term.pid):\(term.startTimeMicroseconds ?? 0):\(child.executablePath):\(child.scriptPath ?? "")"
            }
            return "leaf:\(child.pid):\(child.startTimeMicroseconds ?? 0):\(child.executablePath)"
        }
    }

    // MARK: - Role & Identity Analyzer

    private static let shellNames: Set<String> = [
        "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "pwsh"
    ]

    private static let terminalEmulatorNames: Set<String> = [
        "terminal", "iterm2", "iterm", "itermserver", "warp", "stable", "ghostty", "alacritty",
        "kitty", "wezterm", "wezterm-gui", "hyper", "tmux", "screen",
        "code helper (pty)", "cursor helper (pty)", "windsurf helper (pty)", "antigravity ide helper (pty)"
    ]

    private static let sharedPluginHostNames: Set<String> = [
        "code helper (plugin)",
        "code helper",
        "code - insiders helper (plugin)",
        "code - insiders helper",
        "cursor helper (plugin)",
        "cursor helper",
        "windsurf helper (plugin)",
        "windsurf helper",
        "antigravity helper (plugin)",
        "antigravity helper",
        "antigravity ide helper (plugin)",
        "antigravity ide helper",
        "vscodium helper (plugin)",
        "vscodium helper",
        "positron helper (plugin)",
        "positron helper",
        "codium helper (plugin)",
        "zed-extension-host",
        "plugin-host"
    ]

    public static func extractActorScriptPath(_ actor: ProcessInfoRecord) -> String? {
        let lower = actor.processName.lowercased()
        if shellNames.contains(lower) {
            guard !actor.arguments.contains("-c") else { return nil }
            return actor.arguments.dropFirst().first { !$0.hasPrefix("-") && $0.hasPrefix("/") }
        }
        if actor.isScriptRunner {
            return ProcessInspector.extractInterpreterEntrypoint(from: actor.arguments)
        }
        if ["npx", "pnpx", "bunx", "uvx", "uv"].contains(lower) {
            return ProcessInspector.extractPackageRunnerTarget(executableName: lower, arguments: actor.arguments)
        }
        return nil
    }

    public static func analyze(_ actor: ProcessInfoRecord, readerUnconfirmed: Bool = false) -> AgentAttribution {
        let actorScript = extractActorScriptPath(actor)
        let actorIsSharedHost = isSharedPluginHost(
            name: actor.processName,
            executablePath: actor.executablePath,
            arguments: actor.arguments
        )
        let childRole = AgentProcessRole(
            pid: actor.pid,
            name: actor.effectiveDisplayName,
            executablePath: actor.executablePath,
            scriptPath: actorScript,
            startTimeMicroseconds: actor.startTimeMicroseconds,
            isSharedHost: actorIsSharedHost
        )

        var allNodes: [AncestorProcess] = actor.ancestry
        let actorNode = AncestorProcess(
            pid: actor.pid,
            name: actor.processName,
            executablePath: actor.executablePath,
            scriptPath: actorScript,
            startTimeMicroseconds: actor.startTimeMicroseconds,
            isInteractiveShell: ProcessInterceptor.isInteractiveShellSession(actor)
        )
        allNodes.append(actorNode)

        // 1. Extract outer host Application (.app bundle, excluding inner Frameworks/*Helper*.app)
        var detectedApp: AgentProcessRole?
        for node in allNodes {
            if let appName = outerApplicationBundleName(for: node.executablePath) {
                detectedApp = AgentProcessRole(
                    pid: node.pid,
                    name: appName,
                    executablePath: node.executablePath,
                    scriptPath: nil,
                    startTimeMicroseconds: node.startTimeMicroseconds,
                    isSharedHost: false
                )
                break
            }
        }

        // 2. Extract shared IDE / extension Plugin Host (excluding generic non-`(Plugin)` PTY helpers when an interactive
        //    terminal shell sits underneath them in integrated IDE terminals)
        var detectedPluginHost: AgentProcessRole?
        for (idx, node) in allNodes.enumerated() {
            let args = (node.pid == actor.pid) ? actor.arguments : []
            if isSharedPluginHost(name: node.name, executablePath: node.executablePath, arguments: args) {
                let lowerN = node.name.lowercased()
                let lowerE = node.executablePath.lowercased()
                let isExplicitPluginBundle = lowerN.contains("(plugin)")
                    || lowerE.contains("helper (plugin).app/")
                    || args.contains("--type=extensionHost")
                    || lowerN == "zed-extension-host"
                    || lowerN == "plugin-host"
                let hasInteractiveShellDescendant = !isExplicitPluginBundle
                    && allNodes[(idx + 1)...].contains(where: { $0.isInteractiveShell == true })
                if !hasInteractiveShellDescendant {
                    detectedPluginHost = AgentProcessRole(
                        pid: node.pid,
                        name: node.name,
                        executablePath: node.executablePath,
                        scriptPath: node.scriptPath,
                        startTimeMicroseconds: node.startTimeMicroseconds,
                        isSharedHost: true
                    )
                }
            }
        }

        // 3. Extract Terminal / Interactive Shell role (prefer innermost shell or distinct terminal node)
        var detectedTerminal: AgentProcessRole?
        for node in allNodes {
            let lowerName = node.name.lowercased()
            let lowerBase = ProcessInspector.fastLastPathComponent(node.executablePath).lowercased()
            let isTermApp = terminalEmulatorNames.contains(lowerName)
                || terminalEmulatorNames.contains(lowerBase)
                || (node.pid == actor.pid && actor.arguments.contains("--type=ptyHost"))
            let isShell = shellNames.contains(lowerName) || shellNames.contains(lowerBase)
            if isTermApp || isShell {
                // Avoid duplicating the exact same PID already shown as `application` when an inner shell also exists
                if detectedTerminal == nil || detectedTerminal?.pid == detectedApp?.pid || isShell {
                    detectedTerminal = AgentProcessRole(
                        pid: node.pid,
                        name: node.name,
                        executablePath: node.executablePath,
                        scriptPath: node.scriptPath,
                        startTimeMicroseconds: node.startTimeMicroseconds,
                        isSharedHost: false
                    )
                }
            }
        }

        // 4. Fail-closed Ambiguous Ancestry Checks (never guess an agent when lineage or generation is incomplete)
        if readerUnconfirmed || actor.pid <= 1 {
            return AgentAttribution(
                application: detectedApp,
                pluginHost: detectedPluginHost,
                terminal: detectedTerminal,
                agentState: .unknownAmbiguousAncestry(reason: .unconfirmedReader),
                child: childRole
            )
        }

        if (actor.startTimeMicroseconds ?? 0) == 0 || !actor.executablePath.hasPrefix("/") {
            return AgentAttribution(
                application: detectedApp,
                pluginHost: detectedPluginHost,
                terminal: detectedTerminal,
                agentState: .unknownAmbiguousAncestry(reason: .unverifiedGeneration),
                child: childRole
            )
        }

        if actor.ppid > 1 && (actor.ancestry.isEmpty || actor.ancestry.last?.pid != actor.ppid) {
            return AgentAttribution(
                application: detectedApp,
                pluginHost: detectedPluginHost,
                terminal: detectedTerminal,
                agentState: .unknownAmbiguousAncestry(reason: .missingParentChain),
                child: childRole
            )
        }

        var childStart = actor.startTimeMicroseconds ?? 0
        for anc in actor.ancestry.reversed() {
            guard let start = anc.startTimeMicroseconds, start > 0, start <= childStart,
                  anc.executablePath.hasPrefix("/") else {
                return AgentAttribution(
                    application: detectedApp,
                    pluginHost: detectedPluginHost,
                    terminal: detectedTerminal,
                    agentState: .unknownAmbiguousAncestry(reason: .unverifiedGeneration),
                    child: childRole
                )
            }
            childStart = start
        }

        // 5. Explicit Agent / MCP Server Attribution (innermost -> outermost so dedicated MCP/agent workers win over outer host apps)
        for node in allNodes.reversed() {
            if node.pid == detectedPluginHost?.pid { continue }
            let nodeArgs = (node.pid == actor.pid) ? actor.arguments : []
            let nodeBundleID = (node.pid == actor.pid) ? (actor.codeSignature.bundleID ?? node.bundleID) : node.bundleID
            if let match = matchExplicitAgentIdentity(
                node: node,
                arguments: nodeArgs,
                bundleID: nodeBundleID
            ) {
                return AgentAttribution(
                    application: detectedApp,
                    pluginHost: detectedPluginHost,
                    terminal: detectedTerminal,
                    agentState: .identified(
                        category: match.category,
                        agentName: match.agentName,
                        coordinator: node
                    ),
                    child: childRole
                )
            }
        }

        // 6. Shared IDE plugin host without a distinct dedicated agent worker -> explicitly report Unknown rather than guessing
        if let sharedHost = detectedPluginHost {
            return AgentAttribution(
                application: detectedApp,
                pluginHost: detectedPluginHost,
                terminal: detectedTerminal,
                agentState: .unknownSharedHost(host: sharedHost),
                child: childRole
            )
        }

        return AgentAttribution(
            application: detectedApp,
            pluginHost: detectedPluginHost,
            terminal: detectedTerminal,
            agentState: .unknown,
            child: childRole
        )
    }

    private static func outerApplicationBundleName(for executablePath: String) -> String? {
        guard executablePath.hasPrefix("/"),
              let appRange = executablePath.range(of: ".app/Contents/") else {
            return nil
        }
        let afterApp = executablePath[appRange.upperBound...]
        // Exclude inner helper bundles (`Frameworks/Code Helper (Plugin).app/...`) and XPC/PlugIn services
        if afterApp.hasPrefix("Frameworks/")
            || afterApp.hasPrefix("XPCServices/")
            || afterApp.hasPrefix("PlugIns/")
            || afterApp.hasPrefix("Library/") {
            return nil
        }
        let prefix = String(executablePath[..<appRange.lowerBound])
        let bundleName = ProcessInspector.fastLastPathComponent(prefix)
        return bundleName.isEmpty || bundleName == "/" ? nil : bundleName
    }

    public static func isSharedPluginHost(
        name: String,
        executablePath: String,
        arguments: [String] = []
    ) -> Bool {
        let lowerName = name.lowercased()
        let lowerBase = ProcessInspector.fastLastPathComponent(executablePath).lowercased()
        if sharedPluginHostNames.contains(lowerName) || sharedPluginHostNames.contains(lowerBase) {
            return true
        }
        let lowerExec = executablePath.lowercased()
        if lowerExec.contains("helper (plugin).app/") || lowerExec.contains("/xpcservices/") && lowerExec.contains("extension") {
            return true
        }
        if arguments.contains("--type=extensionHost") {
            return true
        }
        return false
    }

    private static func matchExplicitAgentIdentity(
        node: AncestorProcess,
        arguments: [String],
        bundleID: String?
    ) -> (category: AgentCategory, agentName: String)? {
        // A shared multi-tenant plugin host itself is NEVER a specific agent identity.
        guard !isSharedPluginHost(name: node.name, executablePath: node.executablePath, arguments: arguments) else {
            return nil
        }

        let lowerName = node.name.lowercased()
        let lowerBase = ProcessInspector.fastLastPathComponent(node.executablePath).lowercased()
        let lowerExec = node.executablePath.lowercased()
        let entrypointSignal = (node.scriptPath ?? "").lowercased()
        let lowerBundle = (bundleID ?? "").lowercased()

        // A. MCP Servers (`.mcpServer`)
        if lowerName == "lldb-mcp" || lowerBase == "lldb-mcp" {
            return (.mcpServer, "Xcode LLDB MCP")
        }
        if lowerName == "computer-use-mcp" || lowerBase == "computer-use-mcp" {
            return (.mcpServer, "Copilot Computer Use MCP")
        }
        if lowerName.hasPrefix("mcp-server-") || lowerBase.hasPrefix("mcp-server-")
            || lowerName.hasPrefix("mcp_server_") || lowerBase.hasPrefix("mcp_server_")
            || lowerName == "mcp-proxy" || lowerBase == "mcp-proxy"
            || lowerName == "mcp-remote" || lowerBase == "mcp-remote"
            || lowerName == "fastmcp" || lowerBase == "fastmcp" {
            return (.mcpServer, node.name)
        }
        if let mcpLabel = extractMCPPackageName(from: entrypointSignal) ?? extractMCPPackageName(from: lowerExec) {
            return (.mcpServer, mcpLabel)
        }

        // B. Coding Assistants (`.codingAssistant`)
        if (lowerName == "claude" || lowerBase == "claude") && !lowerExec.contains("/claude.app/") {
            return (.codingAssistant, "Claude Code")
        }
        if entrypointSignal.contains("@anthropic-ai/claude-code") || entrypointSignal.hasSuffix("/claude-code/cli.js") || entrypointSignal.hasSuffix("/bin/claude") {
            return (.codingAssistant, "Claude Code")
        }
        if lowerName == "codex" || lowerBase == "codex"
            || entrypointSignal.contains("@openai/codex") || entrypointSignal.hasSuffix("/bin/codex") {
            return (.codingAssistant, "Codex CLI")
        }
        if lowerName == "copilot-runtime" || lowerBase == "copilot-runtime"
            || entrypointSignal.contains("@github/copilot") {
            return (.codingAssistant, "GitHub Copilot CLI")
        }
        if (lowerName == "agy" || lowerBase == "agy")
            && (lowerExec.contains("/.gemini/") || lowerExec.contains("/gemini.app/") || lowerExec.contains("/antigravity")) {
            return (.codingAssistant, "Google Antigravity (agy)")
        }
        if lowerName == "aider" || lowerBase == "aider" || lowerName == "aider-chat"
            || entrypointSignal == "module:aider" || entrypointSignal.hasSuffix("/bin/aider") || entrypointSignal == "pkg:aider-chat" {
            return (.codingAssistant, "Aider")
        }
        if (lowerName == "goose" || lowerBase == "goose") && !lowerExec.hasPrefix("/usr/sbin/")
            || entrypointSignal.contains("block/goose") {
            return (.codingAssistant, "Goose")
        }
        if lowerName == "opencode" || lowerBase == "opencode" || entrypointSignal.contains("opencode-ai") {
            return (.codingAssistant, "OpenCode")
        }
        if entrypointSignal.contains("@google/gemini-cli") || entrypointSignal.contains("/gemini-cli/")
            || ((lowerName == "gemini" || lowerBase == "gemini") && lowerExec.contains("gemini") && !lowerExec.contains("/gemini.app/")) {
            return (.codingAssistant, "Gemini CLI")
        }
        if entrypointSignal.contains("@sourcegraph/amp") || lowerName == "amp-cli" || lowerBase == "amp-cli" {
            return (.codingAssistant, "Amp")
        }

        // C. Dedicated IDE Agent Workers (`.ideAgent`) — ONLY dedicated worker binaries or explicit extension entrypoints
        if (lowerName == "language_server" || lowerBase == "language_server"
            || lowerName.hasPrefix("language_server_macos") || lowerBase.hasPrefix("language_server_macos")) {
            if lowerExec.contains("/antigravity.app/")
                || lowerExec.contains("/antigravity ide.app/")
                || lowerExec.contains("/.gemini/antigravity/")
                || lowerBundle.contains("antigravity") {
                return (.ideAgent, "Google Antigravity")
            }
            if lowerExec.contains("/windsurf.app/")
                || lowerExec.contains("/.codeium/")
                || lowerExec.contains("codeium") {
                return (.ideAgent, "Windsurf / Cascade")
            }
        }
        if lowerName == "cursor-agent" || lowerBase == "cursor-agent"
            || lowerName == "cursor-agent-exec" || lowerBase == "cursor-agent-exec"
            || entrypointSignal.contains("anysphere.cursor-agent")
            || entrypointSignal.contains("cursor-agent") {
            return (.ideAgent, "Cursor Agent")
        }
        if lowerName == "copilot-language-server" || lowerBase == "copilot-language-server"
            || lowerName.hasPrefix("copilot-agent") || lowerBase.hasPrefix("copilot-agent")
            || entrypointSignal.contains("github.copilot") {
            return (.ideAgent, "GitHub Copilot")
        }
        if lowerName == "codeium_language_server" || lowerBase == "codeium_language_server"
            || lowerName.hasPrefix("codeium_language_server_") {
            return (.ideAgent, "Windsurf / Cascade")
        }
        if lowerName == "zed-agent" || lowerBase == "zed-agent"
            || entrypointSignal.contains("zed-industries") {
            return (.ideAgent, "Zed Agent")
        }
        if lowerName == "junie" || lowerBase == "junie"
            || lowerName == "junie-cli" || lowerBase == "junie-cli"
            || lowerName == "jetbrains-ai-agent" || lowerBase == "jetbrains-ai-agent"
            || entrypointSignal.contains("org.jetbrains.junie")
            || entrypointSignal.contains("com.intellij.ml.llm") {
            return (.ideAgent, "JetBrains Junie")
        }
        if entrypointSignal.contains("saoudrizwan.claude-dev") {
            return (.ideAgent, "Cline")
        }
        if entrypointSignal.contains("rooveterinaryinc.roo-cline") {
            return (.ideAgent, "Roo Code")
        }
        if entrypointSignal.contains("continue.continue") || lowerName == "continue-binary" {
            return (.ideAgent, "Continue")
        }
        if entrypointSignal.contains("sourcegraph.cody-ai") || lowerName == "cody-agent" {
            return (.ideAgent, "Sourcegraph Cody")
        }

        // D. Local Agents & Desktop Agent Runtimes (`.localAgent`)
        if lowerName == "ollama" || lowerBase == "ollama" || lowerBundle.hasPrefix("com.electron.ollama") {
            return (.localAgent, "Ollama")
        }
        if lowerName == "llama-server" || lowerBase == "llama-server"
            || lowerName == "llama-cli" || lowerBase == "llama-cli" {
            return (.localAgent, "llama.cpp")
        }
        if lowerName.hasPrefix("mlx_lm") || entrypointSignal.hasPrefix("module:mlx_lm") {
            return (.localAgent, "MLX LM")
        }
        if lowerExec.contains("/lm studio.app/") || lowerBundle.hasPrefix("ai.elementlabs.lmstudio")
            || lowerName == "lms" && lowerExec.contains(".lmstudio") {
            return (.localAgent, "LM Studio")
        }
        if lowerExec.contains("/jan.app/") || lowerBundle.hasPrefix("jan.ai.app") {
            return (.localAgent, "Jan")
        }
        if lowerExec.contains("/gpt4all.app/") {
            return (.localAgent, "GPT4All")
        }
        if lowerExec.contains("/claude.app/") || lowerBundle == "com.anthropic.claudefordesktop" {
            return (.localAgent, "Claude Desktop")
        }
        if lowerName == "openclaw" || lowerBase == "openclaw" || entrypointSignal.contains("openclaw") {
            return (.localAgent, "OpenClaw")
        }

        return nil
    }

    private static func extractMCPPackageName(from lowerPath: String) -> String? {
        guard !lowerPath.isEmpty else { return nil }
        let cleaned = lowerPath.hasPrefix("pkg:")
            ? String(lowerPath.dropFirst("pkg:".count))
            : lowerPath
        if let range = cleaned.range(of: "@modelcontextprotocol/server-") {
            let tail = cleaned[range.upperBound...]
            let serverName = tail.prefix { $0 != "/" && $0 != ":" && $0 != " " }
            if !serverName.isEmpty {
                return "MCP (\(serverName))"
            }
            return "MCP Server"
        }
        for marker in ["mcp-server-", "mcp_server_"] {
            if let range = cleaned.range(of: marker) {
                let tail = cleaned[range.upperBound...]
                let raw = tail.prefix { $0 != "/" && $0 != "." && $0 != ":" && $0 != " " }
                if !raw.isEmpty {
                    return "MCP (\(raw))"
                }
            }
        }
        if lowerPath.hasPrefix("pkg:") && (cleaned.contains("/mcp-") || cleaned.hasSuffix("-mcp") || cleaned.hasSuffix("-mcp-server")) {
            let shortPkg = ProcessInspector.fastLastPathComponent(cleaned)
            if !shortPkg.isEmpty {
                return "MCP (\(shortPkg))"
            }
        }
        if cleaned == "module:fastmcp" || cleaned == "fastmcp" || cleaned.contains("/fastmcp/") {
            return "FastMCP Server"
        }
        return nil
    }
}

// MARK: - Canonical Workspace Boundary & Symlink Escape Policy

public enum WorkspaceBoundaryValidationError: Error, Equatable, Sendable {
    case emptyNameOrPath
    case relativeOrInvalidPath
    case forbiddenBroadDirectory(String)
    case overlapsProtectedVault(String)

    public func localizedMessage(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .emptyNameOrPath:
            return L10n.tr(
                "Enter both a workspace name and a folder path.",
                "Podaj nazwę obszaru roboczego oraz ścieżkę katalogu.",
                lang: lang
            )
        case .relativeOrInvalidPath:
            return L10n.tr(
                "Choose an existing, accessible folder using an absolute path or ~/.",
                "Wybierz istniejący, dostępny katalog, podając ścieżkę bezwzględną lub ~/.",
                lang: lang
            )
        case .forbiddenBroadDirectory(let path):
            return L10n.tr(
                "Cannot use broad system or home root '\(path)' as a single agent workspace. Choose a specific project directory.",
                "Nie można użyć głównego katalogu systemu lub użytkownika „\(path)” jako jednego obszaru roboczego. Wybierz konkretny katalog projektu.",
                lang: lang
            )
        case .overlapsProtectedVault(let vaultName):
            return L10n.tr(
                "Workspace root cannot point directly to credential store '\(vaultName)'.",
                "Katalog obszaru roboczego nie może wskazywać bezpośrednio na magazyn poświadczeń „\(vaultName)”.",
                lang: lang
            )
        }
    }
}

public enum AgentWorkspacePathPolicy {
    /// Let the filesystem resolve links before interpreting any subsequent `..`.
    public static func canonicalPath(
        for rawPath: String,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> String? {
        let path = rawPath == "~" || rawPath.hasPrefix("~/")
            ? homeDirectory + rawPath.dropFirst() : rawPath
        guard path.hasPrefix("/"), !path.utf8.contains(0),
              let resolved = Darwin.realpath(path, nil) else { return nil }
        defer { free(resolved) }
        guard let target = String(validatingUTF8: resolved),
              target == target.trimmingCharacters(in: .whitespacesAndNewlines) else { return nil }
        return PolicyEngine.normalizePath(target, homeDirectory: homeDirectory)
    }

    static func contains(_ path: String, root: String) -> Bool {
        root.hasPrefix("/") && root != "/" && (path == root || path.hasPrefix(root + "/"))
    }

    /// Returns `true` ONLY when `touchedPath` is a filesystem path whose symlink-resolved canonical target resides
    /// strictly inside `canonicalWorkspaceRoot` (`== root` or `hasPrefix(root + "/")`).
    public static func isStrictlyInsideWorkspace(
        touchedPath: String,
        canonicalWorkspaceRoot: String,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> Bool {
        let normRoot = PolicyEngine.normalizePath(canonicalWorkspaceRoot, homeDirectory: homeDirectory)
        guard let target = canonicalPath(for: touchedPath, homeDirectory: homeDirectory) else { return false }
        return contains(target, root: normRoot)
    }

    /// Validates an opt-in workspace directory before adding it so overly broad roots (`/`, `~`, `~/Library`, `/Users`)
    /// or direct credential directories (`~/.ssh`, `~/.aws`) cannot be registered as an agent workspace.
    public static func validateCandidateWorkspacePath(
        name: String,
        rawPath: String,
        existingVaults: [ProtectedVault],
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> Result<String, WorkspaceBoundaryValidationError> {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPath = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty, !trimmedPath.isEmpty else {
            return .failure(.emptyNameOrPath)
        }
        guard trimmedPath.hasPrefix("/") || trimmedPath.hasPrefix("~/") || trimmedPath == "~" else {
            return .failure(.relativeOrInvalidPath)
        }

        var directory: ObjCBool = false
        guard let normHome = canonicalPath(for: homeDirectory, homeDirectory: homeDirectory),
              let canonicalCandidate = canonicalPath(for: trimmedPath, homeDirectory: homeDirectory),
              FileManager.default.fileExists(atPath: canonicalCandidate, isDirectory: &directory),
              directory.boolValue else { return .failure(.relativeOrInvalidPath) }

        let forbiddenExact: Set<String> = [
            "/",
            "/Users",
            "/System",
            "/Library",
            "/Applications",
            "/Volumes",
            "/tmp",
            "/var",
            "/etc",
            "/private",
            "/private/var",
            "/private/etc",
            normHome,
            "\(normHome)/Library",
            "\(normHome)/Documents",
            "\(normHome)/Desktop",
            "\(normHome)/Downloads"
        ]
        if forbiddenExact.contains(canonicalCandidate) {
            return .failure(.forbiddenBroadDirectory((canonicalCandidate as NSString).abbreviatingWithTildeInPath))
        }

        for vault in existingVaults where vault.category != .agentWorkspace {
            for vaultPath in vault.resolvedPaths(homeDirectory: homeDirectory) {
                guard let canonicalVault = canonicalPath(for: vaultPath, homeDirectory: homeDirectory) else { continue }
                if PolicyEngine.pathMatchesVaultPrefix(canonicalCandidate, vaultPrefix: canonicalVault) {
                    return .failure(.overlapsProtectedVault(vault.name))
                }
            }
        }

        return .success(canonicalCandidate)
    }
}
