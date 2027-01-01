import CryptoKit
import Foundation

public enum RuleAction: String, Codable, CaseIterable, Sendable {
    case allow = "Allow"
    case deny = "Deny"

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .allow: return "Zezwól"
        case .deny: return "Blokuj"
        }
    }
}

public enum MutedAlertScope: String, Codable, CaseIterable, Sendable {
    /// Silences `alertOnly` popups for a specific file/target (and its SQLite `-wal`/`-shm` sidecars) within `vaultID`.
    case targetPath = "targetPath"
    /// Silences all `alertOnly` popups for an entire vault (`vaultID`), while keeping active `HELD` / `STOPPED` enforcement unmuted.
    case vault = "vault"
}

public struct MutedAlertRule: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var vaultID: String
    public var vaultName: String
    public var scope: MutedAlertScope
    public var targetPath: String?
    public var createdAt: Date
    public var note: String?

    public init(
        id: UUID = UUID(),
        vaultID: String,
        vaultName: String,
        scope: MutedAlertScope,
        targetPath: String? = nil,
        createdAt: Date = Date(),
        note: String? = nil
    ) {
        self.id = id
        self.vaultID = vaultID
        self.vaultName = vaultName
        self.scope = scope
        self.targetPath = scope == .targetPath ? targetPath : nil
        self.createdAt = createdAt
        self.note = note
    }

    public static func normalizedTargetPath(_ rawPath: String, homeDirectory: String) -> String {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        if trimmed.hasPrefix("/") || trimmed.hasPrefix("~") {
            let norm = PolicyEngine.normalizePath(trimmed, homeDirectory: homeDirectory)
            return FileAccessMonitor.canonicalizeSQLiteSidecar(norm, forDisplay: true)
        }
        return trimmed
    }

    public func matchesAlertOnlyEvent(_ event: AccessEvent, homeDirectory: String) -> Bool {
        guard event.canMuteAlert, event.vaultID == vaultID else { return false }
        switch scope {
        case .vault:
            return true
        case .targetPath:
            guard let targetPath, !targetPath.isEmpty else { return false }
            return Self.normalizedTargetPath(event.touchedPath, homeDirectory: homeDirectory) == targetPath
        }
    }
}

public enum RuleDuration: String, Codable, CaseIterable, Identifiable, Sendable {
    case once = "Allow Once"
    case session = "This Session"
    case fiveMinutes = "5 Minutes"
    case fifteenMinutes = "15 Minutes"
    case oneHour = "1 Hour"
    case forever = "Always"

    public var id: String { rawValue }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .once: return "Zezwól raz"
        case .session: return "Ta sesja"
        case .fiveMinutes: return "5 minut"
        case .fifteenMinutes: return "15 minut"
        case .oneHour: return "1 godzina"
        case .forever: return "Zawsze"
        }
    }

    public func expirationDate(from now: Date = Date()) -> Date? {
        switch self {
        case .once: return now.addingTimeInterval(60)
        case .fiveMinutes: return now.addingTimeInterval(5 * 60)
        case .fifteenMinutes: return now.addingTimeInterval(15 * 60)
        case .oneHour: return now.addingTimeInterval(60 * 60)
        case .session, .forever: return nil
        }
    }
}

public struct AgentWorkspaceScope: Codable, Equatable, Sendable {
    public var canonicalWorkspaceRoot: String
    public var coordinator: AncestorProcess?
    public var agentCategory: AgentCategory?
    public var attributedAgentName: String?
    public var isSharedHostScope: Bool
    public var isSessionBound: Bool
    /// `true` ONLY when `coordinator` is a verified, dedicated agent/MCP process (e.g. `claude`, `codex`, `mcp-server-*`)
    /// so its descendant tools (`rg`, `git`, `cat`) are authorized strictly inside `canonicalWorkspaceRoot` for the task duration.
    /// Always `false` for shared IDE plugin hosts (`Code Helper (Plugin)`) and unknown attribution so sibling plugins/tools never inherit trust.
    public var allowDescendantToolsOfIdentifiedAgent: Bool
    /// When `allowDescendantToolsOfIdentifiedAgent == false` and the leaf child is a script runner (`node script.js`),
    /// pins the exact script path so other scripts under the same interpreter cannot match.
    public var pinnedChildScriptPath: String?

    public init(
        canonicalWorkspaceRoot: String,
        coordinator: AncestorProcess? = nil,
        agentCategory: AgentCategory? = nil,
        attributedAgentName: String? = nil,
        isSharedHostScope: Bool = false,
        isSessionBound: Bool = false,
        allowDescendantToolsOfIdentifiedAgent: Bool = false,
        pinnedChildScriptPath: String? = nil
    ) {
        self.canonicalWorkspaceRoot = canonicalWorkspaceRoot
        self.coordinator = coordinator
        self.agentCategory = agentCategory
        self.attributedAgentName = attributedAgentName
        self.isSharedHostScope = isSharedHostScope
        self.isSessionBound = isSessionBound
        self.allowDescendantToolsOfIdentifiedAgent = allowDescendantToolsOfIdentifiedAgent
        self.pinnedChildScriptPath = pinnedChildScriptPath
    }

    public func scopeSummary(lang: ResolvedLanguage = L10n.current) -> String {
        let shortRoot = (canonicalWorkspaceRoot as NSString).abbreviatingWithTildeInPath
        if let agentName = attributedAgentName, !agentName.isEmpty {
            if let coord = coordinator {
                return "\(agentName) (PID \(coord.pid)) · \(shortRoot)"
            }
            return "\(agentName) · \(shortRoot)"
        }
        if isSharedHostScope, let coord = coordinator {
            let sharedLabel = L10n.tr("Unknown agent via \(coord.name)", "Nieznany agent przez \(coord.name)", lang: lang)
            return "\(sharedLabel) (PID \(coord.pid)) · \(shortRoot)"
        }
        return shortRoot
    }
}

struct KeychainLookupScope: Codable, Equatable, Sendable {
    let caller: AncestorProcess
    let argumentsDigest: Data
    var sessionAnchor: AncestorProcess? = nil
    var directCallerCDHash: String? = nil
    private var gitHubAgentCDHash: String? = nil
    var approvedService: String? = nil
    /// `true` strictly for single-use 30s `"Allow Next Run Once"` grants on an already-exited top-level caller
    /// (`sessionAnchor == nil`) whose `directCallerCDHash` is cryptographically pinned.
    var allowsSingleNextRunRespawn: Bool? = nil

    var watchedSessionCaller: AncestorProcess {
        sessionAnchor ?? caller
    }

    static func computeArgumentsDigest(_ arguments: [String]) -> Data {
        // argv cannot contain NUL. Preserve argument boundaries without storing account names in rules.
        Data(SHA256.hash(data: Data(arguments.joined(separator: "\0").utf8)))
    }

    init?(
        _ actor: ProcessInfoRecord,
        isSessionBound: Bool = false,
        allowsTimedCallerRespawn: Bool = false,
        allowsSingleNextRunRespawn: Bool = false,
        readArguments: (Int32) -> [String] = ProcessInspector.argumentsOnly(for:),
        callerInspector: (Int32, UInt64, UInt64, String) -> CodeSignatureSummary = { pid, sec, usec, path in
            CodeSignatureInspector.shared.inspectLiveProcess(pid: pid, startSec: sec, startUsec: usec, executablePath: path)
        },
        exitedCallerDiskInspector: ((String) -> CodeSignatureSummary)? = nil
    ) {
        guard let caller = actor.keychainCaller else { return nil }
        self.caller = caller
        self.argumentsDigest = Self.computeArgumentsDigest(actor.arguments)

        guard isSessionBound || allowsTimedCallerRespawn else { return }

        let startUs = caller.startTimeMicroseconds ?? 0
        var callerSig = callerInspector(
            caller.pid,
            startUs / 1_000_000,
            startUs % 1_000_000,
            caller.executablePath
        )
        if (callerSig.cdHash ?? "").isEmpty,
           let diskInspect = exitedCallerDiskInspector,
           (startUs == 0 || ProcessInspector.birthTimestampMicroseconds(for: caller.pid) != startUs) {
            callerSig = diskInspect(caller.executablePath)
        }

        if isSessionBound {
            // gh exits after each command. Never broaden an unbounded session approval to an entire IDE or interactive terminal.
            if Self.isGitHubCLIExecutable(caller) {
                guard let agent = Self.gitHubSessionCandidate(actor),
                      callerSig.isSigned, callerSig.isValid,
                      let hash = callerSig.cdHash, !hash.isEmpty,
                      Self.supportedGitHubCommand(readArguments(caller.pid)),
                      let start = agent.startTimeMicroseconds else { return }
                let signature = callerInspector(agent.pid, start / 1_000_000, start % 1_000_000, agent.executablePath)
                guard Self.isVerifiedGitHubSessionAgentSignature(signature, agent: agent),
                      let agentHash = signature.cdHash, !agentHash.isEmpty else { return }
                sessionAnchor = agent
                gitHubAgentCDHash = agentHash
                directCallerCDHash = hash
                return
            }

            let callerIsSharedPluginHost = AgentAttribution.isSharedPluginHost(
                name: caller.name,
                executablePath: caller.executablePath
            )
            if !callerIsSharedPluginHost,
               let anchor = Self.resolveSessionAnchor(
                for: actor,
                directCaller: caller,
                callerHasVerifiedTeam: callerSig.hasVerifiedDeveloperTeam
            ), anchor != caller {
                self.sessionAnchor = anchor
            }

            if !callerIsSharedPluginHost,
               callerSig.hasVerifiedDeveloperTeam,
               self.sessionAnchor != nil,
               Self.outerAppBundlePath(of: caller.executablePath) != nil,
               let cdHash = callerSig.cdHash,
               !cdHash.isEmpty,
               let parsed = PolicyEngine.parseSecurityPasswordQuery(actor.arguments),
               !parsed.service.isEmpty,
               !parsed.service.hasPrefix("gh:"),
               !parsed.hasExtraOperands {
                self.directCallerCDHash = cdHash
                self.approvedService = "\(parsed.subcommand):\(parsed.service)"
            } else if let cdHash = callerSig.cdHash, !cdHash.isEmpty, (!callerSig.isSigned || callerSig.isValid) {
                self.directCallerCDHash = cdHash
            }
            return
        }

        // Explicitly time-bounded grants (30s next-run `.once`, `.fiveMinutes`, `.fifteenMinutes`, `.oneHour`):
        // populate `directCallerCDHash` and the active parent/enclosing `sessionAnchor` so short-lived CLI callers
        // (`gh`, `git-credential-osxkeychain`, app helpers) match across new PIDs within the approved window while
        // remaining strictly bound to caller binary hash, parent session generation, and exact lookup digest.
        guard !callerSig.isSigned || callerSig.isValid,
              let cdHash = callerSig.cdHash,
              !cdHash.isEmpty else {
            return
        }
        self.directCallerCDHash = cdHash

        let callerIsSharedPluginHost = AgentAttribution.isSharedPluginHost(
            name: caller.name,
            executablePath: caller.executablePath
        )
        if !callerIsSharedPluginHost,
           let appAnchor = Self.resolveSessionAnchor(
            for: actor,
            directCaller: caller,
            callerHasVerifiedTeam: callerSig.hasVerifiedDeveloperTeam
        ), appAnchor != caller {
            self.sessionAnchor = appAnchor
        } else if !callerIsSharedPluginHost,
                  let parentAnchor = Self.resolveTimedParentSessionAnchor(for: actor, directCaller: caller) {
            self.sessionAnchor = parentAnchor
        } else if allowsSingleNextRunRespawn {
            self.allowsSingleNextRunRespawn = true
        }

        if !callerIsSharedPluginHost,
           callerSig.hasVerifiedDeveloperTeam,
           self.sessionAnchor != nil,
           Self.outerAppBundlePath(of: caller.executablePath) != nil,
           let parsed = PolicyEngine.parseSecurityPasswordQuery(actor.arguments),
           !parsed.service.isEmpty,
           !parsed.service.hasPrefix("gh:"),
           !parsed.hasExtraOperands {
            self.approvedService = "\(parsed.subcommand):\(parsed.service)"
        }
    }

    func matches(
        _ actor: ProcessInfoRecord,
        readArguments: (Int32) -> [String] = ProcessInspector.argumentsOnly(for:),
        callerInspector: (Int32, UInt64, UInt64, String) -> CodeSignatureSummary = { pid, sec, usec, path in
            CodeSignatureInspector.shared.inspectLiveProcess(pid: pid, startSec: sec, startUsec: usec, executablePath: path)
        }
    ) -> Bool {
        guard let actualCaller = actor.keychainCaller,
              actualCaller.executablePath == caller.executablePath else {
            return false
        }
        if actor.hasInjectionOrDebugAbuse || actor.supplyChainManager != nil {
            return false
        }

        if let agentHash = gitHubAgentCDHash {
            guard Self.computeArgumentsDigest(actor.arguments) == argumentsDigest,
                  Self.gitHubSessionCandidate(actor) == sessionAnchor,
                  let current = Self(actor, isSessionBound: true, readArguments: readArguments,
                                     callerInspector: callerInspector) else { return false }
            return current.gitHubAgentCDHash == agentHash && current.directCallerCDHash == directCallerCDHash
        }

        if let anchor = sessionAnchor {
            let untrustedPrefixes = ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/"]
            if actor.ancestry.contains(where: { anc in
                untrustedPrefixes.contains(where: { anc.executablePath.hasPrefix($0) })
            }) {
                return false
            }
            if actualCaller != anchor {
                guard let anchorIdx = actor.ancestry.firstIndex(where: { anc in
                    anc.pid == anchor.pid
                        && anc.startTimeMicroseconds == anchor.startTimeMicroseconds
                        && anc.executablePath == anchor.executablePath
                }) else {
                    return false
                }
                let callerIdx = actor.ancestry.lastIndex(where: { $0 == actualCaller }) ?? actor.ancestry.endIndex
                guard anchorIdx < callerIdx else { return false }
                let intermediateHops = actor.ancestry[(anchorIdx + 1)..<callerIdx]
                let shellNames: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh"]
                let allowedTransientHops: Set<String> = [
                    "git", "git-remote-https", "git-remote-http", "git-credential-osxkeychain"
                ]
                let anchorBundle = Self.outerAppBundlePath(of: anchor.executablePath)
                for hop in intermediateHops {
                    if AgentAttribution.isSharedPluginHost(name: hop.name, executablePath: hop.executablePath) {
                        return false
                    }
                    let lowerHop = hop.name.lowercased()
                    if allowedTransientHops.contains(lowerHop) {
                        continue
                    }
                    if hop.executablePath == anchor.executablePath || hop.executablePath == actualCaller.executablePath {
                        continue
                    }
                    if let ab = anchorBundle, Self.outerAppBundlePath(of: hop.executablePath) == ab {
                        continue
                    }
                    if anchor.isInteractiveShell != true && shellNames.contains(lowerHop) && hop.isInteractiveShell != true {
                        continue
                    }
                    return false
                }
            }
            guard let expectedHash = directCallerCDHash, !expectedHash.isEmpty else { return false }
        } else if allowsSingleNextRunRespawn == true {
            guard let expectedHash = directCallerCDHash, !expectedHash.isEmpty else { return false }
        } else {
            guard actualCaller == caller else { return false }
        }

        if let expectedHash = directCallerCDHash, !expectedHash.isEmpty {
            let startUs = actualCaller.startTimeMicroseconds ?? 0
            let sig = callerInspector(
                actualCaller.pid,
                startUs / 1_000_000,
                startUs % 1_000_000,
                actualCaller.executablePath
            )
            if sig.isSigned && !sig.isValid { return false }
            guard sig.cdHash == expectedHash else { return false }
        }

        if let expectedSvc = approvedService {
            guard let parsed = PolicyEngine.parseSecurityPasswordQuery(actor.arguments),
                  !parsed.hasExtraOperands,
                  "\(parsed.subcommand):\(parsed.service)" == expectedSvc else {
                return false
            }
            return true
        }

        return Self.computeArgumentsDigest(actor.arguments) == argumentsDigest
    }

    private static func isGitHubCLIExecutable(_ caller: AncestorProcess) -> Bool {
        let baseName = ProcessInspector.fastLastPathComponent(caller.executablePath)
        return PolicyEngine.canonicalVersionedCLIToolName(baseName).lowercased() == "gh"
    }

    private static func isEligibleGitHubCLIInstallPath(_ path: String) -> Bool {
        if path.wholeMatch(of: #/\/(opt\/homebrew|usr\/local)\/(bin\/gh|Cellar\/gh\/[0-9][0-9._]*\/bin\/gh)/#) != nil {
            return true
        }
        if path == "/opt/local/bin/gh" {
            return true
        }
        if path.contains("/.gemini/antigravity/plugin_data/github/bin/"),
           PolicyEngine.canonicalVersionedCLIToolName(ProcessInspector.fastLastPathComponent(path)).lowercased() == "gh" {
            return true
        }
        return false
    }

    private static func isHomebrewBinaryPath(_ path: String, binaryName: String) -> Bool {
        path == "/opt/homebrew/bin/\(binaryName)"
            || path == "/usr/local/bin/\(binaryName)"
            || (path.hasPrefix("/opt/homebrew/Cellar/\(binaryName)/") && path.hasSuffix("/bin/\(binaryName)"))
            || (path.hasPrefix("/usr/local/Cellar/\(binaryName)/") && path.hasSuffix("/bin/\(binaryName)"))
    }

    private static func isVerifiedGitHubSessionAgentSignature(
        _ signature: CodeSignatureSummary,
        agent: AncestorProcess
    ) -> Bool {
        guard signature.isSigned, signature.isValid, let hash = signature.cdHash, !hash.isEmpty else {
            return false
        }
        switch agent.name {
        case "codex":
            if signature.hasVerifiedDeveloperTeam {
                return signature.bundleID == "codex" && signature.teamID == "2DC432GLL2"
            }
            return signature.isAdHoc && isHomebrewBinaryPath(agent.executablePath, binaryName: "codex")
        case "copilot-runtime":
            return signature.hasVerifiedDeveloperTeam
                && signature.bundleID == "copilot-runtime"
                && signature.teamID == "UBF8T346G9"
        case "claude":
            return signature.hasVerifiedDeveloperTeam && signature.teamID == "Q6L2SF6YDW"
        case "language_server", "language_server_macos_arm", "language_server_macos_x64", "agy":
            return signature.hasVerifiedDeveloperTeam && signature.teamID == "EQHXZ8M8AV"
        default:
            return false
        }
    }

    static func gitHubQuery(_ actor: ProcessInfoRecord) -> (service: String, named: Bool)? {
        let args = actor.arguments
        // Preserve the five-argument Copilot form. The exact argv digest
        // distinguishes omitted, explicitly empty and named account arguments.
        guard (5...6).contains(args.count), args[0] == "/usr/bin/security",
              args[1] == "find-generic-password", args[2] == "-s",
              args[3].hasPrefix("gh:"), args[3].count > 3, args[4] == "-wa",
              let caller = actor.keychainCaller,
              isGitHubCLIExecutable(caller) else { return nil }
        return (args[3], args.count == 6 && !args[5].isEmpty)
    }

    // Structural evidence for grouping only. Grant creation and reuse also
    // require live identities and an eligible command.
    static func gitHubSessionCandidate(_ actor: ProcessInfoRecord) -> AncestorProcess? {
        guard gitHubQuery(actor) != nil,
              actor.codeSignature.isValid, actor.codeSignature.isApplePlatformBinary,
              actor.suspiciousFlags.isEmpty, actor.supplyChainManager == nil,
              let gh = actor.keychainCaller, gh.scriptPath == nil,
              isEligibleGitHubCLIInstallPath(gh.executablePath) else { return nil }
        return gitHubAgent(actor)
    }

    private static let supportedGitHubSessionAgentNames: Set<String> = [
        "codex", "copilot-runtime", "claude",
        "language_server", "language_server_macos_arm", "language_server_macos_x64", "agy"
    ]

    static func gitHubAgent(_ actor: ProcessInfoRecord) -> AncestorProcess? {
        var parents = Array(actor.ancestry.dropLast())
        if let shell = parents.last, shell.executablePath == "/bin/zsh" {
            guard shell.isInteractiveShell == false, shell.scriptPath == nil else { return nil }
            parents.removeLast()
        }
        // Climb past contiguous worker forks of the same agent executable (e.g. `language_server -> language_server`)
        while parents.count >= 2,
              let last = parents.last,
              parents[parents.count - 2].executablePath == last.executablePath,
              parents[parents.count - 2].pid > 1,
              (parents[parents.count - 2].startTimeMicroseconds ?? 0) > 0 {
            parents.removeLast()
        }
        guard let agent = parents.last, agent.pid > 1, (agent.startTimeMicroseconds ?? 0) > 0,
              agent.scriptPath == nil, supportedGitHubSessionAgentNames.contains(agent.name),
              agent.executablePath.hasPrefix("/"), agent.executablePath.hasSuffix("/" + agent.name) else { return nil }
        return agent
    }

    // Token export, aliases, extensions and unreadable command lines retain per-process approval.
    private static func supportedGitHubCommand(_ args: [String]) -> Bool {
        guard args.count >= 3 else { return false }
        switch args[1] {
        case "api":
            return supportedAPIQuery(args)
        case "pr": return ["list", "view", "checks", "diff", "status"].contains(args[2])
        case "run", "issue": return ["list", "view"].contains(args[2])
        case "release": return supportedReleaseQuery(args)
        case "repo": return args[2] == "view"
        default: return false
        }
    }

    // Read-only REST GET queries (`gh api <endpoint> [--paginate] [--slurp] [--jq/-q <filter>]`).
    // Fields (`-f`/`-F`/`--field`/`--raw-field`), `--input`, explicit `-X`/`--method`, or `graphql` are rejected.
    private static func supportedAPIQuery(_ args: [String]) -> Bool {
        guard args.count >= 3 else { return false }
        let endpoint = args[2]
        let lowerEndpoint = endpoint.lowercased()
        guard !endpoint.isEmpty,
              !endpoint.hasPrefix("-"),
              lowerEndpoint != "graphql",
              !lowerEndpoint.hasSuffix("/graphql") else {
            return false
        }
        var index = 3
        while index < args.count {
            let token = args[index]
            index += 1
            switch token {
            case "--paginate", "--slurp":
                continue
            case "--jq", "-q":
                guard index < args.count, !args[index].isEmpty else { return false }
                index += 1
            default:
                return false
            }
        }
        return true
    }

    // Only read-only release queries. In particular, do not allow aliases,
    // shell extensions, browser launches or arbitrary output templates.
    private static func supportedReleaseQuery(_ args: [String]) -> Bool {
        let list = args[2] == "list"
        guard list || args[2] == "view" else { return false }
        var index = 3
        var sawTag = false
        while index < args.count {
            let token = args[index]
            index += 1
            switch token {
            case "--exclude-drafts", "--exclude-pre-releases":
                guard list else { return false }
            case "--json", "--jq", "-q", "--repo", "-R", "--limit", "-L":
                guard index < args.count, !args[index].isEmpty, !args[index].hasPrefix("-") else { return false }
                if token == "--limit" || token == "-L" {
                    guard list, let count = Int(args[index]), count > 0 else { return false }
                }
                index += 1
            default:
                guard !list, !sawTag, token.wholeMatch(of: #/[a-zA-Z0-9_][a-zA-Z0-9._\/+-]*/#) != nil else { return false }
                sawTag = true
            }
        }
        return true
    }

    private static func outerAppBundlePath(of execPath: String) -> String? {
        guard let range = execPath.range(of: ".app/") else { return nil }
        return String(execPath[..<range.lowerBound]) + ".app"
    }

    private static func resolveSessionAnchor(
        for actor: ProcessInfoRecord,
        directCaller: AncestorProcess,
        callerHasVerifiedTeam: Bool
    ) -> AncestorProcess? {
        let callerBundle = outerAppBundlePath(of: directCaller.executablePath)
        let shellNames: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh"]

        for (idx, anc) in actor.ancestry.enumerated() {
            guard anc.pid > 1,
                  let start = anc.startTimeMicroseconds,
                  start > 0,
                  anc.executablePath.hasPrefix("/") else {
                continue
            }
            if anc.executablePath == directCaller.executablePath {
                return anc
            }
            if let cBundle = callerBundle, outerAppBundlePath(of: anc.executablePath) == cBundle {
                return anc
            }
            if callerHasVerifiedTeam,
               let ancBundle = outerAppBundlePath(of: anc.executablePath),
               ancBundle.hasPrefix("/Applications/") {
                let intermediate = actor.ancestry[(idx + 1)...]
                let hasIntermediateShell = intermediate.dropLast().contains {
                    shellNames.contains($0.name.lowercased())
                }
                if !hasIntermediateShell {
                    return anc
                }
            }
        }
        return nil
    }

    /// Resolves the tightest surviving parent session process above a short-lived CLI caller (`gh`, `git-credential-osxkeychain`, etc.)
    /// for explicitly time-bounded approvals (`.once` 30s next-run, `.fiveMinutes`, `.fifteenMinutes`, `.oneHour`).
    private static func resolveTimedParentSessionAnchor(
        for actor: ProcessInfoRecord,
        directCaller: AncestorProcess
    ) -> AncestorProcess? {
        let untrustedPrefixes = ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/"]
        if actor.ancestry.contains(where: { anc in
            untrustedPrefixes.contains(where: { anc.executablePath.hasPrefix($0) })
        }) {
            return nil
        }

        let validParents = actor.ancestry.dropLast().filter { anc in
            anc.pid > 1
                && (anc.startTimeMicroseconds ?? 0) > 0
                && anc.executablePath.hasPrefix("/")
        }
        guard !validParents.isEmpty else { return nil }

        // 1. Prefer the nearest interactive terminal shell (`zsh`/`bash`/`fish` tab) when present so consecutive commands
        //    typed in that exact terminal tab (`zsh -> gh`, `zsh -> git -> git-remote-https -> helper`) share the timed window
        //    without authorizing any other terminal tab or background process.
        if let interactiveShell = validParents.last(where: { $0.isInteractiveShell == true }),
           interactiveShell != directCaller {
            return interactiveShell
        }

        // 2. Otherwise walk upward past transient per-command wrappers (non-interactive subshells, ephemeral `git` transport
        //    children, and contiguous duplicate worker forks of the same daemon such as `language_server -> language_server`).
        let shellNames: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh"]
        let transientGitHelpers: Set<String> = [
            "git", "git-remote-https", "git-remote-http", "git-credential-osxkeychain"
        ]

        var idx = validParents.count - 1
        while idx > 0 {
            let candidate = validParents[idx]
            let lower = candidate.name.lowercased()
            let isNonInteractiveShell = shellNames.contains(lower) && candidate.isInteractiveShell != true
            let isTransientGit = transientGitHelpers.contains(lower)
            let isContiguousDuplicateFork = validParents[idx - 1].executablePath == candidate.executablePath
            if isNonInteractiveShell || isTransientGit || isContiguousDuplicateFork {
                idx -= 1
                continue
            }
            break
        }

        let chosen = validParents[idx]
        return chosen != directCaller ? chosen : nil
    }
}

public struct TrustRule: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var executablePath: String
    public var processName: String
    public var bundleID: String?
    public var teamID: String?
    public var requireValidSignature: Bool
    /// Specific vault ID, or `nil` for all vaults.
    public var vaultID: String?
    public var action: RuleAction
    public var createdAt: Date
    public var expiresAt: Date?
    public var remainingUses: Int?
    /// Optional PID pin used when resuming a single frozen process ("Allow Once") so subsequent invocations by new PIDs remain protected.
    public var allowedPID: Int32?
    /// Kernel birth timestamp (`pbi_start_tvsec * 1_000_000 + pbi_start_tvusec`) bound to `allowedPID` so PID reuse
    /// during the resume grace window can never transfer a single-process approval to a new invocation (`CWE-863`).
    public var allowedPIDStartTimeMicroseconds: UInt64?
    /// Runtime flags (e.g. `ELECTRON_RUN_AS_NODE`, `--headless`) explicitly approved by the user when creating this rule,
    /// while still blocking any newly introduced unapproved injection flags (such as `DYLD_INSERT_LIBRARIES`).
    public var allowedSuspiciousFlags: Set<String>
    public var note: String?
    /// Optional code-identity pin (`CodeSignatureSummary.cdHash`). When set, an Allow rule only matches that exact binary,
    /// so replacing an approved unsigned/ad-hoc CLI in a user-writable directory invalidates the approval.
    public var executableCDHash: String?
    /// Canonical `realpath` of the approved script file (or Python `-m` `__main__.py`) for script-pinned interpreter rules (`CWE-863`).
    public var pinnedScriptPath: String?
    /// SHA-256 hex digest of `pinnedScriptPath` verified against the live file on disk so modifying an approved script invalidates trust.
    public var pinnedScriptSHA256: String?
    var keychainLookup: KeychainLookupScope?
    public var workspaceScope: AgentWorkspaceScope?
    public var hitCount: Int
    public var lastMatchedAt: Date?

    enum CodingKeys: String, CodingKey {
        case id
        case executablePath
        case processName
        case bundleID
        case teamID
        case requireValidSignature
        case vaultID
        case action
        case createdAt
        case expiresAt
        case remainingUses
        case allowedPID
        case allowedPIDStartTimeMicroseconds
        case allowedSuspiciousFlags
        case note
        case executableCDHash
        case pinnedScriptPath
        case pinnedScriptSHA256
        case keychainLookup
        case workspaceScope
        case hitCount
        case lastMatchedAt
    }

    public init(
        id: UUID = UUID(),
        executablePath: String,
        processName: String,
        bundleID: String? = nil,
        teamID: String? = nil,
        requireValidSignature: Bool = false,
        vaultID: String? = nil,
        action: RuleAction,
        createdAt: Date = Date(),
        expiresAt: Date? = nil,
        remainingUses: Int? = nil,
        allowedPID: Int32? = nil,
        allowedPIDStartTimeMicroseconds: UInt64? = nil,
        allowedSuspiciousFlags: Set<String> = [],
        note: String? = nil,
        executableCDHash: String? = nil,
        pinnedScriptPath: String? = nil,
        pinnedScriptSHA256: String? = nil,
        workspaceScope: AgentWorkspaceScope? = nil,
        hitCount: Int = 0,
        lastMatchedAt: Date? = nil
    ) {
        self.id = id
        self.executablePath = executablePath
        self.processName = processName
        self.bundleID = bundleID
        self.teamID = teamID
        self.requireValidSignature = requireValidSignature
        self.vaultID = vaultID
        self.action = action
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.remainingUses = remainingUses
        self.allowedPID = allowedPID
        self.allowedPIDStartTimeMicroseconds = allowedPIDStartTimeMicroseconds
        self.allowedSuspiciousFlags = allowedSuspiciousFlags
        self.note = note
        self.executableCDHash = executableCDHash
        self.pinnedScriptPath = pinnedScriptPath
        self.pinnedScriptSHA256 = pinnedScriptSHA256
        self.workspaceScope = workspaceScope
        self.hitCount = hitCount
        self.lastMatchedAt = lastMatchedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(UUID.self, forKey: .id)
        self.executablePath = try c.decode(String.self, forKey: .executablePath)
        self.processName = try c.decode(String.self, forKey: .processName)
        self.bundleID = try c.decodeIfPresent(String.self, forKey: .bundleID)
        self.teamID = try c.decodeIfPresent(String.self, forKey: .teamID)
        self.requireValidSignature = try c.decode(Bool.self, forKey: .requireValidSignature)
        self.vaultID = try c.decodeIfPresent(String.self, forKey: .vaultID)
        self.action = try c.decode(RuleAction.self, forKey: .action)
        self.createdAt = try c.decode(Date.self, forKey: .createdAt)
        self.expiresAt = try c.decodeIfPresent(Date.self, forKey: .expiresAt)
        self.remainingUses = try c.decodeIfPresent(Int.self, forKey: .remainingUses)
        self.allowedPID = try c.decodeIfPresent(Int32.self, forKey: .allowedPID)
        self.allowedPIDStartTimeMicroseconds = try c.decodeIfPresent(UInt64.self, forKey: .allowedPIDStartTimeMicroseconds)
        self.allowedSuspiciousFlags = try c.decodeIfPresent(Set<String>.self, forKey: .allowedSuspiciousFlags) ?? []
        self.note = try c.decodeIfPresent(String.self, forKey: .note)
        self.executableCDHash = try c.decodeIfPresent(String.self, forKey: .executableCDHash)
        self.pinnedScriptPath = try c.decodeIfPresent(String.self, forKey: .pinnedScriptPath)
        self.pinnedScriptSHA256 = try c.decodeIfPresent(String.self, forKey: .pinnedScriptSHA256)
        self.keychainLookup = try c.decodeIfPresent(KeychainLookupScope.self, forKey: .keychainLookup)
        self.workspaceScope = try c.decodeIfPresent(AgentWorkspaceScope.self, forKey: .workspaceScope)
        self.hitCount = try c.decodeIfPresent(Int.self, forKey: .hitCount) ?? 0
        self.lastMatchedAt = try c.decodeIfPresent(Date.self, forKey: .lastMatchedAt)
    }

    func strippingTelemetry() -> TrustRule {
        var copy = self
        copy.hitCount = 0
        copy.lastMatchedAt = nil
        return copy
    }

    func hasSamePolicySemantics(as other: TrustRule) -> Bool {
        strippingTelemetry() == other.strippingTelemetry()
    }

    private var isPermanentAllow: Bool {
        action == .allow
            && expiresAt == nil
            && remainingUses == nil
            && allowedPID == nil
            && keychainLookup == nil
            && workspaceScope == nil
    }

    var hasCompleteScriptPin: Bool {
        guard vaultID != nil,
              let execHash = executableCDHash, !execHash.isEmpty,
              let scriptPath = pinnedScriptPath, !scriptPath.isEmpty,
              let scriptHash = pinnedScriptSHA256, !scriptHash.isEmpty else {
            return false
        }
        return true
    }

    var isBlockedInterpreterAllow: Bool {
        guard isPermanentAllow,
              ProcessInfoRecord.isScriptRunner(executablePath: executablePath, processName: processName) else {
            return false
        }
        return !hasCompleteScriptPin
    }

    var isBlockedGenericUtilityAllow: Bool {
        guard action == .allow,
              allowedPID == nil,
              keychainLookup == nil,
              workspaceScope == nil,
              pinnedScriptPath == nil,
              ProcessInfoRecord.isGenericReaderOrExfiltrationLOLBin(
                  executablePath: executablePath,
                  processName: processName
              ) else {
            return false
        }
        return (expiresAt == nil && remainingUses == nil) || vaultID == nil
    }

    public func isExpired(at now: Date = Date()) -> Bool {
        if let remaining = remainingUses, remaining <= 0 {
            return true
        }
        if let exp = expiresAt, now >= exp {
            return true
        }
        return false
    }

    public func permitsSuspiciousFlags(_ flags: [String]) -> Bool {
        guard !flags.isEmpty else { return true }
        return flags.allSatisfy { allowedSuspiciousFlags.contains($0) }
    }

    public func matches(
        actor: ProcessInfoRecord,
        targetVaultID: String,
        touchedPath: String? = nil,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        now: Date = Date()
    ) -> Bool {
        let target = workspaceScope == nil ? nil : touchedPath.flatMap {
            AgentWorkspacePathPolicy.canonicalPath(for: $0, homeDirectory: homeDirectory)
        }
        return matchesResolvedAccess(actor: actor, targetVaultID: targetVaultID, canonicalTarget: target, now: now)
    }

    func matchesResolvedAccess(
        actor: ProcessInfoRecord, targetVaultID: String, canonicalTarget: String?, now: Date
    ) -> Bool {
        guard !isExpired(at: now) else { return false }
        if let pinnedPID = allowedPID {
            guard actor.pid == pinnedPID else { return false }
            if action == .allow {
                guard let expectedStart = allowedPIDStartTimeMicroseconds, expectedStart > 0 else {
                    return false
                }
                let actualStart = actor.startTimeMicroseconds ?? ProcessInspector.birthTimestampMicroseconds(for: actor.pid)
                guard actualStart == expectedStart else {
                    return false
                }
            }
        }
        if let scopedVault = vaultID, scopedVault != targetVaultID,
           !(action == .allow && keychainLookup != nil && targetVaultID == "pm.keychain") {
            return false
        }
        if action == .allow {
            if let keychainLookup {
                guard keychainLookup.matches(actor) else { return false }
            } else if actor.isKeychainPasswordLookup && allowedPID == nil {
                // A legacy grant for the shared Apple CLI says nothing about its caller.
                return false
            }
        }
        if action == .allow && !permitsSuspiciousFlags(actor.suspiciousFlags) {
            return false
        }

        // Workspace-scoped temporary task approval enforcement:
        // - Never valid across all vaults (`vaultID` must be non-nil and equal `targetVaultID`)
        // - Never valid permanently (must carry `expiresAt`, `isSessionBound`, `allowedPID`, or `remainingUses`)
        // - Must target a real path whose canonical `realpath` stays strictly inside `canonicalWorkspaceRoot`
        // - Fails closed on ambiguous ancestry (`ppid > 1` with missing/broken parent or unverified generation)
        // - Dedicated identified agent coordinators authorize their descendant tools inside that workspace only,
        //   while shared IDE plugin hosts and unattributed callers strictly pin the exact child binary/script identity.
        if action == .allow, let scope = workspaceScope {
            guard let scopedVault = vaultID, !scopedVault.isEmpty, scopedVault == targetVaultID else {
                return false
            }
            guard expiresAt != nil || scope.isSessionBound || allowedPID != nil || remainingUses != nil else {
                return false
            }
            guard let canonicalTarget,
                  AgentWorkspacePathPolicy.contains(canonicalTarget, root: scope.canonicalWorkspaceRoot) else {
                return false
            }

            let attribution = AgentAttribution.analyze(actor)
            if allowedPID == nil && attribution.hasAmbiguousAncestry {
                return false
            }

            guard scope.coordinator != nil || allowedPID != nil else { return false }
            if let coord = scope.coordinator {
                guard let coordStart = coord.startTimeMicroseconds, coordStart > 0 else {
                    return false
                }
                guard Self.actorChainContainsCoordinator(actor: actor, coordinator: coord) else {
                    return false
                }
                if scope.allowDescendantToolsOfIdentifiedAgent && !scope.isSharedHostScope {
                    guard case .identified(_, _, let nearest) = attribution.agentState else { return false }
                    return nearest.pid == coord.pid && nearest.startTimeMicroseconds == coordStart
                }
                if scope.isSharedHostScope {
                    guard case .unknownSharedHost(let host) = attribution.agentState,
                          host.pid == coord.pid else { return false }
                } else if scope.agentCategory == nil, allowedPID == nil {
                    guard case .unknown = attribution.agentState else { return false }
                }
            }

            guard executablePath == actor.executablePath else { return false }
            if let pinnedScript = scope.pinnedChildScriptPath {
                guard !pinnedScript.isEmpty,
                      AgentAttribution.extractActorScriptPath(actor) == pinnedScript else {
                    return false
                }
            } else if actor.isScriptRunner && allowedPID == nil {
                // Unattributed inline interpreter runs (`python3 -c`, `node -e`) cannot match multi-process workspace rules.
                return false
            }
        }

        if action == .deny {
            if !executablePath.isEmpty && executablePath == actor.executablePath {
                return true
            }
            if let expectedBundle = bundleID, !expectedBundle.isEmpty,
               let expectedTeam = teamID, !expectedTeam.isEmpty,
               !CodeSignatureSummary.isVolatileLinkerAdHocIdentifier(expectedBundle) {
                return actor.codeSignature.isSigned
                    && actor.codeSignature.isValid
                    && !actor.codeSignature.isAdHoc
                    && actor.codeSignature.bundleID == expectedBundle
                    && actor.codeSignature.teamID == expectedTeam
            }
            return false
        }

        if isBlockedGenericUtilityAllow {
            return false
        }
        if allowedPID == nil,
           keychainLookup == nil,
           workspaceScope == nil,
           pinnedScriptPath == nil,
           ((expiresAt == nil && remainingUses == nil) || vaultID == nil),
           actor.isGenericReaderOrExfiltrationLOLBin {
            return false
        }

        if requireValidSignature && (!actor.codeSignature.isValid || actor.codeSignature.isAdHoc) {
            return false
        }
        if let pinned = executableCDHash, !pinned.isEmpty {
            guard let actual = actor.codeSignature.cdHash, actual == pinned else {
                return false
            }
        }
        if let expectedTeam = teamID, !expectedTeam.isEmpty {
            if actor.codeSignature.teamID != expectedTeam {
                return false
            }
        }
        if let expectedBundle = bundleID, !expectedBundle.isEmpty {
            guard let actualBundle = actor.codeSignature.bundleID, expectedBundle == actualBundle else {
                return false
            }
        }
        if let expectedScript = pinnedScriptPath, !expectedScript.isEmpty {
            guard let expectedScriptHash = pinnedScriptSHA256, !expectedScriptHash.isEmpty,
                  let liveScript = actor.resolveVerifiableScriptFile(),
                  liveScript.canonicalPath == expectedScript,
                  liveScript.sha256 == expectedScriptHash else {
                return false
            }
        }
        // Team + bundle rules can also match a different executable path (never for script-pinned interpreter rules).
        let bundlePinned = pinnedScriptPath == nil && bundleID?.isEmpty == false && teamID?.isEmpty == false
        guard bundlePinned || executablePath == actor.executablePath else { return false }
        if isPermanentAllow {
            guard !isBlockedInterpreterAllow else { return false }
            if actor.isScriptRunner {
                return hasCompleteScriptPin
            }
        }
        return true
    }

    private static func actorChainContainsCoordinator(
        actor: ProcessInfoRecord,
        coordinator: AncestorProcess
    ) -> Bool {
        let actorScript = AgentAttribution.extractActorScriptPath(actor)
        if actor.pid == coordinator.pid,
           actor.startTimeMicroseconds == coordinator.startTimeMicroseconds,
           actor.executablePath == coordinator.executablePath,
           (coordinator.scriptPath == nil || actorScript == coordinator.scriptPath) {
            return true
        }
        for anc in actor.ancestry {
            if anc.pid == coordinator.pid,
               anc.startTimeMicroseconds == coordinator.startTimeMicroseconds,
               anc.executablePath == coordinator.executablePath,
               (coordinator.scriptPath == nil || anc.scriptPath == coordinator.scriptPath) {
                return true
            }
        }
        return false
    }
}
