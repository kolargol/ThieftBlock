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
        readArguments: (Int32) -> [String] = ProcessInspector.argumentsOnly(for:),
        callerInspector: (Int32, UInt64, UInt64, String) -> CodeSignatureSummary = { pid, sec, usec, path in
            CodeSignatureInspector.shared.inspectLiveProcess(pid: pid, startSec: sec, startUsec: usec, executablePath: path)
        }
    ) {
        guard let caller = actor.keychainCaller else { return nil }
        self.caller = caller
        self.argumentsDigest = Self.computeArgumentsDigest(actor.arguments)

        guard isSessionBound else { return }

        let startUs = caller.startTimeMicroseconds ?? 0
        let callerSig = callerInspector(
            caller.pid,
            startUs / 1_000_000,
            startUs % 1_000_000,
            caller.executablePath
        )

        // gh exits after each command. Never broaden its approval to an entire IDE or service.
        if caller.executablePath.hasSuffix("/gh") {
            guard let agent = Self.gitHubSessionCandidate(actor),
                  callerSig.isSigned, callerSig.isValid,
                  let hash = callerSig.cdHash, !hash.isEmpty,
                  Self.supportedGitHubCommand(readArguments(caller.pid)),
                  let start = agent.startTimeMicroseconds else { return }
            let signature = callerInspector(agent.pid, start / 1_000_000, start % 1_000_000, agent.executablePath)
            guard signature.hasVerifiedDeveloperTeam, signature.bundleID == agent.name,
                  signature.teamID == (agent.name == "codex" ? "2DC432GLL2" : "UBF8T346G9"),
                  let agentHash = signature.cdHash, !agentHash.isEmpty else { return }
            sessionAnchor = agent
            gitHubAgentCDHash = agentHash
            directCallerCDHash = hash
            return
        }

        if let anchor = Self.resolveSessionAnchor(
            for: actor,
            directCaller: caller,
            callerHasVerifiedTeam: callerSig.hasVerifiedDeveloperTeam
        ), anchor != caller {
            self.sessionAnchor = anchor
        }

        if callerSig.hasVerifiedDeveloperTeam,
           let cdHash = callerSig.cdHash,
           !cdHash.isEmpty,
           let parsed = PolicyEngine.parseSecurityPasswordQuery(actor.arguments),
           !parsed.service.isEmpty,
           !parsed.hasExtraOperands {
            self.directCallerCDHash = cdHash
            self.approvedService = "\(parsed.subcommand):\(parsed.service)"
        } else if self.sessionAnchor != nil, let cdHash = callerSig.cdHash, !cdHash.isEmpty {
            self.directCallerCDHash = cdHash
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

        if let agentHash = gitHubAgentCDHash {
            guard Self.computeArgumentsDigest(actor.arguments) == argumentsDigest,
                  Self.gitHubSessionCandidate(actor) == sessionAnchor,
                  let current = Self(actor, isSessionBound: true, readArguments: readArguments,
                                     callerInspector: callerInspector) else { return false }
            return current.gitHubAgentCDHash == agentHash && current.directCallerCDHash == directCallerCDHash
        }

        if let anchor = sessionAnchor {
            let matchesAnchor = (actualCaller == anchor) || actor.ancestry.contains { anc in
                anc.pid == anchor.pid
                    && anc.startTimeMicroseconds == anchor.startTimeMicroseconds
                    && anc.executablePath == anchor.executablePath
            }
            guard matchesAnchor else { return false }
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

    static func gitHubQuery(_ actor: ProcessInfoRecord) -> (service: String, named: Bool)? {
        let args = actor.arguments
        // Preserve the five-argument Copilot form. The exact argv digest
        // distinguishes omitted, explicitly empty and named account arguments.
        guard (5...6).contains(args.count), args[0] == "/usr/bin/security",
              args[1] == "find-generic-password", args[2] == "-s",
              args[3].hasPrefix("gh:"), args[3].count > 3, args[4] == "-wa",
              actor.keychainCaller?.executablePath.hasSuffix("/gh") == true else { return nil }
        return (args[3], args.count == 6 && !args[5].isEmpty)
    }

    // Structural evidence for grouping only. Grant creation and reuse also
    // require live identities and an eligible command.
    static func gitHubSessionCandidate(_ actor: ProcessInfoRecord) -> AncestorProcess? {
        guard gitHubQuery(actor) != nil,
              actor.codeSignature.isValid, actor.codeSignature.isApplePlatformBinary,
              actor.suspiciousFlags.isEmpty, actor.supplyChainManager == nil,
              let gh = actor.keychainCaller, gh.scriptPath == nil,
              gh.executablePath.wholeMatch(of: #/\/(opt\/homebrew|usr\/local)\/Cellar\/gh\/[0-9][0-9._]*\/bin\/gh/#) != nil else { return nil }
        return gitHubAgent(actor)
    }

    static func gitHubAgent(_ actor: ProcessInfoRecord) -> AncestorProcess? {
        var parents = actor.ancestry.dropLast()
        if let shell = parents.last, shell.executablePath == "/bin/zsh" {
            guard shell.isInteractiveShell == false, shell.scriptPath == nil else { return nil }
            parents = parents.dropLast()
        }
        guard let agent = parents.last, agent.pid > 1, (agent.startTimeMicroseconds ?? 0) > 0,
              agent.scriptPath == nil, ["codex", "copilot-runtime"].contains(agent.name),
              agent.executablePath.hasPrefix("/"), agent.executablePath.hasSuffix("/" + agent.name) else { return nil }
        return agent
    }

    // Token export, aliases, extensions and unreadable command lines retain per-process approval.
    private static func supportedGitHubCommand(_ args: [String]) -> Bool {
        guard args.count >= 3 else { return false }
        switch args[1] {
        case "api":
            // Fields or an explicit method can turn an API read into a write.
            return args.count == 3 && !args[2].hasPrefix("-") && args[2] != "graphql"
        case "pr": return ["list", "view", "checks", "diff", "status"].contains(args[2])
        case "run", "issue": return ["list", "view"].contains(args[2])
        case "release": return supportedReleaseQuery(args)
        case "repo": return args[2] == "view"
        default: return false
        }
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
        workspaceScope: AgentWorkspaceScope? = nil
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
        if let scopedVault = vaultID, scopedVault != targetVaultID {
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

        if requireValidSignature && (!actor.codeSignature.isValid || actor.codeSignature.isAdHoc) {
            return false
        }
        if action == .allow, let pinned = executableCDHash, !pinned.isEmpty {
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
            guard let actualBundle = actor.codeSignature.bundleID else {
                // Missing signer bundle ID cannot satisfy a bundle-pinned Allow rule; retain path-based Deny enforcement.
                return action == .deny && executablePath == actor.executablePath
            }
            guard expectedBundle == actualBundle else { return false }
        }
        if action == .allow, let expectedScript = pinnedScriptPath, !expectedScript.isEmpty {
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
