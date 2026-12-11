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
        let normalized = Self.normalizePath(rawPath, homeDirectory: homeDirectory)
        guard !normalized.isEmpty else { return nil }
        if Self.isNonSecretRuntimeCachePath(normalized) {
            return nil
        }

        // Prefer most specific path match (longest prefix), with canary traps prioritized.
        var bestMatch: (vault: ProtectedVault, length: Int)?

        for vault in vaults where vault.mode != .disabled {
            for candidate in vault.resolvedPaths(homeDirectory: homeDirectory) {
                let normCandidate = Self.normalizePath(candidate, homeDirectory: homeDirectory)
                if Self.pathMatchesVaultPrefix(normalized, vaultPrefix: normCandidate) {
                    let score = normCandidate.count + (vault.category == .canaryTrap ? 10_000 : 0)
                    if bestMatch == nil || score > bestMatch!.length {
                        bestMatch = (vault, score)
                    }
                }
            }
        }
        return bestMatch?.vault
    }

    public static func pathMatchesVaultPrefix(_ normalizedPath: String, vaultPrefix: String) -> Bool {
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

    /// Evaluates whether `actor` is allowed to perform `operation` on `touchedPath`.
    public func evaluateFileAccess(
        actor: ProcessInfoRecord,
        touchedPath: String,
        operation: String = "reads",
        vaults: [ProtectedVault],
        rules: [TrustRule],
        globalMode: VaultProtectionMode = .armedHold,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        now: Date = Date()
    ) -> PolicyDecision? {
        guard globalMode != .disabled else { return nil }
        guard let vault = matchingVault(forPath: touchedPath, in: vaults, homeDirectory: homeDirectory) else {
            return nil
        }

        let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: vault.mode)
        guard effectiveMode != .disabled else { return nil }

        // 1. Explicit User Trust Rules (Deny overrides Allow)
        let matchingRules = rules.filter { $0.matches(actor: actor, targetVaultID: vault.id, now: now) }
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
        if let allowRule = matchingRules.first(where: { $0.action == .allow }), !actor.hasInjectionOrDebugAbuse {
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

        // 4. Verify Genuine Vault Owner Identity
        switch verifyOwner(actor: actor, vault: vault, homeDirectory: homeDirectory) {
        case .authorizedOwner(let note):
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
        case .notOwner:
            break
        }

        // 5. Non-owner process reaching for protected vault
        let threatKind: ThreatKind = (actor.supplyChainManager != nil)
            ? .supplyChainScript
            : .unauthorizedVaultAccess
        let reason: String
        if let pkg = actor.supplyChainManager {
            reason = "Supply-chain script (\(pkg) › \(actor.processName)) attempted to access \(vault.name)."
        } else {
            reason = "\(actor.displayChain) is not an authorized owner of \(vault.name)."
        }

        return PolicyDecision(
            vault: vault,
            touchedPath: touchedPath,
            operation: operation,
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
        now: Date = Date()
    ) -> PolicyDecision? {
        guard var decision = evaluateFileAccess(
            actor: actor,
            touchedPath: match.matchedPath,
            operation: match.isScriptBodyMatch ? "scripts" : "reads",
            vaults: vaults,
            rules: rules,
            globalMode: globalMode,
            homeDirectory: homeDirectory,
            now: now
        ) else {
            return nil
        }

        if decision.verdict != .allowed {
            if match.isSymlinkAlias && decision.threatKind == .unauthorizedVaultAccess {
                decision.threatKind = .symlinkOrAliasBypass
                decision.reason = "\(actor.displayChain) accessed \(decision.vault.name) through symlink alias '\(match.rawArgument)'."
            } else if match.isScriptBodyMatch && decision.threatKind == .unauthorizedVaultAccess {
                decision.threatKind = .shellOrScriptSecretAccess
                decision.reason = "Script/command executed by \(actor.displayChain) targets protected secret \(match.matchedPath)."
            }
        }
        return decision
    }

    /// Detects command-line credential harvesting techniques common to macOS infostealers
    /// (e.g., `security find-generic-password -w -s "Chrome Safe Storage"`, `security dump-keychain`,
    /// `osascript` fake hidden-answer prompts, supply-chain `ssh-add` agent queries, and `pbpaste` clipboard scraping).
    public func evaluateCommandLineThreat(
        actor: ProcessInfoRecord,
        vaults: [ProtectedVault],
        rules: [TrustRule],
        globalMode: VaultProtectionMode = .armedHold,
        now: Date = Date()
    ) -> PolicyDecision? {
        guard globalMode != .disabled else { return nil }
        let name = actor.processName.lowercased()
        let fullArgs = actor.arguments.joined(separator: " ")
        let lowerArgs = fullArgs.lowercased()
        let isInlineShell = ["sh", "bash", "zsh", "dash", "ksh", "fish"].contains(name) && lowerArgs.contains(" -c ")

        // A. `/usr/bin/security` Keychain password extraction (direct or wrapped in `sh -c`)
        if name == "security" || (isInlineShell && lowerArgs.contains("security ")) {
            let dangerousSubcommands = [
                "dump-keychain",
                "find-generic-password",
                "find-internet-password",
                "export"
            ]
            let matchedSub = dangerousSubcommands.first { lowerArgs.contains($0) }
            if let sub = matchedSub {
                let targetedVault = vaults.first { v in
                    v.mode != .disabled && v.keychainServiceLabels.contains { label in
                        lowerArgs.contains(label.lowercased())
                    }
                } ?? vaults.first { $0.id == "pm.keychain" && $0.mode != .disabled }

                guard let vault = targetedVault else { return nil }
                let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: vault.mode)
                guard effectiveMode != .disabled else { return nil }

                if rules.contains(where: { $0.action == .allow && $0.matches(actor: actor, targetVaultID: vault.id, now: now) }) {
                    return PolicyDecision(
                        vault: vault,
                        touchedPath: "/usr/bin/security \(sub)",
                        operation: "queries",
                        verdict: .allowed,
                        threatKind: .trustedRule,
                        reason: "Allowed by user rule for security CLI."
                    )
                }

                return PolicyDecision(
                    vault: vault,
                    touchedPath: "Keychain query (\(sub))",
                    operation: "extracts",
                    verdict: Self.unauthorizedVerdict(for: effectiveMode),
                    threatKind: .keychainCLIDump,
                    reason: "\(actor.displayChain) invoked `security \(sub)` to extract secrets from \(vault.name)."
                )
            }
        }

        // B. `osascript` fake macOS password prompt (`display dialog ... hidden answer`, direct or wrapped in `sh -c`)
        if (name == "osascript" || (isInlineShell && lowerArgs.contains("osascript")))
            && lowerArgs.contains("display dialog")
            && lowerArgs.contains("hidden answer") {
            guard let keychainVault = vaults.first(where: { $0.id == "pm.keychain" && $0.mode != .disabled }) else {
                return nil
            }
            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: keychainVault.mode)
            return PolicyDecision(
                vault: keychainVault,
                touchedPath: "AppleScript hidden-answer dialog",
                operation: "prompts",
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .fakePasswordPrompt,
                reason: "\(actor.displayChain) launched an AppleScript password spoofing dialog (`with hidden answer`)."
            )
        }

        // C. Supply-chain `ssh-add` agent socket dumping (`ssh-add -L` / `-l` / `-D` inside package install scripts)
        if (name == "ssh-add" || (isInlineShell && lowerArgs.contains("ssh-add"))),
           let pkg = actor.supplyChainManager,
           (lowerArgs.contains(" -l") || lowerArgs.contains(" -d")) {
            guard let sshVault = vaults.first(where: { $0.id == "shell.ssh" && $0.mode != .disabled }) else {
                return nil
            }
            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: sshVault.mode)
            return PolicyDecision(
                vault: sshVault,
                touchedPath: "$SSH_AUTH_SOCK (ssh-add)",
                operation: "queries",
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .sshAgentAbuse,
                reason: "Supply-chain package run (\(pkg)) invoked `ssh-add` against SSH agent socket."
            )
        }

        // D. Supply-chain `pbpaste` clipboard secret harvesting
        if (name == "pbpaste" || (isInlineShell && lowerArgs.contains("pbpaste"))),
           let pkg = actor.supplyChainManager {
            guard let keychainVault = vaults.first(where: { $0.id == "pm.keychain" && $0.mode != .disabled }) else {
                return nil
            }
            let effectiveMode = Self.resolveEffectiveMode(globalMode: globalMode, vaultMode: keychainVault.mode)
            return PolicyDecision(
                vault: keychainVault,
                touchedPath: "macOS Pasteboard (pbpaste)",
                operation: "scrapes",
                verdict: Self.unauthorizedVerdict(for: effectiveMode),
                threatKind: .clipboardOrHistoryScraping,
                reason: "Supply-chain package run (\(pkg)) attempted to scrape clipboard contents via `pbpaste`."
            )
        }

        return nil
    }

    // MARK: - Internal Owner Verification

    private enum OwnerCheckResult {
        case authorizedOwner(String)
        case hijackedImpersonator(String)
        case supplyChainAbuse(String)
        case notOwner
    }

    private func verifyOwner(actor: ProcessInfoRecord, vault: ProtectedVault, homeDirectory: String) -> OwnerCheckResult {
        let matcher = vault.ownerMatcher

        // 1. Check Bundle ID prefix match
        if let bundleID = actor.codeSignature.bundleID {
            let matchesBundlePrefix = matcher.allowedBundleIDPrefixes.contains { prefix in
                bundleID == prefix || bundleID.hasPrefix(prefix)
            }
            if matchesBundlePrefix {
                if matcher.requireValidCodeSignatureForApps {
                    guard actor.codeSignature.isSigned && actor.codeSignature.isValid && !actor.codeSignature.isAdHoc else {
                        return .hijackedImpersonator(
                            "\(actor.processName) claims bundle ID \(bundleID) for \(vault.name), but its code signature is invalid or ad-hoc."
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

        // 2. Check if binary name impersonates a protected browser/password manager without matching bundle/signature!
        if vault.category == .browser || vault.category == .passwordManager {
            let cleanVaultName = vault.name.lowercased()
            let cleanProcName = actor.processName.lowercased()
            if cleanVaultName != "macos keychain" && (cleanProcName == cleanVaultName || cleanProcName.contains(cleanVaultName)) {
                return .hijackedImpersonator(
                    "Unverified binary '\(actor.processName)' at \(actor.executablePath) is impersonating \(vault.name)."
                )
            }
        }

        // 3. Check Apple Platform system process allowlist (never generic shells!)
        if matcher.allowedAppleProcessNames.contains(actor.processName) {
            if actor.codeSignature.isValid && actor.codeSignature.isApplePlatformBinary {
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

        // 3c. Verified vendor-signed browsers & password managers reading macOS Keychain via Security.framework
        if vault.id == "pm.keychain",
           actor.codeSignature.isSigned,
           actor.codeSignature.isValid,
           !actor.codeSignature.isAdHoc,
           let bundleID = actor.codeSignature.bundleID,
           let teamID = actor.codeSignature.teamID,
           Self.isVerifiedKeychainClientApp(bundleID: bundleID, teamID: teamID) {
            return .authorizedOwner("Verified signed vault client (\(bundleID)) accessing macOS Keychain.")
        }

        // 3d. Apple launchd-spawned (`ppid == 1`) Signed System Volume daemons accessing macOS Keychain (`networkserviceproxy`, `identityservicesd`, `rapportd`, `apsd`, etc.)
        if vault.id == "pm.keychain",
           Self.isVerifiedAppleLaunchdKeychainDaemon(actor) {
            return .authorizedOwner("Verified macOS system daemon (\(actor.processName)) accessing Keychain.")
        }

        // 3e. Apple Terminal.app `/etc/zshrc_Apple_Terminal` & `/etc/bashrc_Apple_Terminal` tab-close session history archiver
        //     (`/bin/cp ~/.zsh_history ~/.zsh_sessions/<UUID>.history`)
        if vault.id == "shell.history",
           Self.isAppleTerminalShellSessionArchiver(actor: actor, homeDirectory: homeDirectory) {
            return .authorizedOwner("Verified macOS Terminal shell session history archiver (\(actor.processName)).")
        }

        // 3f. Core macOS launchd-managed OS indexers & system file daemons (Spotlight mdworker_shared, Time Machine backupd, XProtect syspolicyd)
        if Self.isVerifiedMacOSSystemFileDaemon(actor) {
            return .authorizedOwner("Verified macOS system service (\(actor.processName)) indexing/scanning metadata.")
        }

        // 4. Check CLI tool executable names (e.g. `ssh`, `aws`, `az`, `git`, `kubectl`)
        if matcher.allowedExecutableNames.contains(actor.processName) {
            // Guard against a poisoned npm/pip/cargo install running `aws` or `ssh` in a postinstall hook!
            if let pkg = actor.supplyChainManager,
               !matcher.allowedExecutableNames.contains(pkg) {
                return .supplyChainAbuse(pkg)
            }
            // Ensure binary isn't running from /tmp or ~/Downloads masquerading as `aws` or `ssh`
            let suspiciousDirs = ["/tmp/", "/private/tmp/", "/var/tmp/", "/Downloads/"]
            if suspiciousDirs.contains(where: { actor.executablePath.contains($0) }) {
                return .hijackedImpersonator(
                    "Untrusted binary '\(actor.processName)' running from temporary/downloads directory (\(actor.executablePath))."
                )
            }
            return .authorizedOwner("Authorized CLI tool (\(actor.processName)) for \(vault.name).")
        }

        return .notOwner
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

    public static func normalizePath(_ rawPath: String, homeDirectory: String) -> String {
        var path = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if path == "~" {
            path = homeDirectory
        } else if path.hasPrefix("~/") {
            path = homeDirectory + String(path.dropFirst(1))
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

    private static func isVerifiedKeychainClientApp(bundleID: String, teamID: String) -> Bool {
        let trustedClients: [(prefix: String, teams: Set<String>)] = [
            ("com.google.Chrome", ["EQHXZ8M8AV"]),
            ("org.mozilla.firefox", ["43AQ936H96"]),
            ("com.1password.", ["2BUA8C4S2C"]),
            ("com.agilebits.onepassword", ["2BUA8C4S2C"]),
            ("me.proton.pass", ["2SB5Z68H26", "6UN54H93QT"])
        ]
        return trustedClients.contains { client in
            (bundleID == client.prefix || bundleID.hasPrefix(client.prefix)) && client.teams.contains(teamID)
        }
    }

    /// Excludes non-secret WebGL/Metal shader, bytecode, and crashpad cache directories inside Chromium/Electron/Browser folders.
    public static func isNonSecretRuntimeCachePath(_ normalizedPath: String) -> Bool {
        let cacheSegments = [
            "/GPUCache/",
            "/GraphiteDawnCache/",
            "/DawnGraphiteCache/",
            "/DawnWebGPUCache/",
            "/DawnCache/",
            "/ShaderCache/",
            "/GrShaderCache/",
            "/Code Cache/",
            "/Crashpad/"
        ]
        if cacheSegments.contains(where: { normalizedPath.contains($0) }) {
            return true
        }
        return cacheSegments.contains { seg in
            normalizedPath.hasSuffix(String(seg.dropLast()))
        }
    }

    /// Verifies launchd-spawned (`ppid == 1`) Apple Signed System Volume background indexers/scanners
    /// (`mdworker_shared`, `mdworker`, `mds`, `mds_stores`, `corespotlightd`, `backupd`, `syspolicyd`).
    private static func isVerifiedMacOSSystemFileDaemon(_ actor: ProcessInfoRecord) -> Bool {
        guard actor.ppid == 1,
              actor.codeSignature.isSigned,
              actor.codeSignature.isValid,
              actor.codeSignature.isApplePlatformBinary,
              !actor.hasInjectionOrDebugAbuse,
              actor.supplyChainManager == nil else {
            return false
        }

        let allowedSystemDaemons: [(execPrefix: String, bundlePrefix: String)] = [
            ("/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker", "com.apple.mdworker"),
            ("/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mds", "com.apple.mds"),
            ("/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/CoreSpotlight.framework/", "com.apple.corespotlightd"),
            ("/System/Library/CoreServices/backupd.bundle/", "com.apple.backupd"),
            ("/usr/libexec/syspolicyd", "com.apple.syspolicyd")
        ]

        let bundleID = actor.codeSignature.bundleID ?? ""
        return allowedSystemDaemons.contains { rule in
            actor.executablePath.hasPrefix(rule.execPrefix) && bundleID.hasPrefix(rule.bundlePrefix)
        }
    }

    /// Authorizes genuine launchd-spawned (`ppid == 1`) Apple Signed System Volume daemons (`networkserviceproxy`, `rapportd`,
    /// `identityservicesd`, `apsd`, `sharingd`, `bird`, etc.) opening Keychain locks/databases via `Security.framework`,
    /// while NEVER authorizing user-invocable extractors (`/usr/bin/security`, `/usr/bin/osascript`, `/bin/*`, `/usr/bin/sqlite3`).
    private static func isVerifiedAppleLaunchdKeychainDaemon(_ actor: ProcessInfoRecord) -> Bool {
        guard actor.ppid == 1,
              actor.codeSignature.isSigned,
              actor.codeSignature.isValid,
              actor.codeSignature.isApplePlatformBinary,
              !actor.codeSignature.isAdHoc,
              !actor.hasInjectionOrDebugAbuse,
              actor.supplyChainManager == nil,
              let bundleID = actor.codeSignature.bundleID,
              bundleID.hasPrefix("com.apple.") else {
            return false
        }

        let ssvDaemonPrefixes = [
            "/usr/libexec/",
            "/System/Library/",
            "/System/Applications/",
            "/System/Volumes/Preboot/Cryptexes/",
            "/System/Cryptexes/",
            "/usr/sbin/"
        ]
        return ssvDaemonPrefixes.contains { actor.executablePath.hasPrefix($0) }
    }

    /// Fast pre-check + full signature verification for macOS `/etc/zshrc_Apple_Terminal` & `/etc/bashrc_Apple_Terminal`,
    /// which run `/bin/cp ~/.zsh_history ~/.zsh_sessions/<UUID>.history` whenever a Terminal tab or window closes.
    public static func isAppleTerminalShellSessionArchiver(
        actor: ProcessInfoRecord,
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
            executablePath: actor.executablePath,
            arguments: actor.arguments,
            homeDirectory: homeDirectory
        )
    }

    public static func isAppleTerminalShellSessionArchiverFast(
        executablePath: String,
        arguments: [String],
        homeDirectory: String
    ) -> Bool {
        let allowedSystemArchiverBinaries: Set<String> = ["/bin/cp", "/bin/mv", "/usr/bin/touch", "/bin/rm"]
        guard allowedSystemArchiverBinaries.contains(executablePath) else {
            return false
        }

        let normHome = normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let allowedHistoryLocations = [
            "\(normHome)/.zsh_history",
            "\(normHome)/.zsh_sessions",
            "\(normHome)/.bash_history",
            "\(normHome)/.bash_sessions"
        ]
        let sessionDirPrefixes = [
            "\(normHome)/.zsh_sessions/",
            "\(normHome)/.bash_sessions/"
        ]

        let pathArgs = arguments.dropFirst().filter { !$0.hasPrefix("-") && !$0.isEmpty }
        guard !pathArgs.isEmpty else { return false }

        // Every path operand must stay strictly inside the user's shell history / session directories
        for rawOperand in pathArgs {
            let normOp = normalizePath(rawOperand, homeDirectory: normHome)
            let insideHistory = allowedHistoryLocations.contains { loc in
                normOp == loc || normOp.hasPrefix(loc + "/")
            }
            if !insideHistory {
                return false
            }
        }

        // For cp/mv, require at least 2 operands and at least one operand inside ~/.zsh_sessions/ or ~/.bash_sessions/
        // so copying ~/.zsh_history anywhere outside ~/.zsh_sessions/ remains strictly blocked!
        if executablePath == "/bin/cp" || executablePath == "/bin/mv" {
            guard pathArgs.count >= 2 else { return false }
            let touchesSessionArchive = pathArgs.contains { raw in
                let norm = normalizePath(raw, homeDirectory: normHome)
                return sessionDirPrefixes.contains { norm.hasPrefix($0) }
            }
            return touchesSessionArchive
        }

        // For touch/rm, all operands must be inside ~/.zsh_sessions/ or ~/.bash_sessions/
        return pathArgs.allSatisfy { raw in
            let norm = normalizePath(raw, homeDirectory: normHome)
            return sessionDirPrefixes.contains { norm.hasPrefix($0) }
        }
    }
}
