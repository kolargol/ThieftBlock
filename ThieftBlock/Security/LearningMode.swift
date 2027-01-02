import Foundation

public enum LearningDuration: String, Codable, CaseIterable, Identifiable, Sendable {
    case oneHour = "1h"
    case sixHours = "6h"
    case twentyFourHours = "24h"
    case threeDays = "72h"

    public var id: String { rawValue }

    public var seconds: TimeInterval {
        switch self {
        case .oneHour: return 3_600
        case .sixHours: return 6 * 3_600
        case .twentyFourHours: return 24 * 3_600
        case .threeDays: return 72 * 3_600
        }
    }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .oneHour:
            return L10n.tr("1 Hour", "1 godzina", lang: lang)
        case .sixHours:
            return L10n.tr("6 Hours", "6 godzin", lang: lang)
        case .twentyFourHours:
            return L10n.tr("24 Hours (Recommended)", "24 godziny (zalecane)", lang: lang)
        case .threeDays:
            return L10n.tr("3 Days", "3 dni", lang: lang)
        }
    }

    public func localizedShortLabel(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .oneHour:
            return L10n.tr("1h", "1 godz.", lang: lang)
        case .sixHours:
            return L10n.tr("6h", "6 godz.", lang: lang)
        case .twentyFourHours:
            return L10n.tr("24h", "24 godz.", lang: lang)
        case .threeDays:
            return L10n.tr("3d", "3 dni", lang: lang)
        }
    }
}

public enum LearningSessionPhase: String, Codable, Equatable, Sendable {
    case inactive
    case active
    case pendingReview
}

public enum LearningIdentityTier: String, Codable, Equatable, Sendable {
    case verifiedVendorOrApple
    case hashPinnedBinary
    case hashPinnedScript

    public func localizedBadge(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .verifiedVendorOrApple:
            return L10n.tr("Verified Signature", "Zweryfikowany podpis", lang: lang)
        case .hashPinnedBinary:
            return L10n.tr("Hash-Pinned Binary", "Przypięty skrót programu", lang: lang)
        case .hashPinnedScript:
            return L10n.tr("Hash-Pinned Script", "Przypięty skrót skryptu", lang: lang)
        }
    }
}

public enum LearningExclusionReason: String, Codable, Equatable, Sendable {
    case genericSystemOrNetworkUtility
    case interactiveShellOrLauncher
    case unpinnedOrInlineScript
    case keychainCLILookup
    case dangerousCredentialCommand
    case runtimeInjectionOrDebugFlags
    case supplyChainLifecycleHook
    case unapprovedExternalTransfer
    case untrustedStagingLocation
    case unsignedOrUnverifiedCode
    case ineligibleVaultCategory
    case crossToolVaultMismatch

    public func localizedExplanation(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .genericSystemOrNetworkUtility:
            return L10n.tr(
                "Generic file, archive, or network utility — permanent trust would let any command read or exfiltrate this vault.",
                "Ogólne narzędzie plikowe, archiwizujące lub sieciowe — stałe zaufanie pozwoliłoby dowolnemu poleceniu odczytać ten sejf.",
                lang: lang
            )
        case .interactiveShellOrLauncher:
            return L10n.tr(
                "Interactive shell or generic command launcher — cannot be trusted permanently.",
                "Powłoka interaktywna lub ogólny program uruchamiający — nie może otrzymać stałego zaufania.",
                lang: lang
            )
        case .unpinnedOrInlineScript:
            return L10n.tr(
                "Inline script (-c/-e), REPL, or preload hook without a hash-pinned script file on disk.",
                "Skrypt inline (-c/-e), tryb interaktywny lub flaga preload bez przypiętego skrótem pliku skryptu.",
                lang: lang
            )
        case .keychainCLILookup:
            return L10n.tr(
                "Keychain lookup via /usr/bin/security — use caller-bound Session or timed approvals instead.",
                "Zapytanie do Pęku kluczy przez /usr/bin/security — użyj zgody na sesję lub ograniczonej czasowo.",
                lang: lang
            )
        case .dangerousCredentialCommand:
            return L10n.tr(
                "Plaintext credential export, agent forwarding, or password prompt command — never eligible for permanent trust.",
                "Polecenie eksportu jawnych sekretów, przekazywania agenta lub okna hasła — wykluczone ze stałego zaufania.",
                lang: lang
            )
        case .runtimeInjectionOrDebugFlags:
            return L10n.tr(
                "Process carried runtime injection, debugger, or environment hook flags.",
                "Proces posiadał flagi wstrzykiwania kodu, debugowania lub niebezpiecznych zmiennych środowiskowych.",
                lang: lang
            )
        case .supplyChainLifecycleHook:
            return L10n.tr(
                "Spawned under a package-manager lifecycle hook (npm, pip, cargo, brew, etc.).",
                "Uruchomiono z poziomu skryptu instalacyjnego menedżera pakietów (npm, pip, cargo, brew itp.).",
                lang: lang
            )
        case .unapprovedExternalTransfer:
            return L10n.tr(
                "Observed alongside an unapproved external drive, network share, or cloud-sync write.",
                "Zaobserwowano jednocześnie z niezatwierdzonym zapisem na dysk zewnętrzny, udział sieciowy lub chmurę.",
                lang: lang
            )
        case .untrustedStagingLocation:
            return L10n.tr(
                "Executed from a temporary, Downloads, Desktop, Trash, or mounted volume path.",
                "Uruchomiono z katalogu tymczasowego, Pobrane, Biurko, Kosz lub zamontowanego obrazu/woluminu.",
                lang: lang
            )
        case .unsignedOrUnverifiedCode:
            return L10n.tr(
                "Unsigned binary, invalid code signature, or unattributed access-time change.",
                "Niepodpisany program, nieprawidłowy podpis kodu lub nieprzypisana zmiana czasu dostępu.",
                lang: lang
            )
        case .ineligibleVaultCategory:
            return L10n.tr(
                "Decoy canary tripwires and AI agent workspace boundaries never accept permanent rules.",
                "Pliki-pułapki Canary oraz granice obszarów roboczych AI nie dopuszczają stałych reguł.",
                lang: lang
            )
        case .crossToolVaultMismatch:
            return L10n.tr(
                "CLI tool accessed credentials belonging to a different tool within a shared vault.",
                "Narzędzie CLI sięgnęło po poświadczenia innego narzędzia we współdzielonym sejfie.",
                lang: lang
            )
        }
    }
}

public struct LearnedRuleCandidate: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let vaultID: String
    public var vaultName: String
    public let vaultCategory: VaultCategory
    public let executablePath: String
    public var processName: String
    public var displaySubject: String
    public var bundleID: String?
    public var teamID: String?
    public var signingAuthority: String?
    public var isApplePlatformBinary: Bool
    public var isAdHocSigned: Bool
    public var executableCDHash: String?
    public var pinnedScriptPath: String?
    public var pinnedScriptSHA256: String?
    public var identityTier: LearningIdentityTier?
    public var exclusionReason: LearningExclusionReason?
    public var observationCount: Int
    public let firstObservedAt: Date
    public var lastObservedAt: Date
    public var sampleTouchedPath: String
    public var sampleCommandPreview: String?

    public var isEligible: Bool {
        exclusionReason == nil && identityTier != nil
    }

    public func localizedVaultDisplayName(lang: ResolvedLanguage = L10n.current) -> String {
        L10n.localizedVaultName(id: vaultID, fallbackName: vaultName, lang: lang)
    }

    public func localizedSigningDetail(lang: ResolvedLanguage = L10n.current) -> String {
        if isApplePlatformBinary && !isAdHocSigned {
            return L10n.tr("Apple Platform", "Systemowy Apple", lang: lang)
        }
        if let team = teamID, !team.isEmpty {
            if let bid = bundleID, !bid.isEmpty {
                return "\(bid) (\(team))"
            }
            return "\(L10n.tr("Team", "Zespół", lang: lang)) \(team)"
        }
        if let hash = executableCDHash, !hash.isEmpty {
            return "CDHash \(hash.prefix(12))…"
        }
        return L10n.tr("Unverified", "Niezweryfikowany", lang: lang)
    }
}

public struct LearningSessionState: Codable, Equatable, Sendable {
    public static let maxStoredCandidates = 250

    public var phase: LearningSessionPhase
    public var duration: LearningDuration
    public var startedAt: Date?
    public var endsAt: Date?
    /// Fail-closed enforcement mode restored immediately when the learning window ends (`.armedHold` or `.strictStop`).
    public var postLearningMode: VaultProtectionMode
    public var candidates: [LearnedRuleCandidate]

    public init(
        phase: LearningSessionPhase = .inactive,
        duration: LearningDuration = .twentyFourHours,
        startedAt: Date? = nil,
        endsAt: Date? = nil,
        postLearningMode: VaultProtectionMode = .armedHold,
        candidates: [LearnedRuleCandidate] = []
    ) {
        self.phase = phase
        self.duration = duration
        self.startedAt = startedAt
        self.endsAt = endsAt
        self.postLearningMode = (postLearningMode == .strictStop) ? .strictStop : .armedHold
        self.candidates = candidates
    }

    public var eligibleCandidates: [LearnedRuleCandidate] {
        candidates
            .filter(\.isEligible)
            .sorted(by: Self.sortCandidates)
    }

    public var excludedCandidates: [LearnedRuleCandidate] {
        candidates
            .filter { !$0.isEligible }
            .sorted { lhs, rhs in
                if lhs.observationCount != rhs.observationCount {
                    return lhs.observationCount > rhs.observationCount
                }
                return lhs.lastObservedAt > rhs.lastObservedAt
            }
    }

    public func remainingSeconds(at now: Date = Date()) -> TimeInterval {
        guard phase == .active, let endsAt else { return 0 }
        return max(0, endsAt.timeIntervalSince(now))
    }

    public func progressFraction(at now: Date = Date()) -> Double {
        guard phase == .active, let startedAt, let endsAt else {
            return phase == .pendingReview ? 1.0 : 0.0
        }
        let total = max(1, endsAt.timeIntervalSince(startedAt))
        let elapsed = min(max(0, now.timeIntervalSince(startedAt)), total)
        return elapsed / total
    }

    private static func sortCandidates(_ lhs: LearnedRuleCandidate, _ rhs: LearnedRuleCandidate) -> Bool {
        let lhsVerified = (lhs.identityTier == .verifiedVendorOrApple)
        let rhsVerified = (rhs.identityTier == .verifiedVendorOrApple)
        if lhsVerified != rhsVerified {
            return lhsVerified && !rhsVerified
        }
        if lhs.observationCount != rhs.observationCount {
            return lhs.observationCount > rhs.observationCount
        }
        return lhs.lastObservedAt > rhs.lastObservedAt
    }
}

public struct LearningPromotionOutcome: Equatable, Sendable {
    public let createdRulesCount: Int
    public let skippedTamperedOrMissingNames: [String]

    public init(createdRulesCount: Int, skippedTamperedOrMissingNames: [String]) {
        self.createdRulesCount = createdRulesCount
        self.skippedTamperedOrMissingNames = skippedTamperedOrMissingNames
    }
}

enum LearningCandidateEvaluator {
    private static let maxSampleTextLength = 220

    private static let shellsAndGenericLaunchers: Set<String> = [
        "sh", "bash", "zsh", "fish", "dash", "ksh", "rksh", "mksh", "oksh", "csh", "tcsh", "pwsh",
        "env", "nohup", "timeout", "caffeinate", "arch", "xcrun", "open",
        "xargs", "expect", "tclsh", "wish", "jsc", "jjs", "m4",
        "osascript", "login", "su", "sudo", "doas",
        "launchctl", "screen", "tmux"
    ]

    private static let extraBroadOrDangerousTools: Set<String> = [
        "awk", "gawk", "nawk", "mawk", "sed", "gsed", "ed", "ex", "vi", "vim", "nvim",
        "xattr", "afhash", "sftp", "scp",
        "dtrace", "dtruss", "sample", "heap", "vmmap", "atos", "frida", "cycript"
    ]

    private static let forbiddenThreatKinds: Set<ThreatKind> = [
        .canaryTripwire,
        .fakePasswordPrompt,
        .keychainCLIDump,
        .clipboardOrHistoryScraping,
        .symlinkOrAliasBypass,
        .hijackedOrTamperedApp,
        .heuristicDataLeak,
        .supplyChainScript,
        .codeInjectionOrFlagAbuse
    ]

    static func isUntrustedExecutionOrScriptPath(_ rawPath: String, homeDirectory: String) -> Bool {
        guard rawPath.hasPrefix("/"), !rawPath.contains("\0") else { return true }
        let normHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let norm = PolicyEngine.normalizePath(rawPath, homeDirectory: normHome)
        let untrustedPrefixes: [String] = [
            "/tmp/",
            "/private/tmp/",
            "/var/tmp/",
            "/private/var/tmp/",
            "/Volumes/",
            "/Network/",
            "/net/",
            "/Users/Shared/",
            "\(normHome)/Downloads/",
            "\(normHome)/Desktop/",
            "\(normHome)/.Trash/"
        ]
        if norm == "/tmp" || norm == "/private/tmp" || norm == "/var/tmp" || norm == "/private/var/tmp" || norm == "/Volumes" {
            return true
        }
        return untrustedPrefixes.contains(where: { norm.hasPrefix($0) })
    }

    static func carriesDangerousCredentialCommandArguments(_ actor: ProcessInfoRecord, touchedPath: String, homeDirectory: String) -> Bool {
        let lowerName = ProcessInspector.fastLastPathComponent(actor.executablePath).lowercased()
        let args = actor.arguments
        let lowerArgs = args.map { $0.lowercased() }

        if PolicyEngine.ownerToolTransferReason(
            processName: actor.processName,
            arguments: args,
            matchedPath: touchedPath,
            homeDirectory: homeDirectory,
            isDirectFileOpen: true,
            stdinRegularFilePath: actor.stdinRegularFilePath
        ) != nil {
            return true
        }

        if lowerName == "gpg" || lowerName == "gpg2" {
            if lowerArgs.contains(where: { $0.contains("export-secret") }) {
                return true
            }
        }
        if lowerName == "gh" {
            if lowerArgs.contains("auth") && lowerArgs.contains("token") {
                return true
            }
        }
        if lowerName == "aws" && PolicyEngine.requestsAWSCredentials(args) {
            return true
        }
        if lowerName == "gcloud" && lowerArgs.contains(where: { $0.contains("print-access-token") || $0.contains("print-identity-token") }) {
            return true
        }
        if lowerName == "op" && lowerArgs.dropFirst().contains(where: {
            ["read", "item", "document", "inject", "run"].contains($0)
        }) {
            return true
        }
        if lowerName.hasPrefix("git-credential-") && lowerArgs.contains("get") {
            return true
        }
        if lowerName == "ssh" {
            // Never permanently whitelist agent-forwarding (`-A` / `ForwardAgent=yes`) invocations (`CWE-863`)
            for tok in args.dropFirst() {
                if tok == "--" { break }
                if tok == "-A" || (tok.hasPrefix("-") && !tok.hasPrefix("--") && tok.count > 2 && tok.dropFirst().contains("A")) {
                    return true
                }
                let lowerTok = tok.lowercased()
                if lowerTok.contains("forwardagent=yes") || lowerTok.contains("forwardagent=true") {
                    return true
                }
            }
        }
        if lowerName == "ssh-add" {
            if args.dropFirst().contains(where: { ["-D", "-d", "-x", "-X", "-e", "-s"].contains($0) }) {
                return true
            }
        }
        return false
    }

    static func classify(
        event: AccessEvent,
        vault: ProtectedVault?,
        existingRules: [TrustRule],
        homeDirectory: String,
        now: Date = Date()
    ) -> LearnedRuleCandidate? {
        // Ignore Self-Guard internal tamper notices, built-in owner accesses, and events already resolved by a user rule.
        guard !event.isSelfGuardNotice,
              event.matchedRuleID == nil,
              event.threatKind != .ownerAccess,
              event.threatKind != .trustedRule,
              event.verdict != .allowed,
              !event.vaultID.isEmpty else {
            return nil
        }

        // Gate 1: Vault category eligibility (never Canary Tripwires or AI Agent Workspaces)
        if event.vaultCategory == .canaryTrap || event.vaultCategory == .agentWorkspace
            || vault?.category == .canaryTrap || vault?.category == .agentWorkspace {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .ineligibleVaultCategory, homeDirectory: homeDirectory)
        }

        // Gate 2: Unattributed access-time heuristics or empty executable path
        let actor = event.actor
        if event.readerUnconfirmed || actor.pid <= 0 || !actor.executablePath.hasPrefix("/") {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .unsignedOrUnverifiedCode, homeDirectory: homeDirectory)
        }

        // Gate 3: Unapproved external / network / cloud-sync transfer observation
        if let transfer = event.transferObservation, !transfer.isApprovedDestination {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .unapprovedExternalTransfer, homeDirectory: homeDirectory)
        }

        // Gate 4: Runtime code-injection, debugger, or suspicious environment flags (`CWE-94`, `CWE-426`)
        if actor.hasInjectionOrDebugAbuse || !actor.suspiciousFlags.isEmpty {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .runtimeInjectionOrDebugFlags, homeDirectory: homeDirectory)
        }

        // Gate 5: Supply-chain package-manager lifecycle hooks (`CWE-829`)
        if actor.supplyChainManager != nil || event.threatKind == .supplyChainScript {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .supplyChainLifecycleHook, homeDirectory: homeDirectory)
        }

        // Gate 6: `/usr/bin/security` Keychain password lookups (session/timed only, never permanent binary trust)
        if actor.isKeychainPasswordLookup || event.threatKind == .keychainCLIDump {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .keychainCLILookup, homeDirectory: homeDirectory)
        }

        // Gate 7: Dangerous credential extraction / spoofing / symlink bypass threat classes & CLI flags
        if forbiddenThreatKinds.contains(event.threatKind)
            || carriesDangerousCredentialCommandArguments(actor, touchedPath: event.touchedPath, homeDirectory: homeDirectory) {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .dangerousCredentialCommand, homeDirectory: homeDirectory)
        }

        let execBase = ProcessInspector.fastLastPathComponent(actor.executablePath).lowercased()
        let procLower = actor.processName.lowercased()

        // Gate 8: Shells, generic launchers, and generic file/archive/network LOLBins (`CWE-78`, `CWE-863`)
        if shellsAndGenericLaunchers.contains(execBase) || shellsAndGenericLaunchers.contains(procLower) {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .interactiveShellOrLauncher, homeDirectory: homeDirectory)
        }
        if actor.isGenericReaderOrExfiltrationLOLBin
            || extraBroadOrDangerousTools.contains(execBase)
            || extraBroadOrDangerousTools.contains(procLower) {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .genericSystemOrNetworkUtility, homeDirectory: homeDirectory)
        }

        // Gate 9: Untrusted temporary / Downloads / Desktop / mounted volume execution location (`CWE-426`)
        if isUntrustedExecutionOrScriptPath(actor.executablePath, homeDirectory: homeDirectory) {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .untrustedStagingLocation, homeDirectory: homeDirectory)
        }

        // Gate 10: Script runners require a concrete regular script file outside untrusted staging + SHA-256 + interpreter CDHash
        var resolvedScript: (canonicalPath: String, sha256: String)? = nil
        if actor.isScriptRunner {
            guard let pin = actor.resolveVerifiableScriptFile(homeDirectory: homeDirectory) else {
                return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .unpinnedOrInlineScript, homeDirectory: homeDirectory)
            }
            if isUntrustedExecutionOrScriptPath(pin.canonicalPath, homeDirectory: homeDirectory) {
                return makeCandidate(event: event, scriptPin: pin, tier: nil, exclusion: .untrustedStagingLocation, homeDirectory: homeDirectory)
            }
            resolvedScript = pin
        }

        // Multi-tool vault cross-target check (`CWE-863`)
        if let vault,
           PolicyEngine.violatesMultiToolVaultScoping(
               actor: actor,
               vault: vault,
               touchedPath: event.touchedPath,
               homeDirectory: homeDirectory
           ) {
            return makeCandidate(event: event, scriptPin: resolvedScript, tier: nil, exclusion: .crossToolVaultMismatch, homeDirectory: homeDirectory)
        }

        // Cryptographic code identity verification (`CWE-290`, `CWE-345`)
        let sig = actor.codeSignature
        guard sig.isSigned, sig.isValid else {
            return makeCandidate(event: event, scriptPin: resolvedScript, tier: nil, exclusion: .unsignedOrUnverifiedCode, homeDirectory: homeDirectory)
        }

        let hasStableBundleID = (sig.bundleID?.isEmpty == false)
            && !CodeSignatureSummary.isVolatileLinkerAdHocIdentifier(sig.bundleID)
        let hasVerifiedPlatformOrTeam = hasStableBundleID
            && ((sig.isApplePlatformBinary && !sig.isAdHoc) || sig.hasVerifiedDeveloperTeam)
        let cdHash = (sig.cdHash?.isEmpty == false) ? sig.cdHash : nil

        let tier: LearningIdentityTier
        if resolvedScript != nil {
            guard cdHash != nil else {
                return makeCandidate(event: event, scriptPin: resolvedScript, tier: nil, exclusion: .unsignedOrUnverifiedCode, homeDirectory: homeDirectory)
            }
            tier = .hashPinnedScript
        } else if hasVerifiedPlatformOrTeam {
            tier = .verifiedVendorOrApple
        } else if cdHash != nil {
            tier = .hashPinnedBinary
        } else {
            return makeCandidate(event: event, scriptPin: nil, tier: nil, exclusion: .unsignedOrUnverifiedCode, homeDirectory: homeDirectory)
        }

        // Skip candidates already covered by an active non-PID permanent user rule
        let alreadyCoveredByPermanentRule = existingRules.contains { rule in
            !rule.isExpired(at: now)
                && rule.allowedPID == nil
                && rule.expiresAt == nil
                && rule.remainingUses == nil
                && rule.matches(actor: actor, targetVaultID: event.vaultID, now: now)
        }
        if alreadyCoveredByPermanentRule {
            return nil
        }

        return makeCandidate(event: event, scriptPin: resolvedScript, tier: tier, exclusion: nil, homeDirectory: homeDirectory)
    }

    private static func makeCandidate(
        event: AccessEvent,
        scriptPin: (canonicalPath: String, sha256: String)?,
        tier: LearningIdentityTier?,
        exclusion: LearningExclusionReason?,
        homeDirectory: String
    ) -> LearnedRuleCandidate {
        let normExec = PolicyEngine.normalizePath(event.actor.executablePath, homeDirectory: homeDirectory)
        let scriptPath = scriptPin?.canonicalPath
        let rawSubject: String = {
            if let sp = scriptPath {
                return "\(event.actor.processName) (\(ProcessInspector.fastLastPathComponent(sp)))"
            }
            return event.actor.isScriptRunner ? event.actor.effectiveDisplayName : event.actor.processName
        }()
        let cleanSubject = L10n.sanitizeDisplayText(rawSubject)
        let cleanTouched = String(L10n.sanitizeDisplayText(event.touchedPath).prefix(maxSampleTextLength))
        let cleanPreview = event.compactCommandPreview.map {
            String(L10n.sanitizeDisplayText($0).prefix(maxSampleTextLength))
        }
        let idKey = "\(event.vaultID)::\(normExec)::\(scriptPath ?? "")::\(exclusion?.rawValue ?? "eligible")"
        let sig = event.actor.codeSignature

        return LearnedRuleCandidate(
            id: idKey,
            vaultID: event.vaultID,
            vaultName: L10n.sanitizeDisplayText(event.vaultName),
            vaultCategory: event.vaultCategory,
            executablePath: normExec,
            processName: L10n.sanitizeDisplayText(event.actor.processName),
            displaySubject: cleanSubject,
            bundleID: sig.bundleID,
            teamID: sig.teamID,
            signingAuthority: sig.signingAuthority.map { L10n.sanitizeDisplayText($0) },
            isApplePlatformBinary: sig.isApplePlatformBinary,
            isAdHocSigned: sig.isAdHoc,
            executableCDHash: sig.cdHash,
            pinnedScriptPath: scriptPath,
            pinnedScriptSHA256: scriptPin?.sha256,
            identityTier: tier,
            exclusionReason: exclusion,
            observationCount: 1,
            firstObservedAt: event.timestamp,
            lastObservedAt: event.timestamp,
            sampleTouchedPath: cleanTouched,
            sampleCommandPreview: cleanPreview
        )
    }

    /// Re-verifies the candidate's on-disk executable signature and (if applicable) pinned script SHA-256 at promotion time
    /// to prevent TOCTOU binary/script replacement attacks (`CWE-367`, `CWE-345`), and builds a strictly vault-scoped rule.
    static func verifyAndBuildPermanentRule(
        for candidate: LearnedRuleCandidate,
        targetVault: ProtectedVault,
        homeDirectory: String,
        now: Date = Date(),
        executableInspector: (String) -> CodeSignatureSummary = { path in
            CodeSignatureInspector.shared.inspect(executableOrBundlePath: path)
        },
        scriptHashReader: (String) -> String? = { path in
            CodeSignatureInspector.sha256Hex(forFileAt: path)
        }
    ) -> TrustRule? {
        guard candidate.isEligible,
              let tier = candidate.identityTier,
              !candidate.vaultID.isEmpty,
              targetVault.id == candidate.vaultID,
              targetVault.category != .canaryTrap,
              targetVault.category != .agentWorkspace,
              !isUntrustedExecutionOrScriptPath(candidate.executablePath, homeDirectory: homeDirectory) else {
            return nil
        }

        let execBase = ProcessInspector.fastLastPathComponent(candidate.executablePath).lowercased()
        if shellsAndGenericLaunchers.contains(execBase)
            || extraBroadOrDangerousTools.contains(execBase)
            || ProcessInfoRecord.isGenericReaderOrExfiltrationLOLBin(
                executablePath: candidate.executablePath,
                processName: candidate.processName,
                signingIdentifier: candidate.bundleID
            ) {
            return nil
        }

        let liveSig = executableInspector(candidate.executablePath)
        guard liveSig.isSigned, liveSig.isValid else {
            return nil
        }

        let codePin: String?
        switch tier {
        case .verifiedVendorOrApple:
            guard candidate.pinnedScriptPath == nil else { return nil }
            if candidate.isApplePlatformBinary {
                guard liveSig.isApplePlatformBinary, !liveSig.isAdHoc else { return nil }
                if let expectedBundle = candidate.bundleID, !expectedBundle.isEmpty, liveSig.bundleID != expectedBundle {
                    return nil
                }
            } else {
                guard !liveSig.isAdHoc,
                      liveSig.hasVerifiedDeveloperTeam,
                      let expectedTeam = candidate.teamID, !expectedTeam.isEmpty,
                      liveSig.teamID == expectedTeam,
                      let expectedBundle = candidate.bundleID, !expectedBundle.isEmpty,
                      liveSig.bundleID == expectedBundle else {
                    return nil
                }
            }
            codePin = nil

        case .hashPinnedBinary:
            guard candidate.pinnedScriptPath == nil,
                  let expectedHash = candidate.executableCDHash, !expectedHash.isEmpty,
                  liveSig.cdHash == expectedHash else {
                return nil
            }
            codePin = expectedHash

        case .hashPinnedScript:
            guard let scriptPath = candidate.pinnedScriptPath,
                  !scriptPath.isEmpty,
                  !isUntrustedExecutionOrScriptPath(scriptPath, homeDirectory: homeDirectory),
                  let expectedScriptSHA = candidate.pinnedScriptSHA256,
                  !expectedScriptSHA.isEmpty,
                  let expectedInterpHash = candidate.executableCDHash,
                  !expectedInterpHash.isEmpty,
                  liveSig.cdHash == expectedInterpHash,
                  scriptHashReader(scriptPath) == expectedScriptSHA else {
                return nil
            }
            codePin = expectedInterpHash
        }

        return TrustRule(
            executablePath: candidate.executablePath,
            processName: candidate.processName,
            bundleID: liveSig.bundleID,
            teamID: liveSig.teamID,
            requireValidSignature: liveSig.isValid && !liveSig.isAdHoc,
            vaultID: candidate.vaultID,
            action: .allow,
            createdAt: now,
            expiresAt: nil,
            note: "Approved from Learning Mode",
            executableCDHash: codePin,
            pinnedScriptPath: candidate.pinnedScriptPath,
            pinnedScriptSHA256: candidate.pinnedScriptSHA256
        )
    }
}
