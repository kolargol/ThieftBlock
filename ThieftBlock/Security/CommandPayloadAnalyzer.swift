import Darwin
import Foundation

public struct PayloadTargetMatch: Equatable, Sendable {
    public var matchedPath: String
    public var rawArgument: String
    public var isSymlinkAlias: Bool
    public var isScriptBodyMatch: Bool

    public init(
        matchedPath: String,
        rawArgument: String,
        isSymlinkAlias: Bool = false,
        isScriptBodyMatch: Bool = false
    ) {
        self.matchedPath = matchedPath
        self.rawArgument = rawArgument
        self.isSymlinkAlias = isSymlinkAlias
        self.isScriptBodyMatch = isScriptBodyMatch
    }
}

/// Inspects process command-line arguments (`argv`), current working directory (`cwd`),
/// symlink targets, inline `-c`/`-e` code one-liners, and user script files (`./steal.sh`, `python3 steal.py`)
/// to detect sub-millisecond CLI & script reads of protected secrets at `exec` time.
public enum CommandPayloadAnalyzer {
    private static let scriptInterpreters: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh", "fish",
        "python", "python3", "python3.11", "python3.12", "python3.13", "python3.14",
        "node", "bun", "deno", "ruby", "perl", "php", "awk"
    ]

    private static let optionPrefixes: [String] = [
        "if=", "of=", "--file=", "--in=", "--input=", "--key=",
        "--identity=", "--config=", "--database=", "--user-data-dir=", "--data=", "--data-binary=",
        "--data-raw=", "--data-urlencode=", "--upload-file=", "--unix-socket=",
        "unix-connect:", "unix-client:", "unix:", "file://"
    ]

    /// Relative vault markers used to detect embedded vault paths and SDK credential loaders inside inline code (`python3 -c`, `bash -c`) and script files (`s3cmd`, `steal.py`).
    private static let embeddedVaultMarkers: [(needle: String, relativeExpanded: String)] = [
        (".thieftblock-canary", ".thieftblock-canary"),
        (".ssh/", ".ssh"),
        ("/.ssh", ".ssh"),
        ("import paramiko", ".ssh"),
        ("from paramiko", ".ssh"),
        (".aws/", ".aws"),
        ("/.aws", ".aws"),
        ("import boto3", ".aws"),
        ("from boto3", ".aws"),
        ("import botocore", ".aws"),
        ("from botocore", ".aws"),
        (".s3cfg", ".s3cfg"),
        ("from S3 ", ".s3cfg"),
        ("from S3.", ".s3cfg"),
        ("import S3", ".s3cfg"),
        (".azure/", ".azure"),
        ("/.azure", ".azure"),
        (".kube/", ".kube"),
        ("/.kube", ".kube"),
        (".config/gcloud", ".config/gcloud"),
        (".gnupg/", ".gnupg"),
        ("/.gnupg", ".gnupg"),
        ("--export-secret", ".gnupg"),
        ("credentials.tfrc.json", ".terraform.d/credentials.tfrc.json"),
        (".npmrc", ".npmrc"),
        (".pypirc", ".pypirc"),
        (".netrc", ".netrc"),
        (".git-credentials", ".git-credentials"),
        (".docker/config.json", ".docker/config.json"),
        (".config/gh/hosts.yml", ".config/gh/hosts.yml"),
        (".cargo/credentials", ".cargo/credentials.toml"),
        (".gem/credentials", ".gem/credentials"),
        (".composer/auth.json", ".composer/auth.json"),
        (".pgpass", ".pgpass"),
        (".my.cnf", ".my.cnf"),
        (".zsh_history", ".zsh_history"),
        (".bash_history", ".bash_history"),
        (".psql_history", ".psql_history"),
        (".mysql_history", ".mysql_history"),
        ("Library/Safari", "Library/Safari"),
        ("Library/Cookies", "Library/Cookies"),
        ("Google/Chrome", "Library/Application Support/Google/Chrome"),
        ("Firefox/Profiles", "Library/Application Support/Firefox/Profiles"),
        ("2BUA8C4S2C.com.1password", "Library/Group Containers/2BUA8C4S2C.com.1password"),
        ("Application Support/1Password", "Library/Application Support/1Password"),
        ("Application Support/Proton Pass", "Library/Application Support/Proton Pass"),
        ("me.proton.pass", "Library/Containers/me.proton.pass.catalyst"),
        ("Library/Keychains", "Library/Keychains"),
        ("group.com.apple.notes", "Library/Group Containers/group.com.apple.notes"),
        ("NoteStore.sqlite", "Library/Group Containers/group.com.apple.notes"),
        ("Library/Messages", "Library/Messages"),
        ("Messages/chat.db", "Library/Messages"),
        ("Library/Mail", "Library/Mail"),
        // A bundle identifier alone is also a preferences domain or source-code search term.
        // Match container paths so an identifier cannot manufacture a mail storage access.
        ("com.apple.mail/Data/Library/Mail Downloads", "Library/Containers/com.apple.mail/Data/Library/Mail Downloads"),
        ("Application Support/Proton Mail", "Library/Application Support/Proton Mail"),
        ("Application Support/protonmail", "Library/Application Support/protonmail"),
        ("Library/Thunderbird", "Library/Thunderbird/Profiles"),
        ("Thunderbird/Profiles", "Library/Thunderbird/Profiles"),
        ("UBF8T346G9.Office/Outlook", "Library/Group Containers/UBF8T346G9.Office/Outlook"),
        ("com.microsoft.Outlook/Data/Library/Application Support/Microsoft", "Library/Containers/com.microsoft.Outlook/Data/Library/Application Support/Microsoft"),
        ("Application Support/Spark Desktop", "Library/Application Support/Spark Desktop"),
        ("Group Containers/3L68KQB4HG.group.com.readdle.smartemail", "Library/Group Containers/3L68KQB4HG.group.com.readdle.smartemail"),
        ("com.readdle.smartemail-Mac/Data/Library/Application Support/Spark", "Library/Containers/com.readdle.smartemail-Mac/Data/Library/Application Support/Spark"),
        ("Application Support/Superhuman", "Library/Application Support/Superhuman"),
        ("Application Support/MailMate", "Library/Application Support/MailMate")
    ]

    /// Only macOS metadata tools at their exact system paths receive the exemption.
    static func isTrustedMetadataListingTool(executablePath: String?, processName: String) -> Bool {
        switch (processName, executablePath) {
        case ("ls", "/bin/ls"), ("stat", "/usr/bin/stat"): return true
        default: return false
        }
    }

    /// Cheap positive hint only. Full analysis still resolves symlinks, flags and script contents.
    static func directVaultOperand(
        processName: String,
        executablePath: String? = nil,
        arguments: [String],
        cwd: String?,
        watchedPrefixes: [String],
        homeDirectory: String
    ) -> String? {
        guard !isTrustedMetadataListingTool(executablePath: executablePath, processName: processName) else {
            return nil
        }
        for operand in arguments.dropFirst() where !operand.isEmpty && !operand.hasPrefix("-") {
            let path: String
            if operand.hasPrefix("/") || operand.hasPrefix("~/") {
                path = operand
            } else if let cwd {
                path = cwd + "/" + operand
            } else {
                continue
            }
            let normalized = PolicyEngine.normalizePath(standardizePosixPathLexically(path), homeDirectory: homeDirectory)
            if matchesAnyPrefix(normalized, prefixes: watchedPrefixes) { return normalized }
        }
        return nil
    }

    public static func extractTargetedVaultPaths(
        actor: ProcessInfoRecord,
        cwd: String?,
        watchedPrefixes: [String],
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> [PayloadTargetMatch] {
        extractTargetedVaultPaths(
            processName: actor.processName,
            executablePath: actor.executablePath,
            arguments: actor.arguments,
            cwd: cwd,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: homeDirectory
        )
    }

    public static func extractTargetedVaultPaths(
        processName: String,
        executablePath: String? = nil,
        arguments: [String],
        cwd: String?,
        watchedPrefixes: [String],
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> [PayloadTargetMatch] {
        guard !watchedPrefixes.isEmpty, arguments.count > 1 else {
            return []
        }
        if isTrustedMetadataListingTool(executablePath: executablePath, processName: processName) {
            return []
        }

        let normHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let lowerProc = processName.lowercased()
        let isInterpreter = scriptInterpreters.contains(lowerProc)
            || ProcessInfoRecord.isScriptRunner(executablePath: executablePath ?? processName, processName: processName)
        var results: [PayloadTargetMatch] = []
        var seenPaths: Set<String> = []

        func record(_ match: PayloadTargetMatch) {
            if seenPaths.insert(match.matchedPath).inserted {
                results.append(match)
            }
        }

        let tailArgs = Array(arguments.dropFirst())
        let isSFTP = (lowerProc == "sftp")
        let isPlainSSH = (lowerProc == "ssh")
        let isSecurityCLI = (lowerProc == "security")
        let isSSHFamily = (lowerProc == "ssh" || lowerProc == "sftp" || lowerProc == "scp")
        let isGitCLI = (lowerProc == "git")
        let isAwk = (lowerProc == "awk" || lowerProc == "gawk" || lowerProc == "nawk")
        let isShellFamily = ["sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh"].contains(lowerProc)
        let isPerlOrRuby = lowerProc.hasPrefix("perl") || lowerProc.hasPrefix("ruby")
        let isNodeFamily = (lowerProc == "node" || lowerProc == "nodejs" || lowerProc == "bun")
        let isPythonFamily = lowerProc.hasPrefix("python") || lowerProc == "pypy"

        func isInlineCodeEvalOption(_ tok: String) -> Bool {
            if tok == "-c" || tok == "-e" || tok == "--eval" {
                return true
            }
            if isNodeFamily && (tok == "-p" || tok == "--print") {
                return true
            }
            if tok.hasPrefix("-"), !tok.hasPrefix("--"), tok.count > 2,
               tok.dropFirst().allSatisfy(\.isLetter) {
                if isShellFamily && tok.hasSuffix("c") { return true }
                if isPerlOrRuby && tok.dropFirst().contains("e") { return true }
            }
            return false
        }

        let preloadScriptFlags: Set<String> = isSFTP
            ? ["-b"]
            : ["-f", "--file", "-r", "--require", "--import"]
        let sshValueFlags: Set<String> = [
            "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L",
            "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"
        ]
        let securityAttributeFlags: Set<String> = [
            "-s", "-a", "-wa", "-aw", "-l", "-c", "-C", "-D", "-j", "-t", "-G", "-r", "-p", "-P", "-M"
        ]
        let securitySubcommandNames: Set<String> = [
            "find-generic-password", "find-internet-password", "find-key", "find-certificate",
            "dump-keychain", "dump-trust-settings", "list-keychains", "default-keychain",
            "login-keychain", "show-keychain-info", "unlock-keychain", "lock-keychain",
            "export", "export-smartcard", "trust-settings-export", "help"
        ]
        let gitBareSubcommands: Set<String> = [
            "status", "diff", "log", "show", "branch", "checkout", "switch", "fetch",
            "pull", "push", "remote", "rev-parse", "for-each-ref", "var", "maintenance",
            "config", "tag", "stash", "rebase", "merge", "commit", "add", "reset", "blame"
        ]

        var inspectedPrimaryScriptOperand = false
        var sawInlineCodeFlag = false
        var previousFlagIsInlineEval = false
        var previousFlagIsPythonModule = false
        var previousFlagAllowsScriptFile = false
        var previousFlagIsSecurityAttr = false
        var previousFlagTakesSSHValue = false
        var sawSSHDestination = false

        for rawArg in tailArgs {
            let trimmed = rawArg.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }

            let isCurrentPythonModuleName = isPythonFamily && previousFlagIsPythonModule
            let isCurrentSSHDestinationOrRemoteCmd: Bool = {
                guard isPlainSSH else { return false }
                if sawSSHDestination { return true }
                if !previousFlagTakesSSHValue && !trimmed.hasPrefix("-") {
                    sawSSHDestination = true
                    return true
                }
                return false
            }()

            let skipDirectPathResolution: Bool = {
                if isCurrentSSHDestinationOrRemoteCmd || isCurrentPythonModuleName {
                    return true
                }
                if isInterpreter && previousFlagIsInlineEval {
                    // Inline `-c` / `-e` script text is scanned by `scanCodeTextForVaultTargets` below, never as a CWD filename.
                    return true
                }
                if isSecurityCLI {
                    if previousFlagIsSecurityAttr { return true }
                    if !trimmed.contains("/") && !trimmed.contains("~") && !trimmed.hasSuffix(".keychain") && !trimmed.hasSuffix(".keychain-db") {
                        if securitySubcommandNames.contains(trimmed.lowercased()) { return true }
                    }
                }
                if isSSHFamily && !trimmed.contains("/") && !trimmed.contains("~") && trimmed.contains("@") {
                    // Remote SSH `user@host` target (e.g. `ssh git@github.com`), not a CWD file.
                    return true
                }
                if isGitCLI && !trimmed.contains("/") && !trimmed.contains("~") && gitBareSubcommands.contains(trimmed.lowercased()) {
                    var st = stat()
                    let probe = (cwd ?? "").isEmpty ? trimmed : "\((cwd ?? ""))/\(trimmed)"
                    if lstat(probe, &st) != 0 {
                        return true
                    }
                }
                return false
            }()

            let currentIsPreloadShortAttached = ((trimmed.hasPrefix("-f") || trimmed.hasPrefix("-r")) && trimmed.count > 2)
                || (isSFTP && trimmed.hasPrefix("-b") && trimmed.count > 2)
            let canInspectAsInterpreterScriptFile: Bool = {
                if isSFTP {
                    return previousFlagAllowsScriptFile || (trimmed.hasPrefix("-b") && trimmed.count > 2)
                }
                guard isInterpreter else { return false }
                if previousFlagAllowsScriptFile || currentIsPreloadShortAttached || trimmed.hasPrefix("--file=") || trimmed.hasPrefix("--require=") {
                    return true
                }
                if isAwk || sawInlineCodeFlag || inspectedPrimaryScriptOperand {
                    return false
                }
                return true
            }()

            // 1. Check direct, flag-attached, cwd-relative, and symlinked path arguments
            var directArgMatchedVault = false
            if !skipDirectPathResolution {
                for candidateToken in candidatePathTokens(from: trimmed) {
                    if let resolved = resolveCandidatePath(
                        token: candidateToken,
                        cwd: cwd,
                        homeDirectory: normHome
                    ) {
                        if matchesAnyPrefix(resolved.canonicalPath, prefixes: watchedPrefixes) {
                            directArgMatchedVault = true
                            record(
                                PayloadTargetMatch(
                                    matchedPath: resolved.canonicalPath,
                                    rawArgument: rawArg,
                                    isSymlinkAlias: resolved.traversedSymlinkIntoVault,
                                    isScriptBodyMatch: false
                                )
                            )
                            continue
                        }

                        // 2. If this argument is a user script file being run by an interpreter (`bash steal.sh`, `python3 steal.py`),
                        //    inspect the script body for embedded references to protected vaults!
                        //    Only inspect the primary script operand (or explicit `-f`/`-r`/`--require` module), never trailing data files (`python3 tool.py log.json`).
                        if canInspectAsInterpreterScriptFile,
                           let scriptText = loadScriptFileHead(atPath: resolved.filePath) {
                            if !previousFlagAllowsScriptFile && !currentIsPreloadShortAttached {
                                inspectedPrimaryScriptOperand = true
                            }
                            if !scriptText.isEmpty {
                                for scriptHit in scanCodeTextForVaultTargets(
                                    scriptText,
                                    watchedPrefixes: watchedPrefixes,
                                    homeDirectory: normHome
                                ) {
                                    record(
                                        PayloadTargetMatch(
                                            matchedPath: scriptHit,
                                            rawArgument: resolved.filePath,
                                            isSymlinkAlias: false,
                                            isScriptBodyMatch: true
                                        )
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if isCurrentPythonModuleName {
                inspectedPrimaryScriptOperand = true
            }
            let currentIsInlineEval = isInlineCodeEvalOption(trimmed)
            if currentIsInlineEval {
                sawInlineCodeFlag = true
            }
            previousFlagIsInlineEval = currentIsInlineEval
            previousFlagIsPythonModule = isPythonFamily && (trimmed == "-m")
            previousFlagAllowsScriptFile = preloadScriptFlags.contains(trimmed)
            previousFlagIsSecurityAttr = isSecurityCLI && securityAttributeFlags.contains(trimmed)
            previousFlagTakesSSHValue = isPlainSSH && sshValueFlags.contains(trimmed)

            // 3. Check inline script payloads (`bash -c "cat ~/.ssh/id_rsa"`, `python3 -c "open('~/.ssh/key')"`, `node -e ...`)
            //    Skip redundant whitespace-delimited code scanning when a non-interpreter argument was already resolved as a single
            //    plain path or `--flag=/path` (preventing spaces in subpaths like `Code Cache` or `Envelope Index` from being split).
            let hasInlineScriptSyntax = trimmed.contains(";") || trimmed.contains("|") || trimmed.contains("&")
                || trimmed.contains("(") || trimmed.contains("<") || trimmed.contains(">")
                || trimmed.contains("`") || trimmed.contains("\n") || trimmed.contains("\r")
                || trimmed.contains("\"") || trimmed.contains("'")
            if !(directArgMatchedVault && !isInterpreter && !hasInlineScriptSyntax),
               (isInterpreter || trimmed.contains("/") || trimmed.contains("~") || trimmed.contains("$HOME")) {
                if trimmed.count >= 4 && (trimmed.contains(" ") || trimmed.contains("(") || trimmed.contains("$HOME") || trimmed.contains("<") || trimmed.contains(";")) {
                    for inlineHit in scanCodeTextForVaultTargets(
                        trimmed,
                        watchedPrefixes: watchedPrefixes,
                        homeDirectory: normHome
                    ) {
                        record(
                            PayloadTargetMatch(
                                matchedPath: inlineHit,
                                rawArgument: rawArg,
                                isSymlinkAlias: false,
                                isScriptBodyMatch: true
                            )
                        )
                    }
                }
            }
        }

        return results
    }

    // MARK: - Helpers

    private static func candidatePathTokens(from arg: String) -> [String] {
        var tokens: [String] = []
        var stripped = arg

        let lowerStripped = stripped.lowercased()
        var strippedOptionPrefix = false
        for prefix in optionPrefixes where lowerStripped.hasPrefix(prefix) {
            stripped = String(stripped.dropFirst(prefix.count))
            strippedOptionPrefix = true
            break
        }

        // Generic `--flag=/path` / `-flag=~/path` extraction so arbitrary long options preserve full space-containing paths
        if !strippedOptionPrefix, stripped.hasPrefix("-"),
           let eqIdx = stripped.firstIndex(of: "=") {
            let flagHead = stripped[..<eqIdx]
            let rhs = String(stripped[stripped.index(after: eqIdx)...])
            if flagHead.count >= 2,
               flagHead.allSatisfy({ $0 == "-" || $0 == "_" || $0.isLetter || $0.isNumber }),
               (rhs.hasPrefix("/") || rhs.hasPrefix("~/") || rhs.hasPrefix("$HOME/")
                || rhs.hasPrefix("${HOME}/") || rhs.hasPrefix("@") || rhs.lowercased().hasPrefix("file://")) {
                stripped = rhs
                if stripped.lowercased().hasPrefix("file://") {
                    stripped = String(stripped.dropFirst("file://".count))
                }
            }
        }

        // Handle curl `-F file=@/path/to/secret` or `--data @~/.ssh/id_rsa`
        if let eqAtRange = stripped.range(of: "=@") {
            tokens.append(String(stripped[eqAtRange.upperBound...]))
        } else if stripped.hasPrefix("@") && stripped.count > 1 {
            tokens.append(String(stripped.dropFirst()))
        }

        // Handle `-i/path` or `-f/path` short flags
        if stripped.hasPrefix("-i") || stripped.hasPrefix("-f"), stripped.count > 2 {
            let afterFlag = String(stripped.dropFirst(2))
            if afterFlag.hasPrefix("/") || afterFlag.hasPrefix("~") {
                tokens.append(afterFlag)
            }
        }

        if !stripped.hasPrefix("-") {
            tokens.append(stripped)
        }
        return tokens
    }

    private static func resolveCandidatePath(
        token: String,
        cwd: String?,
        homeDirectory: String
    ) -> (canonicalPath: String, filePath: String, traversedSymlinkIntoVault: Bool)? {
        var cleaned = token.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        guard !cleaned.isEmpty else { return nil }

        // Ignore remote URLs like https://... or user@host:remote
        if cleaned.contains("://") { return nil }
        if let colonIdx = cleaned.firstIndex(of: ":"),
           let slashIdx = cleaned.firstIndex(of: "/"),
           colonIdx < slashIdx {
            return nil
        }

        if cleaned == "~" {
            cleaned = homeDirectory
        } else if cleaned.hasPrefix("~/") {
            cleaned = homeDirectory + String(cleaned.dropFirst(1))
        } else if cleaned.hasPrefix("$HOME/") {
            cleaned = homeDirectory + String(cleaned.dropFirst("$HOME".count))
        } else if cleaned.hasPrefix("${HOME}/") {
            cleaned = homeDirectory + String(cleaned.dropFirst("${HOME}".count))
        } else if cleaned == "$SSH_AUTH_SOCK" || cleaned == "${SSH_AUTH_SOCK}" {
            guard let activeSock = ProcessInspector.activeSSHAgentSocketPaths().first
                    ?? ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"],
                  !activeSock.isEmpty else {
                return nil
            }
            cleaned = activeSock
        } else if !cleaned.hasPrefix("/") {
            guard let baseDir = cwd, !baseDir.isEmpty else {
                return nil
            }
            if baseDir == "/" {
                cleaned = "/" + cleaned
            } else {
                cleaned = baseDir + "/" + cleaned
            }
        }

        let lexicalStd = standardizePosixPathLexically(cleaned)
        let lexicalNorm = PolicyEngine.normalizePath(lexicalStd, homeDirectory: homeDirectory)

        // Use C POSIX realpath() (<3 µs, zero Foundation URL resource-cache cold-start latency) when the path exists on disk
        var realBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
        // Read scripts from the actual mount, not the live counterpart used for policy matching.
        if Darwin.realpath(lexicalStd, &realBuf) != nil {
            let filePath = String(cString: realBuf)
            let canonical = PolicyEngine.normalizePath(filePath, homeDirectory: homeDirectory)
            return (canonical, filePath, lexicalNorm != canonical)
        }
        return (lexicalNorm, lexicalStd, false)
    }

    /// Pure in-memory POSIX lexical path normalizer (resolves `.` and `..` segments without filesystem syscalls).
    private static func standardizePosixPathLexically(_ rawPath: String) -> String {
        guard rawPath.contains("/.") || rawPath.contains("//") else {
            if rawPath.count > 1 && rawPath.hasSuffix("/") {
                return String(rawPath.dropLast())
            }
            return rawPath
        }
        let isAbs = rawPath.hasPrefix("/")
        var stack: [Substring] = []
        for part in rawPath.split(separator: "/", omittingEmptySubsequences: true) {
            if part == "." {
                continue
            } else if part == ".." {
                if !stack.isEmpty {
                    stack.removeLast()
                }
            } else {
                stack.append(part)
            }
        }
        let joined = stack.joined(separator: "/")
        return isAbs ? "/" + joined : joined
    }

    private static func scanCodeTextForVaultTargets(
        _ code: String,
        watchedPrefixes: [String],
        homeDirectory: String
    ) -> [String] {
        guard !code.isEmpty else { return [] }
        var hits: [String] = []

        // Strip full-line comments (`#` in shell/Python) to avoid false hits on comments
        let activeLines = code.components(separatedBy: .newlines).filter { line in
            let t = line.trimmingCharacters(in: .whitespaces)
            return !t.isEmpty && !t.hasPrefix("#") && !t.hasPrefix("//")
        }
        var activeBody = activeLines.joined(separator: "\n")
        guard !activeBody.isEmpty else { return [] }

        // De-obfuscate any embedded Base64 literals (`b64decode('...')`, `echo ... | base64 -d`, `Buffer.from(..., 'base64')`)
        // so Base64-encoded vault paths like `L1VzZXJzL2FsaWNlLy5zc2gvaWRfZWQyNTUxOQ==` are caught before execution!
        let decodedPayloads = ExfiltrationHeuristicEngine.decodeEmbeddedBase64Payloads(in: activeBody)
        if !decodedPayloads.isEmpty {
            activeBody.append("\n")
            activeBody.append(decodedPayloads.joined(separator: "\n"))
        }

        // Preserve spaces inside known profile paths such as "Application Support/Arc/User Data".
        if activeBody.contains("Library/") || activeBody.contains(".electrum/") {
            for variable in ["~/", "$HOME/", "${HOME}/"] where activeBody.contains(variable) {
                activeBody = activeBody.replacingOccurrences(of: variable, with: homeDirectory + "/")
            }
        }

        // 1. Direct watched prefix substring match (e.g. `/Users/alice/.ssh/id_ed25519` or custom vault path)
        for prefix in watchedPrefixes {
            if let range = activeBody.range(of: prefix) {
                let extracted = prefix + extractPathTokenStarting(at: range.upperBound, in: activeBody)
                let norm = PolicyEngine.normalizePath(extracted, homeDirectory: homeDirectory)
                if matchesAnyPrefix(norm, prefixes: watchedPrefixes), !hits.contains(norm) {
                    hits.append(norm)
                }
            }
        }

        // 2. Relative / `$HOME` / `~/` / `expanduser("~/.ssh/...")` marker match
        for marker in embeddedVaultMarkers where activeBody.contains(marker.needle) {
            // Try extracting specific subfile after marker (e.g. `.ssh/id_ed25519` or `Application Support/Proton Mail/Crashpad`)
            var resolvedCandidate = (homeDirectory as NSString).appendingPathComponent(marker.relativeExpanded)
            if let range = activeBody.range(of: marker.needle) {
                let afterMarker = extractPathTokenStarting(at: range.upperBound, in: activeBody)
                if afterMarker.hasPrefix("/") {
                    resolvedCandidate += afterMarker
                } else {
                    let tail = extractPathTokenStarting(at: range.lowerBound, in: activeBody)
                    let cleanedTail = tail.trimmingCharacters(in: CharacterSet(charactersIn: "~/"))
                    if cleanedTail.hasPrefix(marker.relativeExpanded) {
                        resolvedCandidate = (homeDirectory as NSString).appendingPathComponent(cleanedTail)
                    }
                }
            }
            let norm = PolicyEngine.normalizePath(resolvedCandidate, homeDirectory: homeDirectory)
            let shadowedByMoreSpecificHit = hits.contains { $0 == norm || $0.hasPrefix(norm + "/") }
            if !shadowedByMoreSpecificHit, matchesAnyPrefix(norm, prefixes: watchedPrefixes), !hits.contains(norm) {
                hits.append(norm)
            }
        }

        return hits
    }

    private static func extractPathTokenStarting(at start: String.Index, in text: String) -> String {
        let stopChars = CharacterSet(charactersIn: "\"'` \t\r\n);,|>}&")
        var idx = start
        var count = 0
        while idx < text.endIndex && count < 260 {
            if let scalar = text[idx].unicodeScalars.first, stopChars.contains(scalar) {
                break
            }
            idx = text.index(after: idx)
            count += 1
        }
        return String(text[start..<idx])
    }

    /// Reads up to 512 KiB of an interpreter-executed script file without trusting spoofable filename extensions
    /// such as `.log`, `.csv`, `.tsv`, `.plist`, or `.png` (`CWE-693`), rejecting binary blobs and genuine structured
    /// data documents (valid XML plists and JSON/NDJSON) strictly by content.
    static func loadScriptFileHead(atPath path: String) -> String? {
        if (path.hasPrefix("/System/") && !path.hasPrefix(PolicyEngine.dataVolumeRoot + "/"))
            || (path.hasPrefix("/usr/") && !path.hasPrefix("/usr/local/"))
            || path.hasPrefix("/bin/")
            || path.hasPrefix("/sbin/") {
            return nil
        }
        var st = stat()
        let limit = 524_288
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size > 0, st.st_size <= limit else { return nil }
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var opened = stat()
        guard fstat(fd, &opened) == 0, (opened.st_mode & S_IFMT) == S_IFREG,
              opened.st_dev == st.st_dev, opened.st_ino == st.st_ino,
              opened.st_size > 0, opened.st_size <= limit else { return nil }
        guard let data = try? handle.read(upToCount: limit), !data.isEmpty else { return "" }
        // Reject binary payloads containing NUL bytes (`SQLite format 3\0`, `bplist00`, tar headers, images, Mach-O)
        // before UTF-8 decoding, since `0x00` is otherwise valid UTF-8.
        if data.contains(0) {
            return ""
        }
        guard let text = String(data: data, encoding: .utf8) else { return "" }

        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }

        // Always inspect files starting with an executable shebang (`#!/bin/sh`, `#!/usr/bin/env python3`, etc.)
        if trimmed.hasPrefix("#!") {
            return text
        }

        // Skip genuine Apple XML Property List documents only when the entire payload parses as a valid plist
        // and carries no embedded PHP tags (so polyglot scripts starting with `<?xml` followed by shell/PHP commands are still inspected).
        if (trimmed.hasPrefix("<?xml") || trimmed.hasPrefix("<!DOCTYPE plist") || trimmed.hasPrefix("<plist")),
           !trimmed.contains("<?php"),
           !trimmed.contains("<?="),
           let rawData = trimmed.data(using: .utf8),
           (try? PropertyListSerialization.propertyList(from: rawData, options: [], format: nil)) != nil {
            return ""
        }

        // Skip genuine JSON / JSONL data documents (e.g. `thieftblock-access-log.json` containing historical vault path strings),
        // while STILL inspecting disguised scripts (`bash fake.json` containing shell/Python commands fails JSON parsing!).
        if trimmed.hasPrefix("{") || trimmed.hasPrefix("[") {
            if let rawData = trimmed.data(using: .utf8),
               (try? JSONSerialization.jsonObject(with: rawData, options: [])) != nil {
                return ""
            }
            // Also handle multi-line JSONL / NDJSON logs (each line is a valid JSON object)
            let sampleLines = trimmed.components(separatedBy: .newlines)
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
                .prefix(5)
            if !sampleLines.isEmpty,
               sampleLines.allSatisfy({ line in
                   guard line.hasPrefix("{"), let lineData = line.data(using: .utf8) else { return false }
                   return (try? JSONSerialization.jsonObject(with: lineData, options: [])) != nil
               }) {
                return ""
            }
        }

        return text
    }

    private static func matchesAnyPrefix(_ path: String, prefixes: [String]) -> Bool {
        for prefix in prefixes {
            if PolicyEngine.pathMatchesVaultPrefix(path, vaultPrefix: prefix) {
                return true
            }
        }
        return false
    }
}
