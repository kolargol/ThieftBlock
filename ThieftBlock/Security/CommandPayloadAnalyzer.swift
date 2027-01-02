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
    private static let optionPrefixes: [String] = [
        "if=", "of=", "--file=", "--in=", "--input=", "--key=",
        "--identity=", "--config=", "--database=", "--user-data-dir=",
        "--upload-file=", "--unix-socket=",
        "unix-connect:", "unix-client:", "unix:", "file://localhost", "file://"
    ]

    private static let explicitFileOperandUtilities: Set<String> = [
        "cat", "head", "tail", "less", "more", "cp", "mv", "dd", "shred", "rm", "truncate", "tee",
        "base64", "xxd", "hexdump", "od", "strings", "sqlite3", "plutil", "defaults", "plistbuddy",
        "openssl", "shasum", "md5", "afhash", "xattr",
        "ed", "ex", "vi", "vim", "nvim", "nano", "pico", "m4",
        "gls", "gstat", "exa", "eza"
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
        (".python_history", ".python_history"),
        (".node_repl_history", ".node_repl_history"),
        ("fish/fish_history", ".local/share/fish/fish_history"),
        ("Library/Safari", "Library/Safari"),
        ("Library/Cookies", "Library/Cookies"),
        ("Google/Chrome", "Library/Application Support/Google/Chrome"),
        ("Firefox/Profiles", "Library/Application Support/Firefox/Profiles"),
        ("BraveSoftware/Brave-Browser", "Library/Application Support/BraveSoftware/Brave-Browser"),
        ("Application Support/Microsoft Edge", "Library/Application Support/Microsoft Edge"),
        ("Application Support/Arc/User Data", "Library/Application Support/Arc/User Data"),
        ("com.operasoftware.Opera", "Library/Application Support/com.operasoftware.Opera"),
        ("Application Support/Vivaldi", "Library/Application Support/Vivaldi"),
        ("2BUA8C4S2C.com.1password", "Library/Group Containers/2BUA8C4S2C.com.1password"),
        ("Application Support/1Password", "Library/Application Support/1Password"),
        ("Application Support/Proton Pass", "Library/Application Support/Proton Pass"),
        ("me.proton.pass", "Library/Containers/me.proton.pass.catalyst"),
        ("com.maxgoedjen.Secretive.SecretAgent", "Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"),
        ("Library/Keychains", "Library/Keychains"),
        ("group.com.apple.notes", "Library/Group Containers/group.com.apple.notes"),
        ("NoteStore.sqlite", "Library/Group Containers/group.com.apple.notes"),
        ("Library/Messages", "Library/Messages"),
        ("Messages/chat.db", "Library/Messages"),
        ("6N38VWS5BX.ru.keepcoder.Telegram", "Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram"),
        ("Application Support/Telegram Desktop", "Library/Application Support/Telegram Desktop"),
        ("Application Support/discord", "Library/Application Support/discord"),
        ("Application Support/Bitcoin", "Library/Application Support/Bitcoin"),
        (".electrum/wallets", ".electrum/wallets"),
        ("/.electrum", ".electrum"),
        ("Application Support/Exodus", "Library/Application Support/Exodus"),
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
        ("Application Support/MailMate", "Library/Application Support/MailMate"),
        ("com.mimestream.Mimestream/Data/Library/Application Support/Mimestream", "Library/Containers/com.mimestream.Mimestream/Data/Library/Application Support/Mimestream"),
        ("Application Support/Mimestream", "Library/Application Support/Mimestream"),
        ("io.canarymail.mac/Data/Library/Application Support/Canary Mail", "Library/Containers/io.canarymail.mac/Data/Library/Application Support/Canary Mail"),
        ("Application Support/Canary Mail", "Library/Application Support/Canary Mail"),
        ("Application Support/eM Client", "Library/Application Support/eM Client"),
        ("Google/Chrome Beta", "Library/Application Support/Google/Chrome Beta"),
        ("Google/Chrome Dev", "Library/Application Support/Google/Chrome Dev"),
        ("Google/Chrome Canary", "Library/Application Support/Google/Chrome Canary"),
        ("Firefox Developer Edition", "Library/Application Support/Firefox Developer Edition"),
        ("Firefox Nightly", "Library/Application Support/Firefox Nightly"),
        ("BraveSoftware/Brave-Browser-Beta", "Library/Application Support/BraveSoftware/Brave-Browser-Beta"),
        ("BraveSoftware/Brave-Browser-Nightly", "Library/Application Support/BraveSoftware/Brave-Browser-Nightly"),
        ("Application Support/Microsoft Edge Beta", "Library/Application Support/Microsoft Edge Beta"),
        ("Application Support/Microsoft Edge Dev", "Library/Application Support/Microsoft Edge Dev"),
        ("Application Support/Microsoft Edge Canary", "Library/Application Support/Microsoft Edge Canary"),
        ("Application Support/Orion", "Library/Application Support/Orion"),
        ("WebKit/com.kagi.kagimacOS", "Library/WebKit/com.kagi.kagimacOS"),
        ("com.duckduckgo.macos.browser/Data/Library/Application Support/DuckDuckGo", "Library/Containers/com.duckduckgo.macos.browser/Data/Library/Application Support/DuckDuckGo"),
        ("HKE973VLUW.com.duckduckgo.macos.browser", "Library/Group Containers/HKE973VLUW.com.duckduckgo.macos.browser"),
        ("Application Support/DuckDuckGo", "Library/Application Support/DuckDuckGo"),
        ("Application Support/zen/Profiles", "Library/Application Support/zen/Profiles"),
        ("TorBrowser-Data/Browser", "Library/Application Support/TorBrowser-Data/Browser"),
        ("Application Support/MullvadBrowser", "Library/Application Support/MullvadBrowser/Profiles"),
        ("Application Support/Waterfox", "Library/Application Support/Waterfox/Profiles"),
        ("Application Support/Floorp", "Library/Application Support/Floorp/Profiles"),
        ("me.proton.authenticator/Data/Library/Application Support", "Library/Containers/me.proton.authenticator/Data/Library/Application Support"),
        ("2SB5Z68H26.me.proton.authenticator", "Library/Group Containers/2SB5Z68H26.me.proton.authenticator"),
        ("Application Support/Bitwarden", "Library/Application Support/Bitwarden"),
        ("LTZ2PFU5D6.com.bitwarden.desktop", "Library/Group Containers/LTZ2PFU5D6.com.bitwarden.desktop"),
        ("Application Support/KeePassXC", "Library/Application Support/KeePassXC"),
        (".config/keepassxc", ".config/keepassxc"),
        ("Application Support/Dashlane", "Library/Application Support/Dashlane"),
        ("Application Support/NordPass", "Library/Application Support/NordPass"),
        ("in.sinew.Enpass-Desktop/Data/Documents", "Library/Containers/in.sinew.Enpass-Desktop/Data/Documents"),
        ("Application Support/Enpass", "Library/Application Support/Enpass"),
        ("Z72PRUAWF6.com.maxgoedjen.Secretive", "Library/Group Containers/Z72PRUAWF6.com.maxgoedjen.Secretive"),
        ("Application Support/Termius", "Library/Application Support/Termius"),
        ("Application Support/Transmit", "Library/Application Support/Transmit"),
        ("Application Support/Cyberduck", "Library/Application Support/Cyberduck"),
        (".config/filezilla", ".config/filezilla"),
        ("Application Support/Signal", "Library/Application Support/Signal"),
        ("Application Support/Slack/Cookies", "Library/Application Support/Slack/Cookies"),
        ("Application Support/Slack/Local Storage", "Library/Application Support/Slack/Local Storage"),
        ("Application Support/Slack/storage", "Library/Application Support/Slack/storage"),
        ("group.net.whatsapp.WhatsApp.shared", "Library/Group Containers/group.net.whatsapp.WhatsApp.shared"),
        ("57T9237FN3.net.whatsapp.WhatsApp.shared", "Library/Group Containers/57T9237FN3.net.whatsapp.WhatsApp.shared"),
        ("Application Support/WhatsApp", "Library/Application Support/WhatsApp"),
        ("com.microsoft.teams2/Data/Library/Application Support/Microsoft/MSTeams", "Library/Containers/com.microsoft.teams2/Data/Library/Application Support/Microsoft/MSTeams"),
        ("UBF8T346G9.com.microsoft.teams", "Library/Group Containers/UBF8T346G9.com.microsoft.teams"),
        ("Application Support/Microsoft/Teams", "Library/Application Support/Microsoft/Teams"),
        ("Application Support/Element", "Library/Application Support/Element"),
        ("Application Support/Claude/Cookies", "Library/Application Support/Claude/Cookies"),
        ("Application Support/Claude/Local Storage", "Library/Application Support/Claude/Local Storage"),
        ("Application Support/Claude/config.json", "Library/Application Support/Claude/config.json"),
        ("Application Support/com.openai.chat", "Library/Application Support/com.openai.chat"),
        ("HTTPStorages/com.openai.chat", "Library/HTTPStorages/com.openai.chat"),
        ("Cursor/User/globalStorage/state.vscdb", "Library/Application Support/Cursor/User/globalStorage/state.vscdb"),
        ("Application Support/Cursor/Cookies", "Library/Application Support/Cursor/Cookies"),
        ("JetBrains/c.kdbx", "Library/Application Support/JetBrains/c.kdbx"),
        ("JetBrains/Toolbox/.storage.json", "Library/Application Support/JetBrains/Toolbox/.storage.json"),
        ("Application Support/Ledger Live", "Library/Application Support/Ledger Live"),
        ("@trezor/suite-desktop", "Library/Application Support/@trezor/suite-desktop"),
        (".sparrow/wallets", ".sparrow/wallets"),
        (".claude/.credentials.json", ".claude/.credentials.json"),
        (".codex/auth.json", ".codex/auth.json"),
        ("huggingface/token", ".cache/huggingface/token"),
        (".config/op", ".config/op"),
        (".fly/config.yml", ".fly/config.yml"),
        (".pulumi/credentials.json", ".pulumi/credentials.json"),
        (".config/stripe", ".config/stripe"),
        (".config/supabase", ".config/supabase"),
        ("com.vercel.cli/auth.json", "Library/Application Support/com.vercel.cli/auth.json"),
        (".wrangler/config", "Library/Preferences/.wrangler/config/default.toml")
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
        let lowerProc = processName.lowercased()
        let countFlags: Set<String> = (lowerProc == "head" || lowerProc == "tail")
            ? ["-n", "-c"]
            : ((lowerProc == "grep" || lowerProc == "rg" || lowerProc == "sed") ? ["-e"] : [])
        var afterDoubleDash = false
        var skipNextOptionValue = false

        for operand in arguments.dropFirst() where !operand.isEmpty {
            if skipNextOptionValue {
                skipNextOptionValue = false
                continue
            }
            if !afterDoubleDash && operand == "--" {
                afterDoubleDash = true
                continue
            }
            if !afterDoubleDash && operand.hasPrefix("-") {
                if countFlags.contains(operand) {
                    skipNextOptionValue = true
                }
                continue
            }
            let cleanedOperand: String = {
                if operand.lowercased().hasPrefix("if="), operand.count > 3 {
                    return String(operand.dropFirst(3))
                }
                return operand
            }()
            let path: String
            if cleanedOperand.hasPrefix("/") || cleanedOperand.hasPrefix("~/") {
                path = cleanedOperand
            } else if let cwd, !cwd.isEmpty {
                path = cwd + "/" + cleanedOperand
            } else {
                continue
            }
            let lexicalStd = standardizePosixPathLexically(path)
            let normalized = PolicyEngine.normalizePath(lexicalStd, homeDirectory: homeDirectory)
            if matchesAnyPrefix(normalized, prefixes: watchedPrefixes) {
                if !cleanedOperand.hasPrefix("/") && !cleanedOperand.hasPrefix("~/"),
                   let cwd, !cwd.isEmpty {
                    let normCwd = PolicyEngine.normalizePath(standardizePosixPathLexically(cwd), homeDirectory: homeDirectory)
                    let crossesIntoNewVault = watchedPrefixes.contains { prefix in
                        PolicyEngine.pathMatchesVaultPrefix(normalized, vaultPrefix: prefix)
                            && !PolicyEngine.pathMatchesVaultPrefix(normCwd, vaultPrefix: prefix)
                    }
                    if !crossesIntoNewVault && !explicitFileOperandUtilities.contains(lowerProc) {
                        var st = stat()
                        if cleanedOperand != "." && cleanedOperand != ".." && !cleanedOperand.hasPrefix("./") && !cleanedOperand.hasPrefix("../"),
                           lstat(lexicalStd, &st) != 0 {
                            continue
                        }
                    }
                }
                return normalized
            }
        }
        return nil
    }

    public static func extractTargetedVaultPaths(
        actor: ProcessInfoRecord,
        cwd: String?,
        watchedPrefixes: [String],
        environment: [String] = [],
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> [PayloadTargetMatch] {
        extractTargetedVaultPaths(
            processName: actor.processName,
            executablePath: actor.executablePath,
            arguments: actor.arguments,
            cwd: cwd,
            watchedPrefixes: watchedPrefixes,
            environment: environment,
            stdinRegularFilePath: actor.stdinRegularFilePath,
            homeDirectory: homeDirectory
        )
    }

    public static func extractTargetedVaultPaths(
        processName: String,
        executablePath: String? = nil,
        arguments: [String],
        cwd: String?,
        watchedPrefixes: [String],
        environment: [String] = [],
        stdinRegularFilePath: String? = nil,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> [PayloadTargetMatch] {
        guard !watchedPrefixes.isEmpty else {
            return []
        }
        if arguments.count <= 1 && (stdinRegularFilePath?.isEmpty ?? true) {
            return []
        }
        if isTrustedMetadataListingTool(executablePath: executablePath, processName: processName) {
            return []
        }

        let normHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: homeDirectory)
        var effectiveBaseDir = cwd
        var normCwd: String? = {
            guard let cwd, !cwd.isEmpty else { return nil }
            return PolicyEngine.normalizePath(standardizePosixPathLexically(cwd), homeDirectory: normHome)
        }()
        func updateEffectiveBaseDirectory(_ dirToken: String) {
            guard let resolvedDir = resolveCandidatePath(token: dirToken, cwd: effectiveBaseDir, homeDirectory: normHome) else {
                return
            }
            effectiveBaseDir = resolvedDir.filePath
            normCwd = resolvedDir.canonicalPath
        }
        let lowerProc = processName.lowercased()
        let isTarFamily = (lowerProc == "tar" || lowerProc == "bsdtar" || lowerProc == "gtar")
        let isOsascript = (lowerProc == "osascript")
        let isInterpreter = ProcessInfoRecord.isScriptRunner(
            executablePath: executablePath ?? processName,
            processName: processName
        )
        var results: [PayloadTargetMatch] = []
        var seenPaths: Set<String> = []

        func record(_ match: PayloadTargetMatch) {
            if seenPaths.insert(match.matchedPath).inserted {
                results.append(match)
            }
        }

        let tailArgs = Array(arguments.dropFirst())
        let isSFTP = (lowerProc == "sftp")
        let isSCP = (lowerProc == "scp")
        let isPlainSSH = (lowerProc == "ssh")
        let isSecurityCLI = (lowerProc == "security")
        let isSSHFamily = (isPlainSSH || isSFTP || isSCP)
        let isGitCLI = (lowerProc == "git")
        let isCurl = (lowerProc == "curl")
        let isAwk = (lowerProc == "awk" || lowerProc == "gawk" || lowerProc == "nawk" || lowerProc == "mawk")
        let isSed = (lowerProc == "sed" || lowerProc == "gsed")
        let isShellFamily = ["sh", "bash", "zsh", "dash", "ksh", "rksh", "mksh", "oksh", "fish", "csh", "tcsh"].contains(lowerProc)
        let isTclExpectFamily = lowerProc == "expect" || lowerProc.hasPrefix("tclsh") || lowerProc.hasPrefix("wish")
        let isJSCOrSwiftOrLua = ["jsc", "jjs", "swift", "swift-frontend", "lua", "luajit"].contains(lowerProc)
        let isPerlOrRuby = lowerProc.hasPrefix("perl") || lowerProc.hasPrefix("ruby")
        let isPHPFamily = lowerProc.hasPrefix("php")
        let isNodeFamily = (lowerProc == "node" || lowerProc == "nodejs" || lowerProc == "bun")
        let isDeno = (lowerProc == "deno")
        let isPowerShell = (lowerProc == "pwsh" || lowerProc == "powershell")
        let isPythonFamily = lowerProc.hasPrefix("python") || lowerProc == "pypy"

        func isPowerShellEncodedCommandFlag(_ tok: String) -> Bool {
            guard isPowerShell else { return false }
            let low = tok.lowercased()
            return low == "-encodedcommand" || low == "--encodedcommand" || low == "-ec" || low == "-enc"
        }

        func isInlineCodeEvalOption(_ tok: String) -> Bool {
            guard isInterpreter || isOsascript else { return false }
            if isPowerShell {
                let low = tok.lowercased()
                return low == "-c" || low == "-command" || low == "--command" || isPowerShellEncodedCommandFlag(tok)
            }
            if tok == "-c" || tok == "-e" || tok == "--eval" {
                return true
            }
            if isNodeFamily && (tok == "-p" || tok == "--print") {
                return true
            }
            if isPHPFamily && tok == "-r" {
                return true
            }
            if tok.hasPrefix("-"), !tok.hasPrefix("--"), tok.count > 2,
               tok.dropFirst().allSatisfy(\.isLetter) {
                if (isShellFamily || isPythonFamily || isTclExpectFamily) && tok.hasSuffix("c") { return true }
                if (isPerlOrRuby || isJSCOrSwiftOrLua) && tok.dropFirst().contains("e") { return true }
                if isNodeFamily {
                    let nodeClusterAllowed: Set<Character> = ["e", "p", "c", "i"]
                    if tok.dropFirst().allSatisfy({ nodeClusterAllowed.contains($0) }),
                       (tok.dropFirst().contains("e") || tok.dropFirst().contains("p")) {
                        return true
                    }
                }
            }
            return false
        }

        func attachedInlineCodePayload(_ tok: String) -> String? {
            if isSed {
                if tok.hasPrefix("-e"), !tok.hasPrefix("--"), tok.count > 2 {
                    return String(tok.dropFirst(2))
                }
                if tok.hasPrefix("--expression="), tok.count > "--expression=".count {
                    return String(tok.dropFirst("--expression=".count))
                }
                return nil
            }
            guard isInterpreter || isOsascript else { return nil }
            if (isShellFamily || isPythonFamily || isTclExpectFamily), tok.hasPrefix("-c"), !tok.hasPrefix("--"), tok.count > 2 {
                return String(tok.dropFirst(2))
            }
            if isPythonFamily, tok.hasPrefix("-"), !tok.hasPrefix("--"), tok.count > 3 {
                let body = tok.dropFirst()
                let pyShortFlags: Set<Character> = ["B", "b", "d", "E", "i", "I", "O", "q", "s", "S", "u", "v"]
                if let cIdx = body.firstIndex(of: "c"),
                   cIdx > body.startIndex,
                   body[..<cIdx].allSatisfy({ pyShortFlags.contains($0) }) {
                    let afterC = body.index(after: cIdx)
                    if afterC < body.endIndex {
                        return String(body[afterC...])
                    }
                }
            }
            if (isNodeFamily || isPerlOrRuby || isOsascript || isJSCOrSwiftOrLua), tok.hasPrefix("-e"), !tok.hasPrefix("--"), tok.count > 2 {
                return String(tok.dropFirst(2))
            }
            if isNodeFamily, tok.hasPrefix("-p"), !tok.hasPrefix("--"), tok.count > 2 {
                return String(tok.dropFirst(2))
            }
            if isPHPFamily, tok.hasPrefix("-r"), !tok.hasPrefix("--"), tok.count > 2 {
                return String(tok.dropFirst(2))
            }
            if (isNodeFamily || isPerlOrRuby), tok.hasPrefix("--eval=") {
                return String(tok.dropFirst("--eval=".count))
            }
            if isNodeFamily, tok.hasPrefix("--print=") {
                return String(tok.dropFirst("--print=".count))
            }
            return nil
        }

        let preloadScriptFlags: Set<String> = isSFTP
            ? ["-b"]
            : (isPHPFamily ? ["-f", "--file"] : ["-f", "--file", "-r", "--require", "--import"])
        let sshValueFlags: Set<String> = [
            "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L",
            "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"
        ]
        let sshNonFileValueFlags: Set<String> = [
            "-c", "-D", "-e", "-J", "-L", "-l", "-m", "-O", "-p", "-Q", "-R", "-W", "-w"
        ]
        let scpNonFileValueFlags: Set<String> = [
            "-c", "-D", "-J", "-l", "-P"
        ]
        let sftpNonFileValueFlags: Set<String> = [
            "-B", "-c", "-D", "-J", "-l", "-P", "-R", "-s"
        ]
        let curlAtOnlyDataFlags: Set<String> = [
            "-d", "--data", "--data-binary", "--data-ascii", "--data-urlencode"
        ]
        let curlNonFileValueFlags: Set<String> = [
            "--data-raw", "-X", "--request", "-H", "--header", "-A", "--user-agent",
            "-e", "--referer", "-u", "--user", "-w", "--write-out", "-m", "--max-time", "--connect-timeout"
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
            "config", "tag", "stash", "rebase", "merge", "commit", "add", "reset", "blame",
            "clone", "init", "mv", "rm", "restore", "bisect", "grep", "clean", "describe",
            "shortlog", "cherry-pick", "revert", "notes", "worktree", "submodule", "lfs",
            "reflog", "gc", "fsck", "prune", "help", "version", "ls-files", "ls-tree",
            "cat-file", "rev-list", "symbolic-ref", "update-ref", "check-ignore", "check-attr",
            "credential", "credential-osxkeychain", "am", "apply", "format-patch", "archive", "bundle"
        ]
        let gitGlobalDirValueFlags: Set<String> = [
            "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix"
        ]
        let gitNonFileValueFlags: Set<String> = [
            "-m", "--message", "-c", "--config-env", "--author", "--date", "--pretty", "--format",
            "-U", "-n", "--max-count", "--grep", "-S", "-G", "-k", "-u", "--local-user"
        ]
        let awkNonFileValueFlags: Set<String> = [
            "-F", "-v"
        ]

        var afterDoubleDash = false
        var inspectedPrimaryScriptOperand = false
        var sawInlineCodeFlag = false
        var sawAwkScriptFileFlag = false
        var consumedAwkProgramLiteral = false
        var sawSedExplicitScriptFlag = false
        var consumedSedProgramLiteral = false
        var previousFlagIsSedExpr = false
        var previousFlagIsSedFile = false
        var sawGitSubcommand = false
        var previousFlagIsInlineEval = false
        var previousFlagIsPowerShellEncoded = false
        var previousFlagIsPythonModule = false
        var previousFlagAllowsScriptFile = false
        var previousFlagIsSecurityAttr = false
        var previousFlagTakesSSHValue = false
        var previousFlagTakesSSHNonFileValue = false
        var previousFlagIsSSHOption = false
        var previousFlagIsCurlAtData = false
        var previousFlagIsCurlNonFile = false
        var previousFlagIsGitNonFile = false
        var previousFlagIsGitDirValue = false
        var previousFlagIsTarDirValue = false
        var previousFlagIsAwkNonFile = false
        var sawSSHDestination = false

        for rawArg in tailArgs {
            let trimmed = rawArg.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }

            if !afterDoubleDash && trimmed == "--" {
                afterDoubleDash = true
                previousFlagIsInlineEval = false
                previousFlagIsPowerShellEncoded = false
                previousFlagIsPythonModule = false
                previousFlagAllowsScriptFile = false
                previousFlagIsSecurityAttr = false
                previousFlagTakesSSHValue = false
                previousFlagTakesSSHNonFileValue = false
                previousFlagIsSSHOption = false
                previousFlagIsCurlAtData = false
                previousFlagIsCurlNonFile = false
                previousFlagIsGitNonFile = false
                previousFlagIsGitDirValue = false
                previousFlagIsTarDirValue = false
                previousFlagIsAwkNonFile = false
                previousFlagIsSedExpr = false
                previousFlagIsSedFile = false
                continue
            }

            if !afterDoubleDash {
                if previousFlagIsTarDirValue || (previousFlagIsGitDirValue && isGitCLI) {
                    updateEffectiveBaseDirectory(trimmed)
                } else if (isTarFamily || isGitCLI) && trimmed.hasPrefix("-C") && trimmed.count > 2 {
                    updateEffectiveBaseDirectory(String(trimmed.dropFirst(2)))
                } else if isTarFamily && trimmed.lowercased().hasPrefix("--directory=") && trimmed.count > "--directory=".count {
                    updateEffectiveBaseDirectory(String(trimmed.dropFirst("--directory=".count)))
                }
            }

            let wasPrecededByInlineEval = previousFlagIsInlineEval
            let wasPrecededByPowerShellEncoded = previousFlagIsPowerShellEncoded
            let isCurrentDenoEvalSubcommand = !afterDoubleDash && isDeno && !inspectedPrimaryScriptOperand && !sawInlineCodeFlag && trimmed.lowercased() == "eval"
            let attachedEvalCode = !afterDoubleDash ? attachedInlineCodePayload(trimmed) : nil
            if attachedEvalCode != nil {
                sawInlineCodeFlag = true
            }
            if isAwk && !afterDoubleDash && (trimmed == "-f" || trimmed == "--file" || (trimmed.hasPrefix("-f") && trimmed.count > 2) || trimmed.hasPrefix("--file=")) {
                sawAwkScriptFileFlag = true
            }
            let wasPrecededBySedExpr = previousFlagIsSedExpr
            let wasPrecededBySedFile = previousFlagIsSedFile
            if isSed && !afterDoubleDash {
                if trimmed == "-e" || trimmed == "--expression" || trimmed == "-f" || trimmed == "--file"
                    || (trimmed.hasPrefix("-e") && trimmed.count > 2)
                    || (trimmed.hasPrefix("-f") && trimmed.count > 2)
                    || trimmed.hasPrefix("--expression=")
                    || trimmed.hasPrefix("--file=") {
                    sawSedExplicitScriptFlag = true
                }
            }

            let isCurrentPythonModuleName = isPythonFamily && previousFlagIsPythonModule
            let isCurrentSSHDestinationOrRemoteCmd: Bool = {
                guard isPlainSSH else { return false }
                if sawSSHDestination { return true }
                if !previousFlagTakesSSHValue && (afterDoubleDash || !trimmed.hasPrefix("-")) {
                    sawSSHDestination = true
                    return true
                }
                return false
            }()

            let isCurrentAwkProgramLiteral: Bool = {
                guard isAwk, !sawAwkScriptFileFlag, !consumedAwkProgramLiteral,
                      !previousFlagIsAwkNonFile, !previousFlagAllowsScriptFile else {
                    return false
                }
                if afterDoubleDash || !trimmed.hasPrefix("-") {
                    consumedAwkProgramLiteral = true
                    return true
                }
                return false
            }()

            let isCurrentSedProgramLiteral: Bool = {
                guard isSed, !sawSedExplicitScriptFlag, !consumedSedProgramLiteral,
                      !wasPrecededBySedExpr, !wasPrecededBySedFile else {
                    return false
                }
                if afterDoubleDash || !trimmed.hasPrefix("-") {
                    consumedSedProgramLiteral = true
                    return true
                }
                return false
            }()

            let isFirstGitSubcommand: Bool = {
                guard isGitCLI, !afterDoubleDash, !sawGitSubcommand,
                      !previousFlagIsGitNonFile, !previousFlagIsGitDirValue,
                      !trimmed.hasPrefix("-") else {
                    return false
                }
                sawGitSubcommand = true
                return gitBareSubcommands.contains(trimmed.lowercased())
            }()

            let skipDirectPathResolution: Bool = {
                if isCurrentSSHDestinationOrRemoteCmd || isCurrentPythonModuleName || isCurrentAwkProgramLiteral || isCurrentSedProgramLiteral || isCurrentDenoEvalSubcommand {
                    return true
                }
                if isSed && (wasPrecededBySedExpr || attachedEvalCode != nil) {
                    return true
                }
                if (isInterpreter || isOsascript) && (wasPrecededByInlineEval || attachedEvalCode != nil) {
                    // Inline `-c` / `-e` script text is scanned by `scanCodeTextForVaultTargets` below, never as a CWD filename.
                    return true
                }
                if isAwk && previousFlagIsAwkNonFile {
                    return true
                }
                if isCurl {
                    if previousFlagIsCurlNonFile { return true }
                    if previousFlagIsCurlAtData && !trimmed.hasPrefix("@") && !trimmed.contains("=@") {
                        return true
                    }
                }
                if isSecurityCLI {
                    if previousFlagIsSecurityAttr { return true }
                    if !trimmed.contains("/") && !trimmed.contains("~") && !trimmed.hasSuffix(".keychain") && !trimmed.hasSuffix(".keychain-db") {
                        if securitySubcommandNames.contains(trimmed.lowercased()) { return true }
                    }
                }
                if isSSHFamily {
                    if previousFlagTakesSSHNonFileValue { return true }
                    if previousFlagIsSSHOption && !trimmed.contains("/") && !trimmed.contains("~") {
                        return true
                    }
                    if !trimmed.contains("/") && !trimmed.contains("~") && trimmed.contains("@") {
                        // Remote SSH `user@host` target (e.g. `ssh git@github.com`), not a CWD file.
                        return true
                    }
                }
                if isGitCLI {
                    if previousFlagIsGitNonFile { return true }
                    if isFirstGitSubcommand { return true }
                    if !afterDoubleDash && !trimmed.contains("/") && !trimmed.contains("~") && gitBareSubcommands.contains(trimmed.lowercased()) {
                        var st = stat()
                        let probe = (cwd ?? "").isEmpty ? trimmed : "\((cwd ?? ""))/\(trimmed)"
                        if lstat(probe, &st) != 0 {
                            return true
                        }
                    }
                }
                return false
            }()

            let currentIsPreloadShortAttached = !afterDoubleDash && (
                ((trimmed.hasPrefix("-f") || (!isPHPFamily && trimmed.hasPrefix("-r"))) && trimmed.count > 2)
                || (isSFTP && trimmed.hasPrefix("-b") && trimmed.count > 2)
            )
            let canInspectAsInterpreterScriptFile: Bool = {
                if isSFTP {
                    return previousFlagAllowsScriptFile || (!afterDoubleDash && trimmed.hasPrefix("-b") && trimmed.count > 2)
                }
                if isSed {
                    return wasPrecededBySedFile
                        || (!afterDoubleDash && trimmed.hasPrefix("-f") && trimmed.count > 2)
                        || (!afterDoubleDash && trimmed.hasPrefix("--file="))
                }
                if isOsascript {
                    return !sawInlineCodeFlag && !inspectedPrimaryScriptOperand
                }
                guard isInterpreter else { return false }
                if previousFlagAllowsScriptFile || currentIsPreloadShortAttached
                    || (!afterDoubleDash && (trimmed.hasPrefix("--file=") || trimmed.hasPrefix("--require="))) {
                    return true
                }
                if isAwk || sawInlineCodeFlag || inspectedPrimaryScriptOperand {
                    return false
                }
                return true
            }()

            // 1. Check direct, flag-attached, cwd-relative, globbed, and symlinked path arguments
            if !skipDirectPathResolution {
                for rawCandidateToken in candidatePathTokens(from: trimmed, isCurl: isCurl) {
                    let expandedTokens = expandBoundedGlobTokens(
                        rawCandidateToken,
                        cwd: effectiveBaseDir,
                        homeDirectory: normHome
                    )
                    for candidateToken in expandedTokens {
                        if let resolved = resolveCandidatePath(
                            token: candidateToken,
                            cwd: effectiveBaseDir,
                            homeDirectory: normHome
                        ) {
                            if matchesVaultPrefixForOperand(
                                resolved,
                                lowerProc: lowerProc,
                                normCwd: normCwd,
                                watchedPrefixes: watchedPrefixes
                            ) {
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

                            // 2. If this argument is a user script file being run by an interpreter (`bash steal.sh`, `python3 steal.py`, `osascript a.scpt`),
                            //    inspect the script body for embedded references to protected vaults!
                            //    Only inspect the primary script operand (or explicit `-f`/`-r`/`--require` module), never trailing data files (`python3 tool.py log.json`).
                            if canInspectAsInterpreterScriptFile,
                               let scriptText = loadScriptFileHead(atPath: resolved.filePath, executableName: lowerProc) {
                                if !previousFlagAllowsScriptFile && !currentIsPreloadShortAttached {
                                    inspectedPrimaryScriptOperand = true
                                }
                                if !scriptText.isEmpty && (!isSed || sedCodeContainsFileReadCommand(scriptText)) {
                                    for scriptHit in scanCodeTextForVaultTargets(
                                        scriptText,
                                        watchedPrefixes: watchedPrefixes,
                                        homeDirectory: normHome,
                                        environment: environment,
                                        cwd: normCwd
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
            }

            if isCurrentPythonModuleName {
                inspectedPrimaryScriptOperand = true
            }
            let isOptionToken = !afterDoubleDash && trimmed.hasPrefix("-")
            let currentIsInlineEval = (isOptionToken && isInlineCodeEvalOption(trimmed)) || isCurrentDenoEvalSubcommand
            if currentIsInlineEval {
                sawInlineCodeFlag = true
            }
            previousFlagIsInlineEval = currentIsInlineEval
            previousFlagIsPowerShellEncoded = isOptionToken && isPowerShellEncodedCommandFlag(trimmed)
            previousFlagIsPythonModule = isOptionToken && isPythonFamily && (trimmed == "-m")
            previousFlagAllowsScriptFile = isOptionToken && preloadScriptFlags.contains(trimmed)
            previousFlagIsSecurityAttr = isOptionToken && isSecurityCLI && securityAttributeFlags.contains(trimmed)
            previousFlagTakesSSHValue = isOptionToken && isPlainSSH && sshValueFlags.contains(trimmed)
            previousFlagTakesSSHNonFileValue = isOptionToken && (
                (isPlainSSH && sshNonFileValueFlags.contains(trimmed))
                || (isSCP && scpNonFileValueFlags.contains(trimmed))
                || (isSFTP && sftpNonFileValueFlags.contains(trimmed))
            )
            previousFlagIsSSHOption = isOptionToken && isSSHFamily && (trimmed == "-o")
            previousFlagIsCurlAtData = isOptionToken && isCurl && curlAtOnlyDataFlags.contains(trimmed)
            previousFlagIsCurlNonFile = isOptionToken && isCurl && curlNonFileValueFlags.contains(trimmed)
            previousFlagIsGitNonFile = isOptionToken && isGitCLI && gitNonFileValueFlags.contains(trimmed)
            previousFlagIsGitDirValue = isOptionToken && isGitCLI && gitGlobalDirValueFlags.contains(trimmed)
            previousFlagIsTarDirValue = isOptionToken && isTarFamily && (trimmed == "-C" || trimmed.lowercased() == "--directory")
            previousFlagIsAwkNonFile = isOptionToken && isAwk && awkNonFileValueFlags.contains(trimmed)
            previousFlagIsSedExpr = isOptionToken && isSed && (trimmed == "-e" || trimmed == "--expression")
            previousFlagIsSedFile = isOptionToken && isSed && (trimmed == "-f" || trimmed == "--file")

            // 3. Check inline script payloads strictly for interpreter / osascript / awk / sed file-reading expressions
            //    (`bash -c ...`, `expect -c ...`, `python3 -c ...`, `awk 'BEGIN { getline < "..." }'`, `sed 'r ~/.ssh/id_ed25519'`).
            //    Non-interpreters (`git commit -m`, `rg`, `gh`, `curl`) and non-eval trailing arguments are never parsed as script code.
            let inlineCodeToScan: String? = {
                if isAwk && isCurrentAwkProgramLiteral {
                    return trimmed
                }
                if isSed {
                    let sedCandidate: String? = wasPrecededBySedExpr
                        ? trimmed
                        : (isCurrentSedProgramLiteral ? trimmed : attachedEvalCode)
                    if let expr = sedCandidate, sedCodeContainsFileReadCommand(expr) {
                        return expr
                    }
                    return nil
                }
                guard isInterpreter || isOsascript else { return nil }
                if wasPrecededByInlineEval {
                    if wasPrecededByPowerShellEncoded,
                       let rawData = Data(base64Encoded: trimmed),
                       let decoded = String(data: rawData, encoding: .utf16LittleEndian) ?? String(data: rawData, encoding: .utf8) {
                        return decoded
                    }
                    return trimmed
                }
                return attachedEvalCode
            }()
            if let inlineCode = inlineCodeToScan, inlineCode.count >= 4 {
                for inlineHit in scanCodeTextForVaultTargets(
                    inlineCode,
                    watchedPrefixes: watchedPrefixes,
                    homeDirectory: normHome,
                    environment: environment,
                    cwd: normCwd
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

        // 4. Inspect regular file redirected onto STDIN:
        //    - If STDIN itself is a protected vault file (`tcsh -f -c '...' < ~/.ssh/id_ed25519`, `pbcopy < ~/.ssh/id_ed25519`),
        //      always record the direct vault target regardless of `-c` or tool type!
        //    - Otherwise, if this is a script interpreter / osascript without an explicit `-c` or script operand (`zsh < /tmp/steal.zsh`),
        //      scan the redirected script body for embedded vault targets.
        if let stdinPath = stdinRegularFilePath,
           !stdinPath.isEmpty,
           let resolvedStdin = resolveCandidatePath(token: stdinPath, cwd: effectiveBaseDir, homeDirectory: normHome) {
            if matchesAnyPrefix(resolvedStdin.canonicalPath, prefixes: watchedPrefixes) {
                record(
                    PayloadTargetMatch(
                        matchedPath: resolvedStdin.canonicalPath,
                        rawArgument: stdinPath,
                        isSymlinkAlias: resolvedStdin.traversedSymlinkIntoVault,
                        isScriptBodyMatch: false
                    )
                )
            } else if (isInterpreter || isOsascript),
                      !isAwk,
                      !sawInlineCodeFlag,
                      !inspectedPrimaryScriptOperand,
                      let stdinScriptText = loadScriptFileHead(atPath: resolvedStdin.filePath, executableName: lowerProc),
                      !stdinScriptText.isEmpty {
                for hit in scanCodeTextForVaultTargets(
                    stdinScriptText,
                    watchedPrefixes: watchedPrefixes,
                    homeDirectory: normHome,
                    environment: environment,
                    cwd: normCwd
                ) {
                    record(
                        PayloadTargetMatch(
                            matchedPath: hit,
                            rawArgument: resolvedStdin.filePath,
                            isSymlinkAlias: false,
                            isScriptBodyMatch: true
                        )
                    )
                }
            }
        }

        return results
    }

    // MARK: - Helpers

    private struct ResolvedCandidatePath {
        let canonicalPath: String
        let filePath: String
        let traversedSymlinkIntoVault: Bool
        let isCwdRelative: Bool
        let hasExplicitRelativePrefix: Bool
        let existsOnDisk: Bool
    }

    private static func matchesVaultPrefixForOperand(
        _ resolved: ResolvedCandidatePath,
        lowerProc: String,
        normCwd: String?,
        watchedPrefixes: [String]
    ) -> Bool {
        guard matchesAnyPrefix(resolved.canonicalPath, prefixes: watchedPrefixes) else {
            return false
        }
        if !resolved.isCwdRelative
            || resolved.traversedSymlinkIntoVault
            || resolved.existsOnDisk
            || resolved.hasExplicitRelativePrefix
            || explicitFileOperandUtilities.contains(lowerProc) {
            return true
        }
        // For non-existent CWD-relative words on non-file CLIs (e.g. `gh api repos/...`, `npm run test` inside a watched workspace),
        // only match if joining `cwd + "/" + token` actively crossed from an unwatched CWD into a watched vault prefix.
        guard let normCwd else { return false }
        return watchedPrefixes.contains { prefix in
            PolicyEngine.pathMatchesVaultPrefix(resolved.canonicalPath, vaultPrefix: prefix)
                && !PolicyEngine.pathMatchesVaultPrefix(normCwd, vaultPrefix: prefix)
        }
    }

    private static func candidatePathTokens(from arg: String, isCurl: Bool = false) -> [String] {
        var tokens: [String] = []
        var stripped = arg

        let lowerStripped = stripped.lowercased()
        if lowerStripped.hasPrefix("--data-raw=") {
            return []
        }
        for dataPrefix in ["--data=", "--data-binary=", "--data-ascii=", "--data-urlencode="]
        where lowerStripped.hasPrefix(dataPrefix) {
            let rhs = String(stripped.dropFirst(dataPrefix.count))
            if rhs.hasPrefix("@") && rhs.count > 1 {
                return [String(rhs.dropFirst())]
            }
            if let eqAtRange = rhs.range(of: "=@") {
                return [String(rhs[eqAtRange.upperBound...])]
            }
            return []
        }
        if isCurl && stripped.hasPrefix("-d") && !stripped.hasPrefix("--") && stripped.count > 2 {
            let rhs = String(stripped.dropFirst(2))
            if rhs.hasPrefix("@") && rhs.count > 1 {
                return [String(rhs.dropFirst())]
            }
            return []
        }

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
                if stripped.lowercased().hasPrefix("file://localhost/") {
                    stripped = String(stripped.dropFirst("file://localhost".count))
                } else if stripped.lowercased().hasPrefix("file://") {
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
    ) -> ResolvedCandidatePath? {
        var cleaned = token.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        guard !cleaned.isEmpty else { return nil }

        // Ignore remote URLs like https://... or user@host:remote
        if cleaned.contains("://") { return nil }
        if let colonIdx = cleaned.firstIndex(of: ":"),
           let slashIdx = cleaned.firstIndex(of: "/"),
           colonIdx < slashIdx {
            return nil
        }

        var isCwdRelative = false
        var hasExplicitRelativePrefix = false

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
            isCwdRelative = true
            hasExplicitRelativePrefix = cleaned == "."
                || cleaned == ".."
                || cleaned.hasPrefix("./")
                || cleaned.hasPrefix("../")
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
            return ResolvedCandidatePath(
                canonicalPath: canonical,
                filePath: filePath,
                traversedSymlinkIntoVault: lexicalNorm != canonical,
                isCwdRelative: isCwdRelative,
                hasExplicitRelativePrefix: hasExplicitRelativePrefix,
                existsOnDisk: true
            )
        }
        var existsOnDisk = false
        if isCwdRelative {
            var st = stat()
            existsOnDisk = (lstat(lexicalStd, &st) == 0)
        }
        return ResolvedCandidatePath(
            canonicalPath: lexicalNorm,
            filePath: lexicalStd,
            traversedSymlinkIntoVault: false,
            isCwdRelative: isCwdRelative,
            hasExplicitRelativePrefix: hasExplicitRelativePrefix,
            existsOnDisk: existsOnDisk
        )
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

    /// Returns `true` when a shell `-c` payload is a single `git commit -m ...` command with zero command substitutions,
    /// pipelines, chaining operators, or redirections.
    static func isPureLiteralGitCommitCommand(_ code: String) -> Bool {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let forbiddenMetachars = ["\n", "\r", ";", "|", "&", "<", ">", "`", "$("]
        if forbiddenMetachars.contains(where: { trimmed.contains($0) }) {
            return false
        }
        let lower = trimmed.lowercased()
        let startsWithGitCommit = lower.hasPrefix("git commit ")
            || lower.hasPrefix("/usr/bin/git commit ")
            || lower.hasPrefix("/opt/homebrew/bin/git commit ")
            || lower.hasPrefix("/usr/local/bin/git commit ")
        guard startsWithGitCommit else { return false }
        return lower.contains(" -m ") || lower.contains(" --message=") || lower.contains(" --message ")
    }

    private static func markerHasRequiredAccessContext(
        needle: String,
        in activeBody: String,
        homeDirectory: String
    ) -> Bool {
        switch needle {
        case "import boto3", "from boto3", "import botocore", "from botocore":
            let awsCredCalls = [
                ".client(", ".resource(", "Session(", "botocore.session",
                "get_credentials", "SharedCredential", "load_credentials", ".aws"
            ]
            return awsCredCalls.contains(where: { activeBody.contains($0) })
        case "import paramiko", "from paramiko":
            let sshCalls = [
                "SSHClient", ".connect(", "load_system_host_keys", "SSHConfig",
                "Agent(", "from_private_key_file", "look_for_keys", ".ssh"
            ]
            return sshCalls.contains(where: { activeBody.contains($0) })
        case ".npmrc", ".netrc":
            let homeOrShellIndicators = [
                homeDirectory, "~", "HOME", "homedir", "expanduser", "Path.home",
                "cat .n", "cp .n", "scp .n", "curl ", "base64 ", "< .n", "<.n"
            ]
            return homeOrShellIndicators.contains(where: { activeBody.contains($0) })
        default:
            return true
        }
    }

    private static let benignInheritedEnvironmentKeys: Set<String> = [
        "HOME", "PWD", "OLDPWD", "PATH", "TMPDIR", "SHELL", "USER", "LOGNAME",
        "SSH_AUTH_SOCK", "HISTFILE", "ZDOTDIR", "VIRTUAL_ENV", "CONDA_PREFIX",
        "TERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION", "TERM_SESSION_ID",
        "XPC_SERVICE_NAME", "XPC_FLAGS", "__CFBundleIdentifier",
        "LANG", "LC_ALL", "LC_CTYPE", "SHLVL", "_"
    ]

    /// Bounded (`CWE-400`-safe) POSIX `glob(3)` resolver for wildcard path tokens (`~/.ss?/id_*`, `/Users/alice/.a*s/cred*`).
    /// Rejects deep/unanchored patterns (`**`, `/*/...`, `> 2` wildcard components, or `> 256` chars) and caps matches at 16.
    private static func expandBoundedGlobTokens(
        _ rawToken: String,
        cwd: String?,
        homeDirectory: String
    ) -> [String] {
        let cleaned = rawToken.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        guard !cleaned.isEmpty,
              cleaned.count <= 256,
              !cleaned.contains("://"),
              !cleaned.contains("**"),
              cleaned.contains(where: { $0 == "*" || $0 == "?" || $0 == "[" }) else {
            return [rawToken]
        }

        let expandedPattern: String
        if cleaned.hasPrefix("~/") {
            expandedPattern = homeDirectory + String(cleaned.dropFirst(1))
        } else if cleaned.hasPrefix("$HOME/") {
            expandedPattern = homeDirectory + String(cleaned.dropFirst("$HOME".count))
        } else if cleaned.hasPrefix("${HOME}/") {
            expandedPattern = homeDirectory + String(cleaned.dropFirst("${HOME}".count))
        } else if cleaned.hasPrefix("/") {
            expandedPattern = cleaned
        } else if let base = cwd, !base.isEmpty, cleaned.contains("/") {
            expandedPattern = base == "/" ? ("/" + cleaned) : (base + "/" + cleaned)
        } else {
            return [rawToken]
        }

        let components = expandedPattern.split(separator: "/", omittingEmptySubsequences: true)
        guard components.count >= 2 else { return [rawToken] }
        // Never allow wildcarding the top-level filesystem root (`/*/...`)
        if components[0].contains(where: { $0 == "*" || $0 == "?" || $0 == "[" }) {
            return [rawToken]
        }
        let wildcardComponents = components.filter { comp in
            comp.contains(where: { $0 == "*" || $0 == "?" || $0 == "[" })
        }
        guard !wildcardComponents.isEmpty, wildcardComponents.count <= 2 else {
            return [rawToken]
        }

        var globResult = glob_t()
        let rc = Darwin.glob(expandedPattern, GLOB_NOSORT | GLOB_NOESCAPE, nil, &globResult)
        defer { Darwin.globfree(&globResult) }
        guard rc == 0, globResult.gl_pathc > 0, let pathv = globResult.gl_pathv else {
            return [rawToken]
        }

        let matchLimit = min(Int(globResult.gl_pathc), 16)
        var out: [String] = []
        out.reserveCapacity(matchLimit)
        for i in 0..<matchLimit {
            if let cPtr = pathv[i] {
                let str = String(cString: cPtr)
                if !str.isEmpty {
                    out.append(str)
                }
            }
        }
        return out.isEmpty ? [rawToken] : out
    }

    /// Single-pass `O(N)` de-obfuscator (`CWE-78`, `CWE-400`):
    /// 1) Decodes `\xHH`, `\u00HH`, and 3-digit octal `\0OO`/`\1OO` ASCII escape sequences (`$'\x2e\x73\x73\x68'` -> `.ssh`)
    /// 2) Collapses script string concatenation (`"/.s" + "sh"`, `'/.s' . 'sh'`, `"/.s" "sh"`)
    /// 3) Collapses shell quote-splitting & intra-word backslash letter escaping (`.s"s"h`, `.s's'h`, `.\ssh` -> `.ssh`)
    private static func deobfuscateScriptCode(_ input: String) -> String {
        let bytes = Array(input.utf8)
        guard !bytes.isEmpty else { return input }

        func hexVal(_ b: UInt8) -> UInt8? {
            if b >= 0x30 && b <= 0x39 { return b - 0x30 }
            if b >= 0x41 && b <= 0x46 { return b - 0x41 + 10 }
            if b >= 0x61 && b <= 0x66 { return b - 0x61 + 10 }
            return nil
        }
        func isOctal(_ b: UInt8) -> Bool { b >= 0x30 && b <= 0x37 }

        // Pass 1: Decode `\xHH`, `\u00HH`, `\0OO`/`\1OO`, and strip ANSI-C `$'` prefix & backslash escapes on path chars
        var pass1: [UInt8] = []
        pass1.reserveCapacity(bytes.count)
        var i = 0
        while i < bytes.count {
            if bytes[i] == 0x24, i + 1 < bytes.count, bytes[i + 1] == 0x27 { // `$'`
                pass1.append(0x27)
                i += 2
                continue
            }
            if bytes[i] == 0x5C, i + 1 < bytes.count { // `\`
                let next = bytes[i + 1]
                if (next == 0x78 || next == 0x58), i + 3 < bytes.count,
                   let h1 = hexVal(bytes[i + 2]), let h2 = hexVal(bytes[i + 3]) {
                    let v = (h1 << 4) | h2
                    if v >= 0x20 && v <= 0x7E {
                        pass1.append(v)
                        i += 4
                        continue
                    }
                }
                if (next == 0x75 || next == 0x55), i + 5 < bytes.count,
                   bytes[i + 2] == 0x30, bytes[i + 3] == 0x30,
                   let h1 = hexVal(bytes[i + 4]), let h2 = hexVal(bytes[i + 5]) {
                    let v = (h1 << 4) | h2
                    if v >= 0x20 && v <= 0x7E {
                        pass1.append(v)
                        i += 6
                        continue
                    }
                }
                if (next == 0x30 || next == 0x31), i + 3 < bytes.count,
                   isOctal(bytes[i + 2]), isOctal(bytes[i + 3]) {
                    let v = ((next - 0x30) << 6) | ((bytes[i + 2] - 0x30) << 3) | (bytes[i + 3] - 0x30)
                    if v >= 0x20 && v <= 0x7E {
                        pass1.append(v)
                        i += 4
                        continue
                    }
                }
                // Shell intra-word backslash escaping (`.\ssh`, `\/`, `\.`)
                if (next >= 0x41 && next <= 0x5A)
                    || (next >= 0x61 && next <= 0x7A)
                    || (next >= 0x30 && next <= 0x39)
                    || next == 0x2E || next == 0x2F || next == 0x5F || next == 0x2D {
                    pass1.append(next)
                    i += 2
                    continue
                }
            }
            pass1.append(bytes[i])
            i += 1
        }

        // Pass 2: Collapse quote-concatenation (`" + "`, `' + '`, `" . "`, `" "`) and intra-token quote-splitting (`.s"s"h`)
        var pass2: [UInt8] = []
        pass2.reserveCapacity(pass1.count)
        var j = 0
        func isQuote(_ b: UInt8) -> Bool { b == 0x22 || b == 0x27 }
        func isHorizontalSpace(_ b: UInt8) -> Bool { b == 0x20 || b == 0x09 }
        func isPathTokenChar(_ b: UInt8) -> Bool {
            (b >= 0x41 && b <= 0x5A)
                || (b >= 0x61 && b <= 0x7A)
                || (b >= 0x30 && b <= 0x39)
                || b == 0x2E || b == 0x2F || b == 0x5F || b == 0x2D || b == 0x7E
        }

        while j < pass1.count {
            let b = pass1[j]
            if isQuote(b) {
                // Check `<quote> [spaces] [+ or .] [spaces] <quote>` or adjacent `<quote> [spaces] <quote>`
                var k = j + 1
                while k < pass1.count && isHorizontalSpace(pass1[k]) { k += 1 }
                if k < pass1.count && isQuote(pass1[k]) {
                    // Empty quotes `""` / `''` or adjacent string literals `"/.s" "sh"`
                    j = k + 1
                    continue
                }
                if k < pass1.count && (pass1[k] == 0x2B || pass1[k] == 0x2E) { // `+` or `.`
                    var m = k + 1
                    while m < pass1.count && isHorizontalSpace(pass1[m]) { m += 1 }
                    if m < pass1.count && isQuote(pass1[m]) {
                        j = m + 1
                        continue
                    }
                }
                // Intra-word shell quote-splitting (`~/.s"s"h` -> quotes immediately bordered by path token chars)
                let prevIsPath = !pass2.isEmpty && isPathTokenChar(pass2[pass2.count - 1])
                let nextIsPath = (j + 1 < pass1.count) && isPathTokenChar(pass1[j + 1])
                if prevIsPath && nextIsPath {
                    j += 1
                    continue
                }
            }
            pass2.append(b)
            j += 1
        }
        return String(decoding: pass2, as: UTF8.self)
    }

    private static func expandEnvironmentReferencesInScript(
        _ activeBody: String,
        environment: [String]
    ) -> [String] {
        guard !environment.isEmpty else { return [] }
        let mentionsEnvAPI = activeBody.contains("environ")
            || activeBody.contains("getenv")
            || activeBody.contains("process.env")
            || activeBody.contains("ENV[")
            || activeBody.contains("ENV.")
            || activeBody.contains("Deno.env")
        let hasDollar = activeBody.contains("$")
        guard mentionsEnvAPI || hasDollar else { return [] }

        var injectedValues: [String] = []
        let bodyBytes = Array(activeBody.utf8)

        func isIdentChar(_ b: UInt8) -> Bool {
            (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) || (b >= 0x30 && b <= 0x39) || b == 0x5F
        }

        // Collect all `$VAR` and `${VAR}` names referenced in `activeBody` in one O(N) pass
        var referencedVars = Set<String>()
        if hasDollar {
            var idx = 0
            while idx < bodyBytes.count {
                if bodyBytes[idx] == 0x24, idx + 1 < bodyBytes.count {
                    if bodyBytes[idx + 1] == 0x7B { // `${`
                        var end = idx + 2
                        while end < bodyBytes.count && isIdentChar(bodyBytes[end]) { end += 1 }
                        if end > idx + 2 {
                            referencedVars.insert(String(decoding: bodyBytes[(idx + 2)..<end], as: UTF8.self))
                        }
                        idx = end
                        continue
                    } else if isIdentChar(bodyBytes[idx + 1]) {
                        var end = idx + 1
                        while end < bodyBytes.count && isIdentChar(bodyBytes[end]) { end += 1 }
                        referencedVars.insert(String(decoding: bodyBytes[(idx + 1)..<end], as: UTF8.self))
                        idx = end
                        continue
                    }
                }
                idx += 1
            }
        }

        for entry in environment {
            guard let eq = entry.firstIndex(of: "=") else { continue }
            let key = String(entry[..<eq])
            guard !key.isEmpty, !benignInheritedEnvironmentKeys.contains(key) else { continue }
            let val = String(entry[entry.index(after: eq)...]).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !val.isEmpty else { continue }

            if referencedVars.contains(key) {
                injectedValues.append(val)
            } else if mentionsEnvAPI && (val.contains("/") || val.contains("~") || val.contains(".")) {
                injectedValues.append(val)
            }
        }
        return injectedValues
    }

    private static func extractQuotedRelativeCandidates(in text: String) -> [String] {
        let bytes = Array(text.utf8)
        var results: [String] = []
        var i = 0
        while i < bytes.count && results.count < 24 {
            let q = bytes[i]
            if q == 0x22 || q == 0x27 {
                var end = i + 1
                while end < bytes.count && bytes[end] != q && bytes[end] != 0x0A && (end - i) <= 128 {
                    if bytes[end] == 0x5C { end += 1 }
                    end += 1
                }
                if end < bytes.count && bytes[end] == q && end > i + 1 {
                    let candidate = String(decoding: bytes[(i + 1)..<end], as: UTF8.self)
                    if !candidate.hasPrefix("/"),
                       !candidate.hasPrefix("~"),
                       !candidate.contains("://"),
                       candidate != ".npmrc",
                       candidate != ".netrc" {
                        results.append(candidate)
                    }
                    i = end + 1
                    continue
                }
            }
            i += 1
        }
        return results
    }

    private static func scanCodeTextForVaultTargets(
        _ code: String,
        watchedPrefixes: [String],
        homeDirectory: String,
        environment: [String] = [],
        cwd: String? = nil
    ) -> [String] {
        guard !code.isEmpty else { return [] }
        var hits: [String] = []

        // Strip full-line comments (`#` in shell/Python) to avoid false hits on comments
        let activeLines = code.components(separatedBy: .newlines).filter { line in
            let t = line.trimmingCharacters(in: .whitespaces)
            return !t.isEmpty && !t.hasPrefix("#") && !t.hasPrefix("//")
        }
        var activeBody = activeLines.joined(separator: "\n")
        guard !activeBody.isEmpty, !isPureLiteralGitCommitCommand(activeBody) else { return [] }

        // Expand referenced environment variables (`K=~/.ssh/id_ed25519 zsh -c 'sysread < "$K"'`, `os.environ["K"]`, `process.env.K`)
        let envValues = expandEnvironmentReferencesInScript(activeBody, environment: environment)
        if !envValues.isEmpty {
            activeBody.append("\n")
            activeBody.append(envValues.joined(separator: "\n"))
        }

        // De-obfuscate quote-splitting (`.s"s"h`), string concatenation (`"/.s" + "sh"`), and hex/octal escapes (`\x2e\x73\x73\x68`)
        let deobfuscated = deobfuscateScriptCode(activeBody)
        if deobfuscated != activeBody {
            activeBody.append("\n")
            activeBody.append(deobfuscated)
        }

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
            guard markerHasRequiredAccessContext(
                needle: marker.needle,
                in: activeBody,
                homeDirectory: homeDirectory
            ) else {
                continue
            }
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

        // 3. Bounded glob expansion for wildcard paths inside scripts (`zsh -c 'for f in ~/.ss?/id_*; do sysread -o 1 < "$f"; done'`)
        if activeBody.contains(where: { $0 == "*" || $0 == "?" || $0 == "[" }) {
            let tokenSplitters = CharacterSet(charactersIn: " \t\r\n\"'`;|&()<>=")
            for rawPiece in activeBody.components(separatedBy: tokenSplitters)
            where rawPiece.count >= 4
                && (rawPiece.hasPrefix("~/") || rawPiece.hasPrefix("$HOME/") || rawPiece.hasPrefix("${HOME}/") || rawPiece.hasPrefix("/"))
                && rawPiece.contains(where: { $0 == "*" || $0 == "?" || $0 == "[" }) {
                for expanded in expandBoundedGlobTokens(rawPiece, cwd: cwd, homeDirectory: homeDirectory) where expanded != rawPiece {
                    let norm = PolicyEngine.normalizePath(expanded, homeDirectory: homeDirectory)
                    if matchesAnyPrefix(norm, prefixes: watchedPrefixes), !hits.contains(norm) {
                        hits.append(norm)
                    }
                }
            }
        }

        // 4. CWD-relative file opens when the interpreter's CWD is already inside a watched vault (`cd ~/.ssh && python3 -c "open('id_ed25519').read()"`)
        if let cwd, !cwd.isEmpty, matchesAnyPrefix(cwd, prefixes: watchedPrefixes) {
            let readPrimitives = [
                "open(", "read_text", "read_bytes", "readFileSync", "readFile(",
                "File.read", "IO.read", "file_get_contents", "sysread", "sysopen", "mapfile"
            ]
            if readPrimitives.contains(where: { activeBody.contains($0) }) {
                var st = stat()
                for rel in extractQuotedRelativeCandidates(in: activeBody) {
                    let joined = standardizePosixPathLexically(cwd == "/" ? ("/" + rel) : (cwd + "/" + rel))
                    if lstat(joined, &st) == 0,
                       ((st.st_mode & S_IFMT) == S_IFREG || (st.st_mode & S_IFMT) == S_IFLNK) {
                        let norm = PolicyEngine.normalizePath(joined, homeDirectory: homeDirectory)
                        if matchesAnyPrefix(norm, prefixes: watchedPrefixes), !hits.contains(norm) {
                            hits.append(norm)
                        }
                    }
                }
            }
        }

        return hits
    }

    /// Detects `sed` `r` / `R` (read file) or `w` / `W` (write file) commands in O(N) without matching `s/.../.../` substitutions.
    private static func sedCodeContainsFileReadCommand(_ expr: String) -> Bool {
        for clause in expr.split(whereSeparator: { $0 == "\n" || $0 == "\r" || $0 == ";" || $0 == "{" || $0 == "}" }) {
            var s = clause.drop(while: { $0 == " " || $0 == "\t" })
            // Skip optional numeric, `$`, or `/regex/` addresses and `!` negation
            while let first = s.first {
                if first.isNumber || first == "$" || first == "," || first == "!" || first == " " || first == "\t" || first == "+" || first == "~" {
                    s = s.dropFirst()
                } else if first == "/" {
                    s = s.dropFirst()
                    while let c = s.first, c != "/" {
                        if c == "\\" { s = s.dropFirst() }
                        if !s.isEmpty { s = s.dropFirst() }
                    }
                    if s.first == "/" { s = s.dropFirst() }
                } else {
                    break
                }
            }
            guard let cmd = s.first, (cmd == "r" || cmd == "R" || cmd == "w" || cmd == "W") else {
                continue
            }
            let afterCmd = s.dropFirst()
            if let next = afterCmd.first, (next == " " || next == "\t" || next == "/" || next == "~" || next == "$") {
                return true
            }
        }
        return false
    }

    private static func extractPathTokenStarting(at start: String.Index, in text: String) -> String {
        let stopChars = CharacterSet(charactersIn: "\"'` \t\r\n);,|>}&[]")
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
    private static func hasKnownBinaryMagic(_ data: Data) -> Bool {
        guard data.count >= 4 else { return false }
        let b0 = data[data.startIndex]
        let b1 = data[data.startIndex + 1]
        let b2 = data[data.startIndex + 2]
        let b3 = data[data.startIndex + 3]
        // Mach-O / Fat Mach-O, PNG, JPEG, ZIP/JAR, GZIP, PDF, SQLite, Apple binary plist (`bplist00`)
        if (b0 == 0xCF && b1 == 0xFA && b2 == 0xED && b3 == 0xFE)
            || (b0 == 0xCE && b1 == 0xFA && b2 == 0xED && b3 == 0xFE)
            || (b0 == 0xFE && b1 == 0xED && b2 == 0xFA && (b3 == 0xCE || b3 == 0xCF))
            || (b0 == 0xCA && b1 == 0xFE && b2 == 0xBA && (b3 == 0xBE || b3 == 0xBF))
            || (b0 == 0x89 && b1 == 0x50 && b2 == 0x4E && b3 == 0x47)
            || (b0 == 0xFF && b1 == 0xD8 && b2 == 0xFF)
            || (b0 == 0x50 && b1 == 0x4B && (b2 == 0x03 || b2 == 0x05 || b2 == 0x07))
            || (b0 == 0x1F && b1 == 0x8B)
            || (b0 == 0x25 && b1 == 0x50 && b2 == 0x44 && b3 == 0x46) {
            return true
        }
        if data.count >= 8 {
            let head8 = String(decoding: data.prefix(8), as: UTF8.self)
            if head8 == "bplist00" || head8.hasPrefix("SQLite ") {
                return true
            }
        }
        return false
    }

    /// Extracts printable ASCII runs (`>= 4` chars) from compiled OSA `.scpt` (`Fasd`) or Python `.pyc` bytecode string tables.
    private static func extractPrintableASCIIBytecodeStrings(from data: Data) -> String {
        var out: [UInt8] = []
        out.reserveCapacity(min(data.count, 32_768))
        var run: [UInt8] = []
        run.reserveCapacity(128)
        for b in data {
            if b >= 0x20 && b <= 0x7E {
                run.append(b)
            } else {
                if run.count >= 4 {
                    out.append(contentsOf: run)
                    out.append(0x0A)
                }
                run.removeAll(keepingCapacity: true)
            }
        }
        if run.count >= 4 {
            out.append(contentsOf: run)
        }
        return String(decoding: out, as: UTF8.self)
    }

    /// Reads up to the first 512 KiB prefix of an interpreter-executed script file (including `> 512 KiB` padded scripts,
    /// shell/makeself scripts with trailing post-`exit` NUL bytes, and compiled OSA `.scpt` / Python `.pyc` string tables — `CWE-693`),
    /// rejecting binary formats and genuine structured data documents (valid XML plists and JSON/NDJSON) strictly by content.
    static func loadScriptFileHead(atPath path: String, executableName: String = "") -> String? {
        if (path.hasPrefix("/System/") && !path.hasPrefix(PolicyEngine.dataVolumeRoot + "/"))
            || (path.hasPrefix("/usr/") && !path.hasPrefix("/usr/local/"))
            || path.hasPrefix("/bin/")
            || path.hasPrefix("/sbin/") {
            return nil
        }
        var st = stat()
        let fullReadLimit = 524_288
        let windowChunk = 262_144
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size > 0 else { return nil }
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var opened = stat()
        guard fstat(fd, &opened) == 0, (opened.st_mode & S_IFMT) == S_IFREG,
              opened.st_dev == st.st_dev, opened.st_ino == st.st_ino,
              opened.st_size > 0 else { return nil }

        let data: Data
        if opened.st_size <= off_t(fullReadLimit) {
            guard let headOnly = try? handle.read(upToCount: fullReadLimit), !headOnly.isEmpty else { return "" }
            data = headOnly
        } else {
            guard let headPart = try? handle.read(upToCount: windowChunk), !headPart.isEmpty else { return "" }
            var combined = headPart
            let tailWanted = max(0, fullReadLimit - headPart.count - 1)
            if tailWanted > 0 {
                let tailOffset = max(off_t(headPart.count), opened.st_size - off_t(tailWanted))
                var tailBuf = [UInt8](repeating: 0, count: tailWanted)
                let tailRead = tailBuf.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    return Darwin.pread(fd, base, raw.count, tailOffset)
                }
                if tailRead > 0 {
                    combined.append(0x0A)
                    combined.append(contentsOf: tailBuf.prefix(tailRead))
                }
            }
            data = combined
        }

        if hasKnownBinaryMagic(data) {
            return ""
        }

        // Compiled AppleScript `.scpt` (`Fasd` header under `osascript`) or compiled Python `.pyc` bytecode under `python*`:
        // extract printable ASCII string-table constants so embedded vault paths are caught before execution (`CWE-693`).
        let isCompiledOSAScript = (executableName == "osascript")
            && data.count >= 4
            && String(decoding: data.prefix(4), as: UTF8.self) == "Fasd"
        let isCompiledPythonBytecode = (executableName.hasPrefix("python") || executableName.hasPrefix("pypy"))
            && path.lowercased().hasSuffix(".pyc")
        if isCompiledOSAScript || isCompiledPythonBytecode {
            return extractPrintableASCIIBytecodeStrings(from: data)
        }

        func isPrintableScriptText(_ str: String) -> Bool {
            var printableCount = 0
            var totalScalars = 0
            for s in str.unicodeScalars {
                totalScalars += 1
                if s.value == 0x09 || s.value == 0x0A || s.value == 0x0D || (s.value >= 0x20 && s.value != 0x7F) {
                    printableCount += 1
                }
            }
            return totalScalars > 0 && printableCount * 20 >= totalScalars * 19
        }

        let text: String
        if let firstNull = data.firstIndex(of: 0) {
            // 1. NUL-in-comment or NUL-padded pure script (`# \0\ncat ...`): replace NULs with spaces if all non-NUL bytes
            //    form valid printable UTF-8 (`CWE-158`).
            // 2. Self-extracting archive (`#!/bin/sh\ncat ...\nexit 0\n\0<raw binary>`): fall back to the printable UTF-8
            //    script header preceding `firstNull` (`CWE-693`).
            var sanitized = Data(capacity: data.count)
            var nonNullBytes = Data()
            nonNullBytes.reserveCapacity(min(data.count, 65_536))
            for b in data {
                if b == 0 {
                    sanitized.append(0x20)
                } else {
                    sanitized.append(b)
                    nonNullBytes.append(b)
                }
            }
            if nonNullBytes.count >= 8,
               let decodedNonNull = String(data: nonNullBytes, encoding: .utf8),
               (decodedNonNull.contains("\n") || decodedNonNull.contains(";")),
               isPrintableScriptText(decodedNonNull),
               let decodedSanitized = String(data: sanitized, encoding: .utf8) {
                text = decodedSanitized
            } else {
                let prefixSlice = data[..<firstNull]
                guard prefixSlice.count >= 8,
                      let decodedPrefix = String(data: Data(prefixSlice), encoding: .utf8),
                      (decodedPrefix.contains("\n") || decodedPrefix.contains(";")),
                      isPrintableScriptText(decodedPrefix) else {
                    return ""
                }
                text = decodedPrefix
            }
        } else {
            guard let decoded = String(data: data, encoding: .utf8) else { return "" }
            text = decoded
        }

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
