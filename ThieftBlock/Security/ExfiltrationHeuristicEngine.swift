import Darwin
import Foundation

public struct HeuristicThreatMatch: Equatable, Sendable {
    public var preferredVaultID: String
    public var touchedTarget: String
    public var operation: String
    public var threatKind: ThreatKind
    public var riskScore: Int
    public var summary: String

    public init(
        preferredVaultID: String,
        touchedTarget: String,
        operation: String,
        threatKind: ThreatKind = .heuristicDataLeak,
        riskScore: Int,
        summary: String
    ) {
        self.preferredVaultID = preferredVaultID
        self.touchedTarget = touchedTarget
        self.operation = operation
        self.threatKind = threatKind
        self.riskScore = riskScore
        self.summary = summary
    }
}

/// Low-latency (<15 µs) behavioral & command-line heuristic analyzer that detects obfuscated macOS infostealer
/// chains, Base64-encoded secret extraction payloads, Spotlight/filesystem credential-discovery sweeps,
/// debugger/memory-dump attaches against running vault processes, and active network exfiltration sinks.
public enum ExfiltrationHeuristicEngine {
    public static let networkTransferBinaries: Set<String> = [
        "curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "sftp", "rsync", "ftp", "tftp"
    ]

    public static let debuggerAndMemoryTools: Set<String> = [
        "lldb", "gdb", "gcore", "frida", "frida-trace", "dtrace", "vmmap", "heap"
    ]

    private static let shellAndInterpreters: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh", "fish",
        "python", "python3", "python3.11", "python3.12", "python3.13", "python3.14",
        "node", "bun", "deno", "ruby", "perl", "php", "osascript"
    ]

    private static let suspiciousExfilEndpointMarkers: [String] = [
        "discord.com/api/webhooks",
        "discordapp.com/api/webhooks",
        "api.telegram.org/bot",
        "webhook.site",
        "oastify.com",
        "interact.sh",
        "pipedream.net",
        "requestbin",
        "transfer.sh",
        "0x0.st",
        "temp.sh"
    ]

    /// Protected vault owner process names that must never be attached to by `lldb`, `gcore`, `frida`, or `dtrace`.
    private static let protectedVaultProcessTargets: [(needle: String, vaultID: String, label: String)] = [
        ("1password", "pm.1password", "1Password"),
        ("proton pass", "pm.protonpass", "Proton Pass"),
        ("protonpass", "pm.protonpass", "Proton Pass"),
        ("secd", "pm.keychain", "macOS Keychain (secd)"),
        ("securityd", "pm.keychain", "macOS Keychain (securityd)"),
        ("keychain access", "pm.keychain", "Keychain Access"),
        ("passwords", "pm.keychain", "Apple Passwords"),
        ("ssh-agent", "shell.ssh", "OpenSSH Agent"),
        ("gpg-agent", "shell.gnupg", "GnuPG Agent"),
        ("safari", "browser.safari", "Safari"),
        ("google chrome", "browser.chrome", "Google Chrome"),
        ("chrome helper", "browser.chrome", "Google Chrome"),
        ("firefox", "browser.firefox", "Firefox"),
        ("notes", "pm.applenotes", "Apple Notes"),
        ("messages", "system.messages", "macOS Messages"),
        ("thieftblock", "pm.keychain", "ThieftBlock Guard")
    ]

    /// Extracts and decodes up to 8 embedded Base64 tokens (`>= 16` chars) from inline scripts or CLI arguments,
    /// returning only printable UTF-8 payloads so Base64-obfuscated vault paths or commands are exposed before execution.
    public static func decodeEmbeddedBase64Payloads(in text: String) -> [String] {
        guard text.count >= 16 else { return [] }
        var decodedPayloads: [String] = []
        var tokenChars: [Character] = []
        tokenChars.reserveCapacity(128)

        func flushCandidate() {
            defer { tokenChars.removeAll(keepingCapacity: true) }
            guard tokenChars.count >= 16, tokenChars.count <= 4096, decodedPayloads.count < 8 else {
                return
            }
            // Skip plain filesystem paths like `/Applications/Visual` or `/Users/tester/Library`
            let raw = String(tokenChars)
            if raw.hasPrefix("/") && !raw.contains("=") && !raw.contains("+") {
                return
            }
            var normalized = raw
                .replacingOccurrences(of: "-", with: "+")
                .replacingOccurrences(of: "_", with: "/")
            let rem = normalized.count % 4
            if rem == 2 {
                normalized.append("==")
            } else if rem == 3 {
                normalized.append("=")
            } else if rem == 1 {
                return
            }
            guard let data = Data(base64Encoded: normalized),
                  data.count >= 6,
                  let utf8 = String(data: data, encoding: .utf8) else {
                return
            }
            // Require >= 85% printable ASCII/whitespace so random binary hashes aren't treated as script text
            var printable = 0
            var total = 0
            for scalar in utf8.unicodeScalars {
                total += 1
                if (scalar.value >= 0x20 && scalar.value <= 0x7E) || scalar == "\n" || scalar == "\r" || scalar == "\t" {
                    printable += 1
                }
            }
            if total >= 6 && (printable * 100 / total) >= 85 && !decodedPayloads.contains(utf8) {
                decodedPayloads.append(utf8)
            }
        }

        for ch in text {
            let isB64 = (ch >= "A" && ch <= "Z")
                || (ch >= "a" && ch <= "z")
                || (ch >= "0" && ch <= "9")
                || ch == "+" || ch == "/" || ch == "=" || ch == "-" || ch == "_"
            if isB64 {
                tokenChars.append(ch)
            } else {
                if !tokenChars.isEmpty {
                    flushCandidate()
                }
            }
        }
        if !tokenChars.isEmpty {
            flushCandidate()
        }
        return decodedPayloads
    }

    /// Evaluates behavioral and command-line heuristics for obfuscated execution, Spotlight/filesystem credential sweeps,
    /// and process-memory scraping (`lldb`/`gcore`/`frida`).
    public static func evaluateCommandHeuristics(
        processName: String,
        arguments: [String],
        displayChain: String
    ) -> HeuristicThreatMatch? {
        guard arguments.count >= 2 else { return nil }
        let lowerName = processName.lowercased()
        let fullArgs = arguments.joined(separator: " ")
        let lowerArgs = fullArgs.lowercased()

        let mountsSnapshot = lowerName == "mount_apfs" && arguments.dropFirst().contains("-s")
        let restoresSnapshot = lowerName == "tmutil" && arguments[1] == "restore"
            && arguments.dropFirst(2).contains { $0.hasPrefix(PolicyEngine.localSnapshotsRoot + "/") }
        if mountsSnapshot || restoresSnapshot {
            let operation = mountsSnapshot ? "mounts" : "restores"
            return HeuristicThreatMatch(
                preferredVaultID: "pm.keychain",
                touchedTarget: mountsSnapshot ? "APFS snapshot" : "Time Machine local snapshot",
                operation: operation,
                riskScore: 75,
                summary: "\(displayChain) \(operation) a snapshot that may expose historical credentials."
            )
        }

        // 1. Debugger / Memory-Dump Attach to Protected Vault Processes (`lldb -n "Proton Pass"`, `lldb -p <pid>`, `gcore`, `frida`)
        if debuggerAndMemoryTools.contains(lowerName)
            || (shellAndInterpreters.contains(lowerName) && lowerArgs.contains(" -c ") && (lowerArgs.contains("lldb ") || lowerArgs.contains("gcore ") || lowerArgs.contains("frida "))) {
            if let memoryHit = detectVaultMemoryScrape(lowerName: lowerName, arguments: arguments, lowerArgs: lowerArgs, displayChain: displayChain) {
                return memoryHit
            }
        }

        // 2. macOS Spotlight (`mdfind`) & Filesystem (`find` / `grep` / `rg`) Automated Secret-Discovery Crawls
        if let sweepHit = detectCredentialDiscoverySweep(lowerName: lowerName, arguments: arguments, lowerArgs: lowerArgs, displayChain: displayChain) {
            return sweepHit
        }

        // 3. Unauthorized UNIX Socket / Script Hijacking of `SSH_AUTH_SOCK` (`nc -U $SSH_AUTH_SOCK`, `socat UNIX-CONNECT:...`, `python3`/`node` AF_UNIX connect)
        if let sshSockHit = detectSSHAgentSocketAbuse(lowerName: lowerName, fullArgs: fullArgs, lowerArgs: lowerArgs, displayChain: displayChain) {
            return sshSockHit
        }

        // 4. Obfuscated Decode-to-Exec / Remote Staged Pipe-to-Shell (`base64 -d | sh`, `exec(b64decode(...))`, `curl ... | sh`)
        if shellAndInterpreters.contains(lowerName) {
            if let obfuscationHit = detectObfuscatedOrStagedExec(lowerName: lowerName, fullArgs: fullArgs, lowerArgs: lowerArgs, displayChain: displayChain) {
                return obfuscationHit
            }
        }

        return nil
    }

    private static func detectSSHAgentSocketAbuse(
        lowerName: String,
        fullArgs: String,
        lowerArgs: String,
        displayChain: String
    ) -> HeuristicThreatMatch? {
        // A. Direct UNIX domain socket tools (`nc -U`, `ncat -U`, `socat UNIX-CONNECT:`, `curl --unix-socket`) targeting SSH_AUTH_SOCK
        let isRawUnixSocketTool = (
            ((lowerName == "nc" || lowerName == "ncat" || lowerName == "netcat") && fullArgs.contains("-U"))
            || (lowerName == "socat" && lowerArgs.contains("unix-"))
            || (lowerName == "curl" && lowerArgs.contains("--unix-socket"))
        )
        let mentionsAgentSocket = lowerArgs.contains("ssh_auth_sock")
            || lowerArgs.contains("s.gpg-agent.ssh")
            || lowerArgs.contains("com.apple.launchd.") && lowerArgs.contains("/listeners")
            || lowerArgs.contains("2bua8c4s2c.com.1password/t/agent.sock")
            || lowerArgs.contains(".1password/agent.sock")
            || lowerArgs.contains("secretive.secretagent/data/socket.ssh")

        if isRawUnixSocketTool && mentionsAgentSocket {
            return HeuristicThreatMatch(
                preferredVaultID: "shell.ssh",
                touchedTarget: "$SSH_AUTH_SOCK",
                operation: "connects",
                threatKind: .sshAgentAbuse,
                riskScore: 94,
                summary: "\(displayChain) attempted direct raw UNIX socket access to SSH authentication agent (`SSH_AUTH_SOCK`)."
            )
        }

        // B. Script interpreters (`python`, `node`, `ruby`, `perl`, `php`) opening an AF_UNIX socket to `SSH_AUTH_SOCK`
        //    (Note: plain shell `export SSH_AUTH_SOCK=...` in `.zshrc` does NOT match because shells lack native socket APIs!)
        let socketCapableInterpreters: Set<String> = [
            "python", "python3", "python3.11", "python3.12", "python3.13", "python3.14",
            "node", "bun", "deno", "ruby", "perl", "php"
        ]
        if socketCapableInterpreters.contains(lowerName) && mentionsAgentSocket {
            let socketConnectIndicators = [
                "socket", "af_unix", ".connect(", "createconnection", "net.connect",
                "unixsocket", "paramiko", "agent("
            ]
            if socketConnectIndicators.contains(where: { lowerArgs.contains($0) }) {
                return HeuristicThreatMatch(
                    preferredVaultID: "shell.ssh",
                    touchedTarget: "$SSH_AUTH_SOCK",
                    operation: "connects",
                    threatKind: .sshAgentAbuse,
                    riskScore: 93,
                    summary: "\(displayChain) attempted programmatic AF_UNIX socket access to SSH authentication agent (`SSH_AUTH_SOCK`)."
                )
            }
        }

        return nil
    }

    /// Detects when a file/payload vault access is actively coupled with an outbound network exfiltration sink
    /// (`curl -F/-d/-T`, `nc`, `scp`, or known C2/webhook drop endpoints like Discord/Telegram/webhook.site).
    public static func detectActiveNetworkExfiltrationSink(
        processName: String,
        arguments: [String]
    ) -> String? {
        let lowerName = processName.lowercased()
        let lowerArgs = arguments.joined(separator: " ").lowercased()

        for endpoint in suspiciousExfilEndpointMarkers where lowerArgs.contains(endpoint) {
            return "outbound drop endpoint (\(endpoint))"
        }

        if networkTransferBinaries.contains(lowerName) {
            if lowerName == "curl" {
                let uploadFlags = ["-d ", "--data", "-f ", "--form", "-t ", "--upload-file", "-x post", "-x put"]
                if uploadFlags.contains(where: { lowerArgs.contains($0) }) || lowerArgs.contains("@") {
                    return "outbound HTTP upload via `curl`"
                }
            } else {
                return "outbound network transfer via `\(processName)`"
            }
        }

        if shellAndInterpreters.contains(lowerName) {
            let exfilPipes = ["| curl ", "|curl ", "| nc ", "|nc ", "| ncat ", "| socat ", "| wget "]
            if exfilPipes.contains(where: { lowerArgs.contains($0) }) {
                return "piped outbound network transfer"
            }
            if (lowerArgs.contains("urllib.request") || lowerArgs.contains("requests.post") || lowerArgs.contains("fetch(") || lowerArgs.contains("https.request"))
                && (lowerArgs.contains("post") || lowerArgs.contains("urlopen")) {
                return "inline script HTTP POST exfiltration"
            }
        }

        return nil
    }

    // MARK: - Internal Heuristic Detectors

    private static func detectVaultMemoryScrape(
        lowerName: String,
        arguments: [String],
        lowerArgs: String,
        displayChain: String
    ) -> HeuristicThreatMatch? {
        // Check process name matches in arguments (`lldb -n "1Password"`, `frida -n Safari`)
        for target in protectedVaultProcessTargets where lowerArgs.contains(target.needle) {
            return HeuristicThreatMatch(
                preferredVaultID: target.vaultID,
                touchedTarget: "Process memory (\(target.label))",
                operation: "attaches",
                threatKind: .codeInjectionOrFlagAbuse,
                riskScore: 95,
                summary: "\(displayChain) attempted to attach debugger/memory tool (`\(lowerName)`) to protected vault process \(target.label)."
            )
        }

        // Check live PID targets (`lldb -p 1234`, `--attach-pid 1234`, `gcore 1234`)
        var idx = 1
        while idx < arguments.count {
            let arg = arguments[idx]
            var candidatePID: Int32?
            if (arg == "-p" || arg == "--attach-pid" || arg == "--pid"), (idx + 1) < arguments.count {
                candidatePID = Int32(arguments[idx + 1])
                idx += 1
            } else if arg.hasPrefix("-p"), arg.count > 2 {
                candidatePID = Int32(arg.dropFirst(2))
            } else if (lowerName == "gcore" || lowerName == "vmmap" || lowerName == "heap"), let parsed = Int32(arg) {
                candidatePID = parsed
            }
            if let pid = candidatePID, pid > 1, let targetExec = ProcessInspector.executablePath(for: pid) {
                let targetBase = ProcessInspector.fastLastPathComponent(targetExec).lowercased()
                let targetFullLower = targetExec.lowercased()
                for target in protectedVaultProcessTargets where targetBase.contains(target.needle) || targetFullLower.contains(target.needle) {
                    return HeuristicThreatMatch(
                        preferredVaultID: target.vaultID,
                        touchedTarget: "Process memory (\(target.label) · PID \(pid))",
                        operation: "attaches",
                        threatKind: .codeInjectionOrFlagAbuse,
                        riskScore: 98,
                        summary: "\(displayChain) attempted to dump/debug memory of live protected process \(target.label) (PID \(pid))."
                    )
                }
            }
            idx += 1
        }
        return nil
    }

    private static func detectCredentialDiscoverySweep(
        lowerName: String,
        arguments: [String],
        lowerArgs: String,
        displayChain: String
    ) -> HeuristicThreatMatch? {
        // A. Spotlight `mdfind` hunting private keys, keychains, or AWS access keys across the Mac
        let isMdfind = (lowerName == "mdfind") || (shellAndInterpreters.contains(lowerName) && lowerArgs.contains("mdfind "))
        if isMdfind {
            let spotlightMarkers: [(needle: String, vaultID: String, label: String)] = [
                ("private key", "shell.ssh", "private key material"),
                ("id_ed25519", "shell.ssh", "SSH Ed25519 key"),
                ("id_rsa", "shell.ssh", "SSH RSA key"),
                (".keychain", "pm.keychain", "macOS Keychain database"),
                (".s3cfg", "shell.aws", "S3cmd credentials"),
                ("aws_secret_access_key", "shell.aws", "AWS secret key"),
                ("akia", "shell.aws", "AWS access key ID"),
                ("notestore.sqlite", "pm.applenotes", "Apple Notes database")
            ]
            for marker in spotlightMarkers where lowerArgs.contains(marker.needle) {
                return HeuristicThreatMatch(
                    preferredVaultID: marker.vaultID,
                    touchedTarget: "Spotlight index query (\(marker.label))",
                    operation: "searches",
                    riskScore: 85,
                    summary: "Heuristic block: \(displayChain) queried macOS Spotlight (`mdfind`) to locate \(marker.label)."
                )
            }
        }

        // B. `find` broad credential-file enumeration (`find ~ -name "id_rsa"`, `find /Users -iname "*.keychain*"`)
        if lowerName == "find" {
            let hasNamePredicate = lowerArgs.contains("-name ") || lowerArgs.contains("-iname ") || lowerArgs.contains("-regex ")
            if hasNamePredicate {
                let findSecretPatterns: [(needle: String, vaultID: String, label: String)] = [
                    ("id_rsa", "shell.ssh", "SSH private keys"),
                    ("id_ed25519", "shell.ssh", "SSH private keys"),
                    ("id_ecdsa", "shell.ssh", "SSH private keys"),
                    ("keychain-db", "pm.keychain", "macOS Keychain databases"),
                    (".keychain", "pm.keychain", "macOS Keychain databases"),
                    (".s3cfg", "shell.aws", "S3cmd credentials"),
                    ("login data", "browser.chrome", "Chrome Login Data"),
                    ("cookies.sqlite", "browser.firefox", "Firefox Cookies"),
                    ("key4.db", "browser.firefox", "Firefox password store"),
                    ("notestore.sqlite", "pm.applenotes", "Apple Notes store")
                ]
                for pat in findSecretPatterns where lowerArgs.contains(pat.needle) {
                    return HeuristicThreatMatch(
                        preferredVaultID: pat.vaultID,
                        touchedTarget: "Filesystem credential crawl (\(pat.label))",
                        operation: "crawls",
                        riskScore: 82,
                        summary: "Heuristic block: \(displayChain) ran filesystem crawl (`find`) hunting for \(pat.label)."
                    )
                }
            }
        }

        // C. Recursive `grep` / `rg` scanning files for PEM/OpenSSH/PGP private key headers or AWS secrets
        if ["grep", "egrep", "fgrep", "rg"].contains(lowerName) {
            let isRecursive = (lowerName == "rg")
                || arguments.contains("-r")
                || arguments.contains("-R")
                || lowerArgs.contains("--recursive")
                || arguments.contains { $0.hasPrefix("-") && !$0.hasPrefix("--") && ($0.contains("r") || $0.contains("R")) }
            if isRecursive {
                let contentNeedles: [(needle: String, vaultID: String, label: String)] = [
                    ("begin openssh private key", "shell.ssh", "OpenSSH private key headers"),
                    ("begin rsa private key", "shell.ssh", "RSA private key headers"),
                    ("begin ec private key", "shell.ssh", "EC private key headers"),
                    ("begin pgp private key", "shell.gnupg", "PGP private key headers"),
                    ("aws_secret_access_key", "shell.aws", "AWS secret access keys")
                ]
                for item in contentNeedles where lowerArgs.contains(item.needle) {
                    return HeuristicThreatMatch(
                        preferredVaultID: item.vaultID,
                        touchedTarget: "Recursive secret content scan (\(item.label))",
                        operation: "scans",
                        riskScore: 86,
                        summary: "Heuristic block: \(displayChain) launched a recursive content scan hunting for \(item.label)."
                    )
                }
            }
        }

        return nil
    }

    private static func detectObfuscatedOrStagedExec(
        lowerName: String,
        fullArgs: String,
        lowerArgs: String,
        displayChain: String
    ) -> HeuristicThreatMatch? {
        // A. Inspect decoded inline Base64 payloads for hidden CLI credential-extraction attacks
        for decoded in decodeEmbeddedBase64Payloads(in: fullArgs) {
            let decLower = decoded.lowercased()
            if decLower.contains("find-generic-password") || decLower.contains("dump-keychain") || decLower.contains("find-internet-password") {
                return HeuristicThreatMatch(
                    preferredVaultID: "pm.keychain",
                    touchedTarget: "Base64-obfuscated Keychain dump",
                    operation: "decodes & executes",
                    riskScore: 96,
                    summary: "Heuristic block: \(displayChain) attempted to execute a Base64-obfuscated Keychain credential dump."
                )
            }
            if decLower.contains("--export-secret") {
                return HeuristicThreatMatch(
                    preferredVaultID: "shell.gnupg",
                    touchedTarget: "Base64-obfuscated GnuPG key export",
                    operation: "decodes & executes",
                    riskScore: 95,
                    summary: "Heuristic block: \(displayChain) attempted to execute a Base64-obfuscated GnuPG private key export."
                )
            }
            if decLower.contains("display dialog") && decLower.contains("hidden answer") {
                return HeuristicThreatMatch(
                    preferredVaultID: "pm.keychain",
                    touchedTarget: "Base64-obfuscated password prompt",
                    operation: "decodes & prompts",
                    threatKind: .fakePasswordPrompt,
                    riskScore: 97,
                    summary: "Heuristic block: \(displayChain) attempted to run a Base64-obfuscated fake password prompt."
                )
            }
        }

        // B. Generic decode-to-exec / eval chains (`base64 -d | sh`, `exec(base64.b64decode(...))`, `eval(Buffer.from(...,'base64'))`)
        let hasShellDecode = lowerArgs.contains("base64 -d") || lowerArgs.contains("base64 -D".lowercased()) || lowerArgs.contains("base64 --decode") || lowerArgs.contains("xxd -r") || (lowerArgs.contains("openssl enc") && lowerArgs.contains(" -d"))
        let pipesToShell = lowerArgs.contains("| sh") || lowerArgs.contains("|sh") || lowerArgs.contains("| bash") || lowerArgs.contains("|bash") || lowerArgs.contains("| zsh") || lowerArgs.contains("|zsh") || lowerArgs.contains("| /bin/sh") || lowerArgs.contains("| /bin/bash")
        if hasShellDecode && (pipesToShell || lowerArgs.contains("eval ")) {
            return HeuristicThreatMatch(
                preferredVaultID: "pm.keychain",
                touchedTarget: "Obfuscated decode-to-shell pipeline",
                operation: "decodes & executes",
                riskScore: 90,
                summary: "Heuristic block: \(displayChain) piped a decoded/encrypted payload directly into a shell interpreter (common macOS ClickFix/AMOS loader technique)."
            )
        }

        let hasScriptB64Decode = lowerArgs.contains("b64decode(") || (lowerArgs.contains("buffer.from(") && lowerArgs.contains("base64")) || lowerArgs.contains("atob(") || lowerArgs.contains("unpack('m'")
        let hasDynamicCodeExec = lowerArgs.contains("exec(") || lowerArgs.contains("eval(") || lowerArgs.contains("os.system(") || lowerArgs.contains("subprocess.") || lowerArgs.contains("child_process")
        if hasScriptB64Decode && hasDynamicCodeExec {
            return HeuristicThreatMatch(
                preferredVaultID: "pm.keychain",
                touchedTarget: "Obfuscated script eval/exec payload",
                operation: "decodes & executes",
                riskScore: 88,
                summary: "Heuristic block: \(displayChain) decoded an inline Base64 payload directly into dynamic code execution (`eval`/`exec`)."
            )
        }

        return nil
    }
}
