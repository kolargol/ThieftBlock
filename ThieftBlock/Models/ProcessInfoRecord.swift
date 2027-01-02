import Foundation

public struct AncestorProcess: Codable, Equatable, Sendable, Identifiable {
    public var pid: Int32
    public var name: String
    public var executablePath: String
    public var scriptPath: String?
    public var startTimeMicroseconds: UInt64?
    public var isInteractiveShell: Bool?
    public var bundleID: String?

    public var id: String { "\(pid):\(name)" }

    public init(pid: Int32, name: String, executablePath: String, scriptPath: String? = nil,
                startTimeMicroseconds: UInt64? = nil, isInteractiveShell: Bool? = nil,
                bundleID: String? = nil) {
        self.pid = pid
        self.name = name
        self.executablePath = executablePath
        self.scriptPath = scriptPath
        self.startTimeMicroseconds = startTimeMicroseconds
        self.isInteractiveShell = isInteractiveShell
        self.bundleID = bundleID
    }

    public static func == (lhs: AncestorProcess, rhs: AncestorProcess) -> Bool {
        lhs.pid == rhs.pid
            && lhs.name == rhs.name
            && lhs.executablePath == rhs.executablePath
            && lhs.scriptPath == rhs.scriptPath
            && lhs.startTimeMicroseconds == rhs.startTimeMicroseconds
            && lhs.isInteractiveShell == rhs.isInteractiveShell
    }
}

public struct CodeSignatureSummary: Codable, Equatable, Sendable {
    public var isSigned: Bool
    public var isValid: Bool
    public var isApplePlatformBinary: Bool
    public var isAdHoc: Bool
    public var bundleID: String?
    public var teamID: String?
    public var signingAuthority: String?
    public var sha256: String?
    /// Stable code identity of the executable: the CodeDirectory hash (`kSecCodeInfoUnique`) for signed/ad-hoc code,
    /// or `sha256:<file digest>` for unsigned binaries. Used to pin user approvals to one exact binary.
    public var cdHash: String?

    public init(
        isSigned: Bool = false,
        isValid: Bool = false,
        isApplePlatformBinary: Bool = false,
        isAdHoc: Bool = false,
        bundleID: String? = nil,
        teamID: String? = nil,
        signingAuthority: String? = nil,
        sha256: String? = nil,
        cdHash: String? = nil
    ) {
        self.isSigned = isSigned
        self.isValid = isValid
        self.isApplePlatformBinary = isApplePlatformBinary
        self.isAdHoc = isAdHoc
        self.bundleID = bundleID
        self.teamID = teamID
        self.signingAuthority = signingAuthority
        self.sha256 = sha256
        self.cdHash = cdHash
    }

    /// `true` when the code carries a valid, non-ad-hoc signature from a third-party Apple Developer team.
    public var hasVerifiedDeveloperTeam: Bool {
        isSigned && isValid && !isAdHoc && !(teamID ?? "").isEmpty
    }

    /// Detects volatile arm64 linker-generated ad-hoc identifiers (`<name>-55554944<32-hex-LC_UUID>`, where `0x55554944` == `"UUID"`).
    /// Storing these on `.deny` rules would allow a trivial recompile at the same path to evade permanent blocks (`CWE-863`).
    public static func isVolatileLinkerAdHocIdentifier(_ identifier: String?) -> Bool {
        guard let id = identifier, let markerRange = id.range(of: "-55554944", options: .backwards) else {
            return false
        }
        let hexTail = id[markerRange.upperBound...]
        return hexTail.count == 32 && hexTail.allSatisfy(\.isHexDigit)
    }

    /// Returns `(bundleID, teamID)` strictly when backed by a valid, non-ad-hoc Apple or Developer Team signature
    /// (omitting volatile ad-hoc linker `<name>-55554944<UUID>` and user-chosen ad-hoc `-i` identifiers).
    public var verifiedDenyRuleIdentity: (bundleID: String?, teamID: String?) {
        guard isSigned, isValid, !isAdHoc,
              (isApplePlatformBinary || hasVerifiedDeveloperTeam),
              !Self.isVolatileLinkerAdHocIdentifier(bundleID) else {
            return (nil, nil)
        }
        let cleanBundle = (bundleID?.isEmpty == false) ? bundleID : nil
        let cleanTeam = (teamID?.isEmpty == false) ? teamID : nil
        return (cleanBundle, cleanTeam)
    }

    public var statusBadge: String {
        if !isSigned { return "Unsigned" }
        if !isValid { return "Invalid Signature" }
        if isApplePlatformBinary { return "Apple Platform" }
        if isAdHoc { return "Ad-Hoc Signed" }
        if let team = teamID { return "Verified (\(team))" }
        return "Signed"
    }

    public func localizedStatusBadge(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return statusBadge }
        if !isSigned { return "Brak podpisu" }
        if !isValid { return "Nieprawidłowy podpis" }
        if isApplePlatformBinary { return "Platforma Apple" }
        if isAdHoc { return "Podpis Ad-Hoc" }
        if let team = teamID { return "Zweryfikowany (\(team))" }
        return "Podpisany"
    }
}

public struct ProcessInfoRecord: Codable, Equatable, Sendable {
    public var pid: Int32
    public var ppid: Int32
    public var uid: UInt32
    public var executablePath: String
    public var processName: String
    public var arguments: [String]
    public var suspiciousFlags: [String]
    public var ancestry: [AncestorProcess]
    public var codeSignature: CodeSignatureSummary
    public var supplyChainManager: String?
    public var sshAuthSockPath: String?
    public var startTimeMicroseconds: UInt64?
    public var stdinRegularFilePath: String?

    var hasBoundApprovalIdentity: Bool {
        if codeSignature.isApplePlatformBinary && codeSignature.isValid && !codeSignature.isAdHoc { return true }
        guard codeSignature.hasVerifiedDeveloperTeam else { return false }
        return !PolicyEngine.isTrustedCLIInstallLocation(executablePath, processName: processName)
            || PolicyEngine.matchesVerifiedCLIVendorTeam(processName: processName, teamID: codeSignature.teamID)
            || (!PolicyEngine.isUserBuildableStorePath(executablePath)
                && PolicyEngine.isRootProtectedExecutablePath(executablePath))
    }

    var approvalHash: String? {
        guard let hash = codeSignature.cdHash, !hash.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        return hash
    }

    var isKeychainPasswordLookup: Bool {
        executablePath == "/usr/bin/security" && (
            arguments.contains {
                $0 == "find-generic-password" || $0 == "find-internet-password"
            }
            || PolicyEngine.isSecurityInteractiveStdinInvocation(arguments: arguments)
        )
    }

    var keychainCaller: AncestorProcess? {
        guard isKeychainPasswordLookup, ppid > 1, let caller = ancestry.last,
              caller.pid == ppid, caller.executablePath.hasPrefix("/"),
              let start = caller.startTimeMicroseconds, start > 0 else { return nil }
        return caller
    }

    var keychainService: String? {
        guard isKeychainPasswordLookup else { return nil }
        if let parsed = PolicyEngine.parseSecurityPasswordQuery(arguments), !parsed.service.isEmpty {
            return parsed.service
        }
        guard let index = arguments.firstIndex(of: "-s"),
              index + 1 < arguments.count else { return nil }
        return arguments[index + 1]
    }

    public init(
        pid: Int32,
        ppid: Int32 = 1,
        uid: UInt32 = getuid(),
        executablePath: String,
        processName: String? = nil,
        arguments: [String] = [],
        suspiciousFlags: [String] = [],
        ancestry: [AncestorProcess] = [],
        codeSignature: CodeSignatureSummary = CodeSignatureSummary(),
        supplyChainManager: String? = nil,
        sshAuthSockPath: String? = nil,
        startTimeMicroseconds: UInt64? = nil,
        stdinRegularFilePath: String? = nil
    ) {
        self.pid = pid
        self.ppid = ppid
        self.uid = uid
        self.executablePath = executablePath
        self.processName = processName ?? ProcessInspector.fastLastPathComponent(executablePath)
        self.arguments = arguments
        self.suspiciousFlags = suspiciousFlags
        self.ancestry = ancestry
        self.codeSignature = codeSignature
        self.supplyChainManager = supplyChainManager
        self.sshAuthSockPath = sshAuthSockPath
        self.startTimeMicroseconds = startTimeMicroseconds
        self.stdinRegularFilePath = stdinRegularFilePath
    }

    private static let scriptRunnerNames: Set<String> = [
        "python", "python3", "python3.11", "python3.12", "python3.13", "python3.14",
        "node", "nodejs", "bun", "deno", "ruby", "perl", "php", "sh", "bash", "zsh", "dash",
        "ksh", "rksh", "mksh", "oksh", "fish", "csh", "tcsh", "pwsh", "osascript",
        "awk", "gawk", "nawk", "mawk", "lua", "luajit",
        "tclsh", "expect", "wish",
        "jsc", "jjs", "swift", "swift-frontend",
        "m4", "rscript", "julia", "groovy", "elixir", "escript", "guile", "racket",
        "pypy"
    ]

    public static func isScriptRunner(executablePath: String, processName: String) -> Bool {
        func recognized(_ name: String) -> Bool {
            let lower = name.lowercased()
            if scriptRunnerNames.contains(lower) { return true }
            // Versioned runtimes such as python3.15, python3.13t, ruby3.3, php8.4, and perl5.34.
            let base = lower.prefix { !$0.isNumber }
            guard base.count < lower.count, scriptRunnerNames.contains(String(base)) else { return false }
            let suffix = lower.dropFirst(base.count)
            let version = base == "python" && suffix.last == "t" ? suffix.dropLast() : suffix
            return version.allSatisfy { $0.isNumber || $0 == "." }
        }
        return recognized(ProcessInspector.fastLastPathComponent(executablePath)) || recognized(processName)
    }

    private static let socketCapableScriptBaseNames: Set<String> = [
        "python", "python3", "pypy", "node", "nodejs", "bun", "deno", "ruby", "perl", "php",
        "tclsh", "expect", "wish", "lua", "luajit", "swift", "julia"
    ]

    /// Recognizes general-purpose script runtimes with native `AF_UNIX` socket APIs (including versioned binaries
    /// like `python3.15`, `ruby3.3`, `perl5.34`, `php8.4`), while excluding plain POSIX login shells (`zsh`, `bash`, `sh`).
    public static func isSocketCapableScriptRuntime(processName: String, executablePath: String = "") -> Bool {
        func recognized(_ name: String) -> Bool {
            let lower = name.lowercased()
            if socketCapableScriptBaseNames.contains(lower) { return true }
            let base = lower.prefix { !$0.isNumber }
            guard base.count < lower.count, socketCapableScriptBaseNames.contains(String(base)) else { return false }
            let suffix = lower.dropFirst(base.count)
            let version = base == "python" && suffix.last == "t" ? suffix.dropLast() : suffix
            return version.allSatisfy { $0.isNumber || $0 == "." }
        }
        return recognized(processName) || (!executablePath.isEmpty && recognized(ProcessInspector.fastLastPathComponent(executablePath)))
    }

    var isScriptRunner: Bool {
        Self.isScriptRunner(executablePath: executablePath, processName: processName)
    }

    /// Multi-purpose system file-reader, archiver, encoding, search, and network LOLBins that must never receive
    /// permanent (`Always`) or unscoped (`All Vaults`) `.allow` rules (`CWE-863`), since doing so would permanently
    /// blind ThieftBlock to any future script or command reading or exfiltrating secrets via that utility.
    public static let genericSystemReaderAndNetworkLOLBins: Set<String> = [
        "cat", "head", "tail", "less", "more", "nl", "od", "rev", "tac", "cut", "paste", "tr", "sort", "uniq", "tee",
        "cp", "mv", "dd", "ln", "install", "ditto", "rsync",
        "tar", "bsdtar", "gtar", "zip", "unzip", "gzip", "gunzip", "bzip2", "xz", "zstd", "7z", "7za", "pax", "cpio", "hdiutil",
        "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp",
        "sqlite3", "plutil", "defaults", "plistbuddy", "xmllint", "jq", "yq",
        "base64", "base32", "openssl", "xxd", "hexdump", "strings", "uuencode",
        "grep", "egrep", "fgrep", "rg", "ag", "ack", "find", "xargs", "sed", "gsed",
        "ed", "ex", "vi", "vim", "nvim", "nano", "pico", "m4",
        "pbcopy", "pbpaste", "screencapture",
        "security", "lldb", "gcore", "mdfind", "script", "afhash", "xattr"
    ]

    public static func isGenericReaderOrExfiltrationLOLBin(
        executablePath: String,
        processName: String,
        signingIdentifier: String? = nil
    ) -> Bool {
        let execBase = ProcessInspector.fastLastPathComponent(executablePath).lowercased()
        if genericSystemReaderAndNetworkLOLBins.contains(execBase) {
            return true
        }
        let procLower = processName.lowercased()
        if genericSystemReaderAndNetworkLOLBins.contains(procLower) {
            return true
        }
        if let sigID = signingIdentifier?.lowercased(), !sigID.isEmpty {
            if genericSystemReaderAndNetworkLOLBins.contains(sigID) {
                return true
            }
            if sigID.hasPrefix("com.apple."),
               let tail = sigID.split(separator: ".").last.map(String.init),
               genericSystemReaderAndNetworkLOLBins.contains(tail) {
                return true
            }
        }
        return false
    }

    public var isGenericReaderOrExfiltrationLOLBin: Bool {
        Self.isGenericReaderOrExfiltrationLOLBin(
            executablePath: executablePath,
            processName: processName,
            signingIdentifier: codeSignature.bundleID
        )
    }

    /// Returns `true` when `arguments` passes module-preload, inspector, or post-script interactive flags
    /// (`-r`, `--require`, `--import`, `--loader`, `-i`, `--inspect*`) that execute unpinned code alongside the entrypoint (`CWE-863`).
    static func hasInterpreterPreloadOrInteractiveFlags(_ arguments: [String]) -> Bool {
        guard arguments.count >= 2 else { return false }
        let execBase = ProcessInspector.fastLastPathComponent(arguments[0]).lowercased()
        let isPython = execBase.hasPrefix("python") || execBase.hasPrefix("pypy")
        let isPHP = execBase.hasPrefix("php")
        let preloadFlags: Set<String> = [
            "-r", "--require", "--import", "--loader", "--experimental-loader",
            "-i", "--inspect", "--inspect-brk", "--inspect-port"
        ]
        let preloadPrefixes = [
            "--require=", "--import=", "--loader=", "--experimental-loader=",
            "--inspect=", "--inspect-brk=", "--inspect-port="
        ]
        let twoTokenValueFlags: Set<String> = [
            "-C", "--conditions", "--input-type", "--config", "-W", "-X", "-I",
            "--env-file", "--env-file-if-exists", "--watch-path", "--title"
        ]
        var idx = 1
        while idx < arguments.count {
            let arg = arguments[idx]
            if arg == "--" || !arg.hasPrefix("-") {
                break
            }
            if isPHP && (arg == "-r" || arg.hasPrefix("-r")) {
                return true
            }
            if preloadFlags.contains(arg) || preloadPrefixes.contains(where: { arg.hasPrefix($0) }) {
                return true
            }
            if !isPHP && arg.hasPrefix("-r") && !arg.hasPrefix("--") && arg.count > 2 {
                return true
            }
            if isPython && !arg.hasPrefix("--") && arg.count > 2 && arg.dropFirst().allSatisfy(\.isLetter) && arg.dropFirst().contains("i") {
                return true
            }
            if twoTokenValueFlags.contains(arg) {
                idx += 2
                continue
            }
            idx += 1
        }
        return false
    }

    /// Resolves and hashes the concrete on-disk script file (or isolated Python venv `-m <module>` `__main__.py`)
    /// executed by an interpreter process, returning `nil` for inline `-c`/`-e` code, stdin streams, preload flags,
    /// relative non-path tokens, or missing/non-regular files.
    func resolveVerifiableScriptFile(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> (canonicalPath: String, sha256: String)? {
        guard isScriptRunner,
              !hasInjectionOrDebugAbuse,
              !Self.hasInterpreterPreloadOrInteractiveFlags(arguments),
              let rawEntry = ProcessInspector.extractInterpreterEntrypoint(from: arguments),
              !rawEntry.isEmpty else {
            return nil
        }

        if rawEntry.hasPrefix("module:") {
            let modName = String(rawEntry.dropFirst("module:".count))
            guard !modName.isEmpty,
                  !modName.contains("/"),
                  !modName.contains(".."),
                  modName.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "_") }),
                  executablePath.hasPrefix("/"),
                  let execRealPtr = Darwin.realpath(executablePath, nil) else {
                return nil
            }
            defer { free(execRealPtr) }
            let canonExec = String(cString: execRealPtr)
            // Resolve `<prefix>/bin/python*` -> `<prefix>/lib/python*/site-packages/<module>/__main__.py`
            let binDir = (canonExec as NSString).deletingLastPathComponent
            guard (binDir as NSString).lastPathComponent == "bin" else { return nil }
            let prefixDir = (binDir as NSString).deletingLastPathComponent
            let libDir = (prefixDir as NSString).appendingPathComponent("lib")
            guard let libEntries = try? FileManager.default.contentsOfDirectory(atPath: libDir) else { return nil }
            let relModPath = modName.replacingOccurrences(of: ".", with: "/")
            for entry in libEntries.sorted() where entry.hasPrefix("python") {
                let sitePackages = ((libDir as NSString).appendingPathComponent(entry) as NSString)
                    .appendingPathComponent("site-packages")
                for candidateRel in ["\(relModPath)/__main__.py", "\(relModPath).py"] {
                    let candidate = (sitePackages as NSString).appendingPathComponent(candidateRel)
                    if let modRealPtr = Darwin.realpath(candidate, nil) {
                        defer { free(modRealPtr) }
                        let canonMod = PolicyEngine.normalizePath(String(cString: modRealPtr), homeDirectory: homeDirectory)
                        if let digest = CodeSignatureInspector.shared.cachedSHA256Hex(forRegularFileAt: canonMod) {
                            return (canonMod, digest)
                        }
                    }
                }
            }
            return nil
        }

        guard rawEntry.hasPrefix("/") || rawEntry.hasPrefix("~/") else {
            return nil
        }
        let entryBase = ProcessInspector.fastLastPathComponent(rawEntry).lowercased()
        let dynamicPackageRunners: Set<String> = ["npx", "npx-cli.js", "pnpx", "bunx", "uvx"]
        if dynamicPackageRunners.contains(entryBase) {
            return nil
        }
        let expanded = rawEntry.hasPrefix("~/")
            ? homeDirectory + String(rawEntry.dropFirst(1))
            : rawEntry
        guard let realPtr = Darwin.realpath(expanded, nil) else {
            return nil
        }
        defer { free(realPtr) }
        let canonScript = PolicyEngine.normalizePath(String(cString: realPtr), homeDirectory: homeDirectory)
        guard let digest = CodeSignatureInspector.shared.cachedSHA256Hex(forRegularFileAt: canonScript) else {
            return nil
        }
        return (canonScript, digest)
    }

    var canPinScriptForPermanentApproval: Bool {
        isScriptRunner && approvalHash != nil && resolveVerifiableScriptFile() != nil
    }

    /// Formats a script or preload target path for UI headers (`CWE-451`), preserving world/temp directory prefixes
    /// (`/tmp/...`, `/var/tmp/...`, `/Users/Shared/...`) so `/tmp/brew.py` cannot masquerade as `brew.py`.
    static func formatScriptDisplayLabel(_ rawPath: String) -> String {
        let cleaned = L10n.sanitizeDisplayText(rawPath).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return "" }
        if cleaned.hasPrefix("/private/tmp/") {
            return "/tmp/" + String(cleaned.dropFirst("/private/tmp/".count))
        }
        if cleaned.hasPrefix("/tmp/") {
            return cleaned
        }
        if cleaned.hasPrefix("/private/var/tmp/") {
            return "/var/tmp/" + String(cleaned.dropFirst("/private/var/tmp/".count))
        }
        if cleaned.hasPrefix("/var/tmp/") || cleaned.hasPrefix("/Users/Shared/") {
            return cleaned
        }
        return L10n.sanitizeDisplayText(ProcessInspector.fastLastPathComponent(cleaned))
    }

    /// Extracts module preload operands (`-r`, `--require`, `--import`, `--loader`, `--experimental-loader`)
    /// so `effectiveDisplayName` never hides preloaded code behind a benign entrypoint filename (`CWE-451`).
    static func extractPreloadDisplayLabels(from arguments: [String]) -> [String] {
        guard arguments.count >= 2 else { return [] }
        let execBase = ProcessInspector.fastLastPathComponent(arguments[0]).lowercased()
        let spacePreloadFlags: Set<String> = [
            "-r", "--require", "--import", "--loader", "--experimental-loader"
        ]
        let eqPreloadPrefixes = [
            "--require=", "--import=", "--loader=", "--experimental-loader="
        ]
        let otherValueFlags: Set<String> = [
            "-C", "--conditions", "--input-type", "--config", "-W", "-X", "-I",
            "--env-file", "--env-file-if-exists"
        ]

        var labels: [String] = []
        var idx = 1
        while idx < arguments.count {
            let arg = arguments[idx]
            if arg == "--" || !arg.hasPrefix("-") {
                break
            }
            if execBase == "php" && (arg == "-r" || arg.hasPrefix("-r")) {
                break
            }
            if spacePreloadFlags.contains(arg) {
                if idx + 1 < arguments.count {
                    let target = formatScriptDisplayLabel(arguments[idx + 1])
                    if !target.isEmpty && !labels.contains(target) {
                        labels.append(target)
                    }
                }
                idx += 2
                continue
            }
            if let prefix = eqPreloadPrefixes.first(where: { arg.hasPrefix($0) }) {
                let raw = String(arg.dropFirst(prefix.count))
                let target = formatScriptDisplayLabel(raw)
                if !target.isEmpty && !labels.contains(target) {
                    labels.append(target)
                }
                idx += 1
                continue
            }
            if arg.hasPrefix("-r"), arg.count > 2, !arg.hasPrefix("--") {
                // Glued `-r/tmp/evil.rb` (Ruby/Node short option)
                let raw = String(arg.dropFirst(2))
                let target = formatScriptDisplayLabel(raw)
                if !target.isEmpty && !labels.contains(target) {
                    labels.append(target)
                }
                idx += 1
                continue
            }
            if otherValueFlags.contains(arg) {
                idx += 2
                continue
            }
            idx += 1
        }
        return labels
    }

    /// Displays `Python (s3cmd)`, `python3 (/tmp/steal.py)`, `python3 (azure.cli)`, or `node (app.js + preload: /tmp/hook.js)`
    /// while sanitizing Unicode Bidi spoofing characters and never treating flag arguments (`-W ignore`) as script names (`CWE-451`).
    public var effectiveDisplayName: String {
        let cleanProc = L10n.sanitizeDisplayText(processName)
        guard isScriptRunner, arguments.count >= 2 else {
            return cleanProc
        }
        let preloads = Self.extractPreloadDisplayLabels(from: arguments)
        let preloadSummary = preloads.joined(separator: ", ")

        if let entry = ProcessInspector.extractInterpreterEntrypoint(from: arguments) {
            let label: String
            if entry.hasPrefix("module:") {
                label = L10n.sanitizeDisplayText(String(entry.dropFirst("module:".count)))
            } else if entry.hasPrefix("pkg:") {
                label = L10n.sanitizeDisplayText(String(entry.dropFirst("pkg:".count)))
            } else {
                label = Self.formatScriptDisplayLabel(entry)
            }
            if !label.isEmpty && label.lowercased() != cleanProc.lowercased() {
                if !preloadSummary.isEmpty {
                    return "\(cleanProc) (\(label) + preload: \(preloadSummary))"
                }
                return "\(cleanProc) (\(label))"
            }
        }

        if !preloadSummary.isEmpty {
            return "\(cleanProc) (preload: \(preloadSummary))"
        }
        return cleanProc
    }

    private func buildAncestrySegments(includePIDs: Bool) -> [String] {
        let leafName = effectiveDisplayName
        let leafSegment = includePIDs && pid > 0 ? "\(leafName) (PID \(pid))" : leafName
        let filteredAncestors = ancestry.filter { !$0.name.isEmpty && $0.name != "launchd" }
        guard !filteredAncestors.isEmpty else {
            return [leafSegment]
        }
        var segments: [String] = filteredAncestors.map { anc in
            let safeName = L10n.sanitizeDisplayText(anc.name)
            return includePIDs && anc.pid > 0 ? "\(safeName) (PID \(anc.pid))" : safeName
        }
        let lastRawName = L10n.sanitizeDisplayText(filteredAncestors.last?.name ?? "")
        let cleanProc = L10n.sanitizeDisplayText(processName)
        if lastRawName == cleanProc && (!includePIDs || filteredAncestors.last?.pid == pid) {
            segments[segments.count - 1] = leafSegment
        } else {
            segments.append(leafSegment)
        }
        return segments
    }

    /// Compact 3-hop formatted chain like `Terminal › zsh › python3` for table cells and alert card headers.
    public var displayChain: String {
        var combined = buildAncestrySegments(includePIDs: false)
        if combined.count > 3 {
            combined = Array(combined.suffix(3))
        }
        return combined.joined(separator: " › ")
    }

    /// Full untruncated process ancestry chain across all captured hops for Forensic Reports.
    public var fullDisplayChain: String {
        buildAncestrySegments(includePIDs: false).joined(separator: " › ")
    }

    /// Full untruncated process ancestry chain with per-hop PIDs for the Forensic Inspector.
    public var fullDisplayChainWithPIDs: String {
        buildAncestrySegments(includePIDs: true).joined(separator: " › ")
    }

    public var commandLineDisplay: String {
        if arguments.isEmpty {
            return L10n.sanitizeDisplayText(executablePath)
        }
        return L10n.sanitizeDisplayText(arguments.joined(separator: " "))
    }

    public var hasInjectionOrDebugAbuse: Bool {
        !suspiciousFlags.isEmpty
    }
}
