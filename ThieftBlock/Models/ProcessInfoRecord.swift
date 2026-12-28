import Foundation

public struct AncestorProcess: Codable, Equatable, Sendable, Identifiable {
    public var pid: Int32
    public var name: String
    public var executablePath: String
    public var scriptPath: String?
    public var startTimeMicroseconds: UInt64?
    public var isInteractiveShell: Bool?

    public var id: String { "\(pid):\(name)" }

    public init(pid: Int32, name: String, executablePath: String, scriptPath: String? = nil,
                startTimeMicroseconds: UInt64? = nil, isInteractiveShell: Bool? = nil) {
        self.pid = pid
        self.name = name
        self.executablePath = executablePath
        self.scriptPath = scriptPath
        self.startTimeMicroseconds = startTimeMicroseconds
        self.isInteractiveShell = isInteractiveShell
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

    var hasBoundApprovalIdentity: Bool {
        if codeSignature.isApplePlatformBinary && codeSignature.isValid && !codeSignature.isAdHoc { return true }
        guard codeSignature.hasVerifiedDeveloperTeam else { return false }
        return !PolicyEngine.isTrustedCLIInstallLocation(executablePath, processName: processName)
            || PolicyEngine.matchesVerifiedCLIVendorTeam(processName: processName, teamID: codeSignature.teamID)
            || PolicyEngine.isRootProtectedExecutablePath(executablePath)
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
        startTimeMicroseconds: UInt64? = nil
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
    }

    private static let scriptRunnerNames: Set<String> = [
        "python", "python3", "python3.11", "python3.12", "python3.13", "python3.14",
        "node", "nodejs", "bun", "deno", "ruby", "perl", "php", "sh", "bash", "zsh", "dash",
        "ksh", "fish", "csh", "tcsh", "pwsh", "osascript", "awk", "gawk", "nawk", "lua", "tclsh", "pypy"
    ]

    static func isScriptRunner(executablePath: String, processName: String) -> Bool {
        func recognized(_ name: String) -> Bool {
            let lower = name.lowercased()
            if scriptRunnerNames.contains(lower) { return true }
            // Versioned runtimes such as python3.15, python3.13t and perl5.34.
            let base = lower.prefix { !$0.isNumber }
            guard base.count < lower.count, scriptRunnerNames.contains(String(base)) else { return false }
            let suffix = lower.dropFirst(base.count)
            let version = base == "python" && suffix.last == "t" ? suffix.dropLast() : suffix
            return version.allSatisfy { $0.isNumber || $0 == "." }
        }
        return recognized(ProcessInspector.fastLastPathComponent(executablePath)) || recognized(processName)
    }

    var isScriptRunner: Bool {
        Self.isScriptRunner(executablePath: executablePath, processName: processName)
    }

    /// Displays `Python (s3cmd)` or `bash (steal.sh)` when an interpreter is executing a script file in `argv`.
    public var effectiveDisplayName: String {
        if Self.scriptRunnerNames.contains(processName.lowercased()), arguments.count >= 2 {
            for arg in arguments.dropFirst() where !arg.hasPrefix("-") && !arg.isEmpty {
                let scriptBase = ProcessInspector.fastLastPathComponent(arg)
                if !scriptBase.isEmpty && scriptBase.lowercased() != processName.lowercased() && !arg.contains(" ") {
                    return "\(processName) (\(scriptBase))"
                }
                break
            }
        }
        return processName
    }

    /// Formatted chain like `Terminal › zsh › python3` as shown in antitheft.pro.
    public var displayChain: String {
        let leaf = effectiveDisplayName
        let chainNames = ancestry.map(\.name).filter { !$0.isEmpty && $0 != "launchd" }
        if chainNames.isEmpty {
            return leaf
        }
        var combined = chainNames
        if combined.last != processName {
            combined.append(leaf)
        } else {
            combined[combined.count - 1] = leaf
        }
        if combined.count > 3 {
            combined = Array(combined.suffix(3))
        }
        return combined.joined(separator: " › ")
    }

    public var commandLineDisplay: String {
        if arguments.isEmpty {
            return executablePath
        }
        return arguments.joined(separator: " ")
    }

    public var hasInjectionOrDebugAbuse: Bool {
        !suspiciousFlags.isEmpty
    }
}
