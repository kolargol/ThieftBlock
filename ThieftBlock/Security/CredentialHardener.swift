import CryptoKit
import Darwin
import Foundation
import OSLog

public final class CredentialHardener: @unchecked Sendable {
    private let signatureInspector: CodeSignatureInspector

    public init(signatureInspector: CodeSignatureInspector = .shared) {
        self.signatureInspector = signatureInspector
    }

    // MARK: - 1. Protected Application Verification

    public func verifyProtectedAppIdentities(
        vaults: [ProtectedVault],
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> [AppIdentityReport] {
        let fm = FileManager.default
        let appVaults = vaults.filter { !$0.appBundlePaths.isEmpty }

        return appVaults.flatMap { vault -> [AppIdentityReport] in
            let resolvedBundles = vault.appBundlePaths.map { p in
                p.hasPrefix("~/") ? homeDirectory + String(p.dropFirst(1)) : p
            }
            // Deduplicate symlink/Cryptex-aliased paths pointing to the exact same physical bundle inode
            // (e.g. `/Applications/Safari.app` -> Cryptex `Safari.app`), while preserving distinct copies
            // installed at separate locations (e.g. `/Applications/Foo.app` and `~/Applications/Foo.app`).
            var seenBundleInodes = Set<String>()
            let installed = resolvedBundles.filter { candidatePath in
                guard fm.fileExists(atPath: candidatePath) else { return false }
                var st = stat()
                if stat(candidatePath, &st) == 0 {
                    return seenBundleInodes.insert("\(st.st_dev):\(st.st_ino)").inserted
                }
                return true
            }
            guard !installed.isEmpty else {
                return [AppIdentityReport(
                    id: vault.id,
                    vaultName: vault.name,
                    vendor: vault.vendor,
                    iconSymbol: vault.iconSymbol,
                    appPath: resolvedBundles.first ?? "/Applications/\(vault.name).app",
                    health: .notInstalled,
                    signature: CodeSignatureSummary(),
                    expectedTeamIDs: vault.ownerMatcher.allowedTeamIDs
                )]
            }
            return installed.enumerated().map { index, path in
                var report = verifyApp(at: path, vault: vault)
                if index > 0 { report.id += ":" + path }
                return report
            }
        }
    }

    private func verifyApp(at foundPath: String, vault: ProtectedVault) -> AppIdentityReport {
        autoreleasepool {
            let sig = signatureInspector.inspect(executableOrBundlePath: foundPath, computeHash: true)
            if vault.category == .custom, !vault.ownerMatcher.pinnedExecutables.isEmpty {
                let mainExec = CodeSignatureInspector.resolveMainExecutable(for: foundPath)
                let normMain = PolicyEngine.normalizePath(mainExec, homeDirectory: "/")
                let canonMain: String? = {
                    guard normMain.hasPrefix("/"), let ptr = Darwin.realpath(normMain, nil) else { return nil }
                    defer { free(ptr) }
                    return PolicyEngine.normalizePath(String(cString: ptr), homeDirectory: "/")
                }()
                if let expectedHash = vault.ownerMatcher.pinnedExecutables[normMain]
                    ?? canonMain.flatMap({ vault.ownerMatcher.pinnedExecutables[$0] }) {
                    let execSig = (sig.cdHash != nil) ? sig : signatureInspector.inspect(executableOrBundlePath: mainExec, computeHash: true)
                    let matchesPin = (execSig.cdHash == expectedHash)
                    return AppIdentityReport(
                        id: vault.id,
                        vaultName: vault.name,
                        vendor: vault.vendor,
                        iconSymbol: vault.iconSymbol,
                        appPath: foundPath,
                        health: matchesPin ? .verified : .tamperedOrHijacked,
                        signature: execSig,
                        expectedTeamIDs: vault.ownerMatcher.allowedTeamIDs,
                        issues: matchesPin ? [] : ["Pinned custom owner binary hash changed on disk."]
                    )
                }
            }

            var issues: [String] = []

            if !sig.isSigned {
                issues.append("Application bundle has no code signature.")
            } else if !sig.isValid {
                issues.append("Cryptographic code signature check failed (binary or framework modified).")
            }
            if sig.isAdHoc {
                issues.append("Signed with ad-hoc local identity instead of vendor certificate.")
            }
            if vault.ownerMatcher.allowedBundleIDPrefixes.contains(where: { $0.hasPrefix("com.apple.") }),
               vault.ownerMatcher.allowedTeamIDs.isEmpty,
               !sig.isApplePlatformBinary {
                issues.append("Expected an Apple-signed platform application.")
            }
            let prefixes = vault.ownerMatcher.allowedBundleIDPrefixes
            if !prefixes.isEmpty && !(sig.bundleID.map(vault.ownerMatcher.matchesBundleID) ?? false) {
                issues.append("Unexpected signing identifier: \(sig.bundleID ?? "missing").")
            }
            if !vault.ownerMatcher.allowedTeamIDs.isEmpty && !sig.isApplePlatformBinary {
                if let actualTeam = sig.teamID {
                    if !vault.ownerMatcher.allowedTeamIDs.contains(actualTeam) {
                        issues.append("Team ID mismatch: found \(actualTeam), expected \(vault.ownerMatcher.allowedTeamIDs.sorted().joined(separator: "/")).")
                    }
                } else {
                    issues.append("Missing Apple Developer Team ID on third-party vault application.")
                }
            }

            let health: IdentityHealth = issues.isEmpty ? .verified : .tamperedOrHijacked
            return AppIdentityReport(
                id: vault.id,
                vaultName: vault.name,
                vendor: vault.vendor,
                iconSymbol: vault.iconSymbol,
                appPath: foundPath,
                health: health,
                signature: sig,
                expectedTeamIDs: vault.ownerMatcher.allowedTeamIDs,
                issues: issues
            )
        }
    }

    // MARK: - 2. Credential Permissions & BSD Immutable Flag Hardening

    private static let logger = Logger(subsystem: "pro.thieftblock.macos", category: "credential-permissions")

    private static let maxInspectedConfigBytes: Int = 1_048_576
    private static let maxPersistenceFileBytes: Int = 8 * 1024 * 1024

    // macOS exposes these system directories through symlinks. Never resolve arbitrary user links.
    private static func physicalPath(_ path: String) -> String {
        if path == "/var" || path == "/tmp" || path == "/etc" {
            return "/private" + path
        }
        if path.hasPrefix("/var/") || path.hasPrefix("/tmp/") || path.hasPrefix("/etc/") {
            return "/private" + path
        }
        return path
    }

    private static func readBoundedUTF8(fromFD fd: Int32, maxBytes: Int) throws -> String {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = buffer.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return 0 }
                return Darwin.read(fd, base, rawBuf.count)
            }
            if n > 0 {
                if data.count + n > maxBytes {
                    throw CocoaError(.fileReadTooLarge)
                }
                data.append(buffer, count: n)
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
        }
        return String(decoding: data, as: UTF8.self)
    }

    private func customTargets(vaults: [ProtectedVault], homeDirectory: String, excluding: Set<String>, recursive: Bool)
        -> [(id: String, label: String, path: String, isDirectory: Bool)] {
        var seen: Set<String> = []
        var targets: [(String, String, String, Bool)] = []
        for vault in vaults where vault.category == .custom {
            for raw in vault.resolvedPaths(homeDirectory: homeDirectory) {
                guard raw.hasPrefix("/") else {
                    Self.logger.error("Custom credential path must be absolute: \(raw, privacy: .private)")
                    continue
                }
                let root = URL(fileURLWithPath: raw)
                let fd = open(Self.physicalPath(root.path), O_EVTONLY | O_NOFOLLOW_ANY | O_NONBLOCK)
                guard fd >= 0 else {
                    Self.logger.error("Cannot open custom credential: \(raw, privacy: .private), errno \(errno)")
                    continue
                }
                close(fd)
                func visit(_ url: URL) -> Bool {
                    let path = url.path
                    let physical = Self.physicalPath(path)
                    guard seen.insert(physical).inserted else { return false }
                    var st = stat()
                    guard lstat(path, &st) == 0 else {
                        Self.logger.error("Cannot inspect custom credential: \(path, privacy: .private), errno \(errno)")
                        return false
                    }
                    let directory = (st.st_mode & S_IFMT) == S_IFDIR
                    guard directory || (st.st_mode & S_IFMT) == S_IFREG else { return false }
                    guard !excluding.contains(physical) else { return directory }
                    let label = url == root ? vault.name : "\(vault.name) · \(url.lastPathComponent)"
                    targets.append(("custom:" + path, label, path, directory))
                    return directory
                }
                guard visit(root), recursive else { continue }
                guard let entries = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [],
                    errorHandler: { url, error in
                        Self.logger.error("Cannot scan \(url.path, privacy: .private): \(error.localizedDescription, privacy: .private)")
                        return true
                    }) else {
                    Self.logger.error("Cannot enumerate custom vault: \(raw, privacy: .private)")
                    continue
                }
                for case let url as URL in entries {
                    if Task.isCancelled { return [] }
                    if targets.count >= 4_096 { break }
                    if entries.level > 8 {
                        entries.skipDescendants()
                        continue
                    }
                    if !visit(url) && url.hasDirectoryPath { entries.skipDescendants() }
                }
            }
        }
        return targets.sorted { $0.2 < $1.2 }
    }

    private typealias Target = (id: String, label: String, path: String, isDirectory: Bool)

    private func credentialTargets(homeDirectory: String) -> [Target] {
        var targets: [Target] = [
            ("ssh.dir", "SSH Directory (~/.ssh)", ".ssh", true),
            ("ssh.id_ed25519", "SSH Ed25519 Private Key", ".ssh/id_ed25519", false),
            ("ssh.id_rsa", "SSH RSA Private Key", ".ssh/id_rsa", false),
            ("ssh.authorized_keys", "SSH Authorized Keys (~/.ssh/authorized_keys)", ".ssh/authorized_keys", false),
            ("ssh.config", "SSH Client Config", ".ssh/config", false),
            ("aws.dir", "AWS Directory (~/.aws)", ".aws", true),
            ("aws.credentials", "AWS Credentials File", ".aws/credentials", false),
            ("s3cfg", "S3cmd Credentials (~/.s3cfg)", ".s3cfg", false),
            ("azure.dir", "Azure CLI Directory (~/.azure)", ".azure", true),
            ("gnupg.dir", "GnuPG Keyring (~/.gnupg)", ".gnupg", true),
            ("kube.dir", "Kubernetes (~/.kube)", ".kube", true),
            ("kube.config", "Kubernetes Config (~/.kube/config)", ".kube/config", false),
            ("gcloud.dir", "Google Cloud (~/.config/gcloud)", ".config/gcloud", true),
            ("gcloud.adc", "Google Cloud · application_default_credentials.json", ".config/gcloud/application_default_credentials.json", false),
            ("gcloud.credentials", "Google Cloud · credentials.db", ".config/gcloud/credentials.db", false),
            ("gcloud.tokens", "Google Cloud · access_tokens.db", ".config/gcloud/access_tokens.db", false),
            ("terraform", "Terraform · credentials.tfrc.json", ".terraform.d/credentials.tfrc.json", false),
            ("pypirc", "PyPI (~/.pypirc)", ".pypirc", false),
            ("docker", "Docker (~/.docker/config.json)", ".docker/config.json", false),
            ("gh", "GitHub CLI (~/.config/gh/hosts.yml)", ".config/gh/hosts.yml", false),
            ("cargo", "Cargo (~/.cargo/credentials.toml)", ".cargo/credentials.toml", false),
            ("cargo.legacy", "Cargo (~/.cargo/credentials)", ".cargo/credentials", false),
            ("gem", "RubyGems (~/.gem/credentials)", ".gem/credentials", false),
            ("composer", "Composer (~/.composer/auth.json)", ".composer/auth.json", false),
            ("zsh.history", "~/.zsh_history", ".zsh_history", false),
            ("zsh.sessions", "~/.zsh_sessions", ".zsh_sessions", true),
            ("bash.history", "~/.bash_history", ".bash_history", false),
            ("bash.sessions", "~/.bash_sessions", ".bash_sessions", true),
            ("fish.history", "~/.local/share/fish/fish_history", ".local/share/fish/fish_history", false),
            ("psql.history", "~/.psql_history", ".psql_history", false),
            ("mysql.history", "~/.mysql_history", ".mysql_history", false),
            ("node.history", "~/.node_repl_history", ".node_repl_history", false),
            ("npmrc", "npm Registry Tokens (~/.npmrc)", ".npmrc", false),
            ("netrc", "Netrc Credentials (~/.netrc)", ".netrc", false),
            ("gitcred", "Git Plaintext Credentials (~/.git-credentials)", ".git-credentials", false),
            ("gitconfig", "Global Git Config (~/.gitconfig)", ".gitconfig", false),
            ("pgpass", "PostgreSQL Passwords (~/.pgpass)", ".pgpass", false),
            ("mycnf", "MySQL Client Config (~/.my.cnf)", ".my.cnf", false),
            ("claude.credentials", "Claude Code (~/.claude/.credentials.json)", ".claude/.credentials.json", false),
            ("codex.auth", "OpenAI Codex (~/.codex/auth.json)", ".codex/auth.json", false),
            ("huggingface.token", "HuggingFace (~/.cache/huggingface/token)", ".cache/huggingface/token", false),
            ("op.dir", "1Password CLI (~/.config/op)", ".config/op", true),
            ("fly.config", "Fly.io (~/.fly/config.yml)", ".fly/config.yml", false),
            ("pulumi.credentials", "Pulumi (~/.pulumi/credentials.json)", ".pulumi/credentials.json", false),
            ("stripe.dir", "Stripe CLI (~/.config/stripe)", ".config/stripe", true),
            ("supabase.dir", "Supabase CLI (~/.config/supabase)", ".config/supabase", true),
            ("vercel.auth", "Vercel CLI (com.vercel.cli/auth.json)", "Library/Application Support/com.vercel.cli/auth.json", false),
            ("wrangler.config", "Cloudflare Wrangler (.wrangler/config/default.toml)", "Library/Preferences/.wrangler/config/default.toml", false)
        ]

        var known = Set(targets.map(\.path))
        for dir in [
            ".ssh", ".aws", ".aws/sso/cache", ".aws/cli/cache", ".azure",
            ".gnupg", ".gnupg/private-keys-v1.d", ".kube",
            ".config/op", ".config/stripe", ".config/supabase"
        ] {
            let root = (homeDirectory as NSString).appendingPathComponent(dir)
            let fd = open(Self.physicalPath(root), O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY)
            guard fd >= 0 else {
                if errno != ENOENT { Self.logger.error("Cannot scan \(root, privacy: .private), errno \(errno)") }
                continue
            }
            defer { close(fd) }
            do {
                for child in try FileManager.default.contentsOfDirectory(atPath: root).sorted() {
                    guard !child.hasSuffix(".pub"), child != "known_hosts" else { continue }
                    let path = dir + "/" + child
                    var info = stat()
                    guard !known.contains(path), fstatat(fd, child, &info, AT_SYMLINK_NOFOLLOW) == 0 else { continue }
                    let type = info.st_mode & S_IFMT
                    guard type == S_IFDIR || type == S_IFREG else { continue }
                    known.insert(path)
                    targets.append(("credential:" + path, "~/" + path, path, type == S_IFDIR))
                }
            } catch {
                Self.logger.error("Cannot enumerate \(root, privacy: .private): \(error.localizedDescription, privacy: .private)")
            }
        }
        return targets.map {
            ($0.id, $0.label, (homeDirectory as NSString).appendingPathComponent($0.path), $0.isDirectory)
        }
    }

    public func auditShellCredentials(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        vaults: [ProtectedVault] = [],
        includeCustomDescendants: Bool = false
    ) -> [CredentialAuditItem] {
        let builtIns = credentialTargets(homeDirectory: homeDirectory)
        let builtInPaths = Set(builtIns.map { Self.physicalPath($0.path) })
        let custom = customTargets(vaults: vaults, homeDirectory: homeDirectory, excluding: builtInPaths,
                                   recursive: includeCustomDescendants)
        return (builtIns + custom).map { target in
            let fullPath = target.path
            var st = stat()
            let inspectContent = target.id == "ssh.config" || target.id == "ssh.authorized_keys" || target.id == "gitconfig"
            let fd = open(Self.physicalPath(fullPath), (inspectContent ? O_RDONLY : O_EVTONLY) | O_NOFOLLOW_ANY | O_NONBLOCK)
            defer { if fd >= 0 { close(fd) } }
            guard fd >= 0, fstat(fd, &st) == 0 else {
                let missing = errno == ENOENT
                return CredentialAuditItem(
                    id: target.id,
                    label: target.label,
                    path: fullPath,
                    exists: !missing,
                    posixPermissionsOctal: "—",
                    isImmutableLocked: false,
                    isSecure: missing,
                    recommendation: missing ? "Not present on disk" : "Cannot verify permissions or safely follow this path."
                )
            }

            let perms = Int(st.st_mode & 0o777)
            let octal = String(format: "0%03o", perms)
            let groupOrOtherAccessible = (perms & 0o077) != 0
            let isImmutable = (st.st_flags & UInt32(UF_IMMUTABLE)) != 0
            let expectedOctal = String(format: "0%03o", Self.ownerMode(for: st.st_mode))

            var securityWarnings: [String] = []
            if st.st_uid != getuid() { securityWarnings.append("Not owned by the current user") }
            let expectedType = target.isDirectory ? S_IFDIR : S_IFREG
            if (st.st_mode & S_IFMT) != expectedType { securityWarnings.append("Unexpected file type") }
            // `.gitconfig` is normally 0644 when it contains only user.name/email, so only enforce 0600 on actual secret files
            if groupOrOtherAccessible && target.id != "gitconfig" {
                securityWarnings.append("Group/world readable (\(octal)) — harden to \(expectedOctal)")
            }
            if !target.isDirectory && st.st_nlink > 1 {
                securityWarnings.append("Suspicious hardlink count (\(st.st_nlink)) — possible hardlink alias bypass")
            }
            var content: String?
            if inspectContent && st.st_mode & S_IFMT == S_IFREG {
                if st.st_size < 0 || st.st_size > Int64(Self.maxInspectedConfigBytes) {
                    securityWarnings.append("Configuration file exceeds 1 MiB safety inspection limit")
                } else {
                    do {
                        content = try Self.readBoundedUTF8(fromFD: fd, maxBytes: Self.maxInspectedConfigBytes)
                    } catch {
                        securityWarnings.append("Cannot read configuration")
                        Self.logger.error("Cannot read \(fullPath, privacy: .private): \(error.localizedDescription, privacy: .private)")
                    }
                }
            }
            if target.id == "ssh.config", let sshCfg = content {
                for rawLine in sshCfg.components(separatedBy: .newlines) {
                    let line = rawLine.trimmingCharacters(in: .whitespaces)
                    if line.isEmpty || line.hasPrefix("#") { continue }
                    let lower = line.lowercased()
                    if lower.hasPrefix("proxycommand ") || lower.hasPrefix("localcommand ") {
                        securityWarnings.append("SSH config defines ProxyCommand/LocalCommand execution hook")
                        break
                    }
                    if lower == "forwardagent yes" {
                        securityWarnings.append("SSH config enables ForwardAgent yes (risk of remote agent socket hijacking)")
                        break
                    }
                }
            }
            if target.id == "ssh.authorized_keys", let authKeys = content {
                for rawLine in authKeys.components(separatedBy: .newlines) {
                    let line = rawLine.trimmingCharacters(in: .whitespaces)
                    if line.isEmpty || line.hasPrefix("#") { continue }
                    let lower = line.lowercased()
                    if lower.contains("command=") || lower.contains("environment=") {
                        securityWarnings.append("authorized_keys contains forced command=/environment= execution option")
                        break
                    }
                }
            }
            if target.id == "gitconfig", let gitCfg = content {
                let lowerCfg = gitCfg.lowercased()
                let suspiciousStaging = ["/tmp/", "/private/tmp/", "/var/tmp/", "/downloads/", "!sh", "!bash", "!curl", "!python"]
                if (lowerCfg.contains("helper") || lowerCfg.contains("hookspath") || lowerCfg.contains("fsmonitor"))
                    && suspiciousStaging.contains(where: { lowerCfg.contains($0) }) {
                    securityWarnings.append("Git config defines suspicious credential.helper / hooksPath / fsmonitor execution hook")
                }
            }

            var item = CredentialAuditItem(
                id: target.id,
                label: target.label,
                path: fullPath,
                exists: true,
                posixPermissionsOctal: octal,
                isImmutableLocked: isImmutable,
                isSecure: securityWarnings.isEmpty,
                recommendation: securityWarnings.isEmpty
                    ? "Locked to owner only (\(octal))"
                    : securityWarnings.joined(separator: " · ")
            )
            if groupOrOtherAccessible, target.id != "gitconfig", !isImmutable,
               st.st_uid == getuid(), st.st_mode & S_IFMT == expectedType,
               target.isDirectory || st.st_nlink == 1 {
                item.permissionRepair = .init(device: st.st_dev, inode: st.st_ino, isDirectory: target.isDirectory,
                                              mode: Self.ownerMode(for: st.st_mode))
            }
            return item
        }
    }

    /// Enforces strict `0700` on secret directories and owner-only permissions (`0600`, preserving owner `0100` execute bit if set)
    /// on secret files inside `homeDirectory`, using `O_NOFOLLOW_ANY` + `fchmod` to avoid following symlinks.
    @discardableResult
    public func hardenPermissions(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> Int {
        hardenBuiltIns(homeDirectory: homeDirectory).hardened
    }

    func hardenBuiltIns(homeDirectory: String) -> (hardened: Int, failed: Int) {
        var hardenedCount = 0
        var failed = 0
        for target in credentialTargets(homeDirectory: homeDirectory) where target.id != "gitconfig" {
            var st = stat()
            if lstat(target.path, &st) != 0 && errno == ENOENT { continue }
            if Self.applyNoFollowMode(atPath: target.path, expectDirectory: target.isDirectory) {
                hardenedCount += 1
            } else {
                failed += 1
                Self.logger.error("Cannot harden \(target.path, privacy: .private)")
            }
        }
        return (hardenedCount, failed)
    }

    func hardenCustomCredentials(_ items: [CredentialAuditItem]) -> (hardened: Int, failed: Int) {
        var hardened = 0
        var failed = 0
        for item in items where item.isCustom && item.exists && !item.isSecure {
            if Self.applyNoFollowMode(atPath: item.path, expectDirectory: nil) {
                hardened += 1
            } else {
                failed += 1
            }
        }
        return (hardened, failed)
    }

    func hardenCredential(_ item: CredentialAuditItem) -> Bool {
        guard let repair = item.permissionRepair,
              Self.applyNoFollowMode(atPath: item.path, expectDirectory: repair.isDirectory, repair: repair) else {
            Self.logger.error("Cannot harden selected credential: \(item.path, privacy: .private)")
            return false
        }
        return true
    }

    private static func ownerMode(for mode: mode_t) -> mode_t {
        mode & S_IFMT == S_IFDIR ? 0o700 : 0o600 | (mode & 0o100)
    }

    private static func applyNoFollowMode(atPath path: String, expectDirectory: Bool?,
                                          repair: CredentialAuditItem.PermissionRepair? = nil) -> Bool {
        let fd = open(physicalPath(path), O_RDONLY | O_NONBLOCK | O_NOFOLLOW_ANY)
        guard fd >= 0 else { return false }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0, st.st_uid == getuid() else { return false }
        // A file may have been replaced while the confirmation was open.
        if let repair {
            guard st.st_dev == repair.device, st.st_ino == repair.inode,
                  st.st_mode & 0o077 != 0, ownerMode(for: st.st_mode) == repair.mode else { return false }
        }
        let fmt = st.st_mode & S_IFMT
        if fmt == S_IFDIR {
            guard expectDirectory != false else { return false }
        } else {
            guard expectDirectory != true, fmt == S_IFREG, st.st_nlink == 1 else { return false }
        }
        return fchmod(fd, ownerMode(for: st.st_mode)) == 0
    }

    /// Toggles macOS BSD `UF_IMMUTABLE` flag (`chflags uchg` / `nouchg`) on a credential file without following symlinks.
    public func setImmutableLock(atPath path: String, locked: Bool) -> Bool {
        let fd = open(Self.physicalPath(path), O_RDONLY | O_NONBLOCK | O_NOFOLLOW_ANY)
        guard fd >= 0 else { return false }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              st.st_uid == getuid(),
              (st.st_mode & S_IFMT) == S_IFDIR || ((st.st_mode & S_IFMT) == S_IFREG && st.st_nlink == 1) else {
            return false
        }
        var newFlags = st.st_flags
        if locked {
            newFlags |= UInt32(UF_IMMUTABLE)
        } else {
            newFlags &= ~UInt32(UF_IMMUTABLE)
        }
        return fchflags(fd, newFlags) == 0
    }

    // MARK: - 3. Canary Honeypot Tripwire Deployment

    public static func canaryDirectoryPath(homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path) -> String {
        (homeDirectory as NSString).appendingPathComponent(".thieftblock-canary")
    }

    public static func canaryCredentialFilePath(homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path) -> String {
        (canaryDirectoryPath(homeDirectory: homeDirectory) as NSString).appendingPathComponent("aws_recovery_keys.ini")
    }

    static func isManagedCanary(homeDirectory: String) -> Bool {
        let dir = canaryDirectoryPath(homeDirectory: homeDirectory)
        let dirFD = open(physicalPath(dir), O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard dirFD >= 0 else { return false }
        defer { close(dirFD) }

        var dirInfo = stat()
        guard fstat(dirFD, &dirInfo) == 0,
              (dirInfo.st_mode & S_IFMT) == S_IFDIR,
              dirInfo.st_uid == getuid() else {
            return false
        }

        let fileFD = openat(dirFD, "aws_recovery_keys.ini", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fileFD >= 0 else { return false }
        defer { close(fileFD) }

        var info = stat()
        guard fstat(fileFD, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_uid == getuid(),
              info.st_size > 0,
              info.st_size < 1024,
              let text = try? readBoundedUTF8(fromFD: fileFD, maxBytes: 1024) else {
            return false
        }
        return text.range(of: #"\A# ThieftBlock Decoy Honeypot — DO NOT ACCESS\n# [^\n]+\n\[default\]\naws_access_key_id = AKIACANARY[A-F0-9]{16}\naws_secret_access_key = canary_trap_non_routable_[A-F0-9-]{36}\z"#, options: .regularExpression) != nil
    }

    @discardableResult
    public func deployCanaryTrap(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) throws -> ProtectedVault {
        let dir = Self.canaryDirectoryPath(homeDirectory: homeDirectory)
        let physDir = Self.physicalPath(dir)
        var preStat = stat()
        if lstat(physDir, &preStat) != 0 {
            guard errno == ENOENT else {
                throw CocoaError(.fileWriteNoPermission)
            }
            try FileManager.default.createDirectory(
                atPath: physDir,
                withIntermediateDirectories: false,
                attributes: [.posixPermissions: 0o700]
            )
        } else if (preStat.st_mode & S_IFMT) != S_IFDIR || preStat.st_uid != getuid() {
            throw CocoaError(.fileWriteNoPermission)
        }

        let dirFD = open(physDir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard dirFD >= 0 else {
            throw CocoaError(.fileWriteNoPermission)
        }
        defer { close(dirFD) }

        var info = stat()
        guard fstat(dirFD, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFDIR,
              info.st_uid == getuid() else {
            throw CocoaError(.fileWriteNoPermission)
        }
        if (info.st_mode & 0o077) != 0 {
            guard fchmod(dirFD, 0o700) == 0 else {
                throw CocoaError(.fileWriteNoPermission)
            }
        }

        var existingFileStat = stat()
        if fstatat(dirFD, "aws_recovery_keys.ini", &existingFileStat, AT_SYMLINK_NOFOLLOW) == 0 {
            guard Self.isManagedCanary(homeDirectory: homeDirectory) else {
                throw CocoaError(.fileWriteFileExists)
            }
            _ = Self.applyNoFollowMode(
                atPath: Self.canaryCredentialFilePath(homeDirectory: homeDirectory),
                expectDirectory: false
            )
            return Self.makeCanaryVault(homeDirectory: homeDirectory)
        } else if errno != ENOENT {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        // Prevent macOS Spotlight (`mdworker_shared`) from indexing the canary honeypot directory
        var markerStat = stat()
        if fstatat(dirFD, ".metadata_never_index", &markerStat, AT_SYMLINK_NOFOLLOW) == 0 {
            guard (markerStat.st_mode & S_IFMT) == S_IFREG, markerStat.st_uid == getuid() else {
                throw CocoaError(.fileWriteNoPermission)
            }
        } else if errno == ENOENT {
            let markerFD = openat(
                dirFD,
                ".metadata_never_index",
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                0o600
            )
            guard markerFD >= 0 else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            _ = fchmod(markerFD, 0o600)
            close(markerFD)
        } else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        let tokenSuffix = UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(16)
        let decoyPayload = """
        # ThieftBlock Decoy Honeypot — DO NOT ACCESS
        # Monitored decoy; detection and intervention depend on protection mode.
        [default]
        aws_access_key_id = AKIACANARY\(tokenSuffix)
        aws_secret_access_key = canary_trap_non_routable_\(UUID().uuidString)
        """
        let payloadBytes = Data(decoyPayload.utf8)
        let fileFD = openat(
            dirFD,
            "aws_recovery_keys.ini",
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            0o600
        )
        guard fileFD >= 0 else {
            if errno == EEXIST {
                throw CocoaError(.fileWriteFileExists)
            }
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        do {
            guard fchmod(fileFD, 0o600) == 0 else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            try payloadBytes.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var written = 0
                while written < rawBuf.count {
                    let n = Darwin.write(fileFD, base.advanced(by: written), rawBuf.count - written)
                    if n > 0 {
                        written += n
                    } else if n < 0 && errno == EINTR {
                        continue
                    } else {
                        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                    }
                }
            }
            close(fileFD)
        } catch {
            close(fileFD)
            _ = unlinkat(dirFD, "aws_recovery_keys.ini", 0)
            throw error
        }

        return Self.makeCanaryVault(homeDirectory: homeDirectory)
    }

    public func removeCanaryTrap(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) throws {
        let dir = Self.canaryDirectoryPath(homeDirectory: homeDirectory)
        let physDir = Self.physicalPath(dir)
        guard Self.isManagedCanary(homeDirectory: homeDirectory) else { throw CocoaError(.fileReadCorruptFile) }
        let dirFD = open(physDir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard dirFD >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        if unlinkat(dirFD, "aws_recovery_keys.ini", 0) != 0 {
            let code = Int(errno)
            close(dirFD)
            throw NSError(domain: NSPOSIXErrorDomain, code: code)
        }
        // Never recursively remove the directory or delete unrelated contents.
        var info = stat()
        if fstatat(dirFD, ".metadata_never_index", &info, AT_SYMLINK_NOFOLLOW) == 0,
           (info.st_mode & S_IFMT) == S_IFREG,
           info.st_uid == getuid(),
           info.st_size == 0,
           unlinkat(dirFD, ".metadata_never_index", 0) != 0 {
            let code = Int(errno)
            close(dirFD)
            throw NSError(domain: NSPOSIXErrorDomain, code: code)
        }
        close(dirFD)
        if rmdir(physDir) != 0 && errno != ENOTEMPTY {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
    }

    public static func makeCanaryVault(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> ProtectedVault {
        ProtectedVault(
            id: "canary.honeypot",
            name: "Canary Honeypot Tripwire",
            vendor: "ThieftBlock Decoy Sensor",
            category: .canaryTrap,
            iconSymbol: "sensor.tag.radiowaves.forward.fill",
            accentHex: "#FF453A",
            monitoredPaths: [canaryDirectoryPath(homeDirectory: homeDirectory)],
            ownerMatcher: OwnerMatcher(),
            mode: .armedHold
        )
    }

    // MARK: - 4. macOS Persistence & Autostart Watcher (LaunchAgents & Shell Profiles)

    public func scanPersistenceEntries(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        baselineHashes: [String: String]? = nil
    ) -> [PersistenceWatchEntry] {
        let fm = FileManager.default
        var entries: [PersistenceWatchEntry] = []

        let launchAgentDirs: [(type: String, path: String)] = [
            ("User LaunchAgent", (homeDirectory as NSString).appendingPathComponent("Library/LaunchAgents")),
            ("System LaunchAgent", "/Library/LaunchAgents"),
            ("System LaunchDaemon", "/Library/LaunchDaemons")
        ]

        for dir in launchAgentDirs {
            do {
                let files = try fm.contentsOfDirectory(atPath: dir.path)
                for file in files.sorted() where file.lowercased().hasSuffix(".plist") {
                    let full = (dir.path as NSString).appendingPathComponent(file)
                    entries.append(buildPersistenceEntry(type: dir.type, path: full, baseline: baselineHashes))
                }
            } catch CocoaError.fileReadNoSuchFile {
                continue
            } catch {
                Self.logger.error("Cannot enumerate \(dir.path, privacy: .private): \(error.localizedDescription, privacy: .private)")
                var entry = PersistenceWatchEntry(id: dir.path, locationType: dir.type, path: dir.path,
                                                  sha256: "", modifiedAt: .distantPast, isNewlyAddedOrChanged: true)
                entry.availability = .unreadable
                entries.append(entry)
            }
        }

        let shellProfiles: [(type: String, relPath: String)] = [
            ("Shell Profile", ".zshrc"),
            ("Shell Profile", ".zprofile"),
            ("Shell Profile", ".zshenv"),
            ("Shell Profile", ".zlogin"),
            ("Shell Profile", ".zlogout"),
            ("Shell Profile", ".bashrc"),
            ("Shell Profile", ".bash_profile"),
            ("Shell Profile", ".profile"),
            ("Shell Profile", ".bash_login"),
            ("Shell Profile", ".bash_logout"),
            ("Shell Profile", ".config/fish/config.fish"),
            ("Git Config Hook", ".gitconfig"),
            ("SSH Authorized Keys", ".ssh/authorized_keys")
        ]
        for item in shellProfiles {
            let full = (homeDirectory as NSString).appendingPathComponent(item.relPath)
            var st = stat()
            if lstat(Self.physicalPath(full), &st) == 0 {
                entries.append(buildPersistenceEntry(type: item.type, path: full, baseline: baselineHashes))
            }
        }

        if let baselineHashes {
            let seen = Set(entries.map(\.path))
            for (path, hash) in baselineHashes where !seen.contains(path) {
                var info = stat()
                let missing = lstat(path, &info) != 0 && errno == ENOENT
                var entry = PersistenceWatchEntry(id: path, locationType: "Baseline", path: path,
                                                  sha256: hash, modifiedAt: .distantPast, isNewlyAddedOrChanged: true)
                entry.availability = missing ? .missing : .unreadable
                entries.append(entry)
            }
        }

        return entries.sorted { lhs, rhs in
            if lhs.isNewlyAddedOrChanged != rhs.isNewlyAddedOrChanged {
                return lhs.isNewlyAddedOrChanged && !rhs.isNewlyAddedOrChanged
            }
            if lhs.isNewlyAddedOrChanged && lhs.modifiedAt != rhs.modifiedAt {
                return lhs.modifiedAt > rhs.modifiedAt
            }
            return lhs.path < rhs.path
        }
    }

    private func buildPersistenceEntry(
        type: String,
        path: String,
        baseline: [String: String]?
    ) -> PersistenceWatchEntry {
        func unreadableEntry() -> PersistenceWatchEntry {
            var entry = PersistenceWatchEntry(
                id: path,
                locationType: type,
                path: path,
                sha256: baseline?[path] ?? "",
                modifiedAt: .distantPast,
                isNewlyAddedOrChanged: true
            )
            entry.availability = .unreadable
            return entry
        }

        let fd = open(Self.physicalPath(path), O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            return unreadableEntry()
        }
        defer { close(fd) }

        var info = stat()
        guard fstat(fd, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size >= 0,
              info.st_size <= Int64(Self.maxPersistenceFileBytes) else {
            return unreadableEntry()
        }

        var hasher = SHA256()
        var totalRead = 0
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = buffer.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return 0 }
                return Darwin.read(fd, base, rawBuf.count)
            }
            if n > 0 {
                totalRead += n
                if totalRead > Self.maxPersistenceFileBytes {
                    return unreadableEntry()
                }
                hasher.update(data: Data(buffer[0..<n]))
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return unreadableEntry()
            }
        }
        let hash = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        let mtimeSeconds = TimeInterval(info.st_mtimespec.tv_sec)
            + TimeInterval(info.st_mtimespec.tv_nsec) / 1_000_000_000.0
        let mtime = Date(timeIntervalSince1970: mtimeSeconds)
        let changed: Bool
        let newlyAdded: Bool
        if let oldHash = baseline?[path] {
            changed = (oldHash != hash)
            newlyAdded = false
        } else {
            changed = baseline != nil
            newlyAdded = baseline != nil
        }
        return PersistenceWatchEntry(
            id: path,
            locationType: type,
            path: path,
            sha256: hash,
            modifiedAt: mtime,
            isNewlyAddedOrChanged: changed,
            isNewlyAdded: newlyAdded
        )
    }
}
