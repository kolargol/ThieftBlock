import CryptoKit
import Darwin
import Foundation
import Security

public final class CodeSignatureInspector: @unchecked Sendable {
    public static let shared = CodeSignatureInspector()

    private struct StatStamp: Equatable {
        let dev: dev_t
        let ino: ino_t
        let mode: mode_t
        let uid: uid_t
        let size: off_t
        let mtimeSec: Int
        let mtimeNsec: Int
        let ctimeSec: Int
        let ctimeNsec: Int

        init(_ st: stat) {
            self.dev = st.st_dev
            self.ino = st.st_ino
            self.mode = st.st_mode
            self.uid = st.st_uid
            self.size = st.st_size
            self.mtimeSec = st.st_mtimespec.tv_sec
            self.mtimeNsec = st.st_mtimespec.tv_nsec
            self.ctimeSec = st.st_ctimespec.tv_sec
            self.ctimeNsec = st.st_ctimespec.tv_nsec
        }
    }

    private struct InodeStamp: Equatable {
        let pathEntry: StatStamp
        let targetExecutable: StatStamp
        let bundleInfoPlist: StatStamp?

        var isSafeToCache: Bool {
            guard (targetExecutable.mode & S_IFMT) == S_IFREG else {
                return false
            }
            // Skip caching user-owned files on coarse 1-second filesystems (tv_nsec == 0)
            // where an in-place rewrite within the same wall-clock second could share ctimeSec.
            if targetExecutable.uid != 0 && targetExecutable.ctimeNsec == 0 && targetExecutable.mtimeNsec == 0 {
                return false
            }
            return true
        }
    }

    private let lock = NSLock()
    private var cache: [String: (stamp: InodeStamp, summary: CodeSignatureSummary)] = [:]

    // SecCodeSignatureFlags bitmask constants from <Security/CSCommon.h>
    private static let adhocFlag: UInt32 = 0x0002

    /// Precompiled cryptographic `anchor apple` requirement (never inferred from certificate display names).
    private static let anchorAppleRequirement: SecRequirement? = {
        var req: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple" as CFString, [], &req) == errSecSuccess else {
            return nil
        }
        return req
    }()

    private static let commonSystemBinaries: [String] = [
        "/bin/zsh", "/bin/bash", "/bin/sh", "/bin/cat", "/bin/cp", "/bin/dd", "/bin/ln",
        "/usr/bin/head", "/usr/bin/tail", "/usr/bin/base64", "/usr/bin/curl",
        "/usr/bin/tar", "/usr/bin/zip", "/usr/bin/python3", "/usr/bin/sqlite3",
        "/usr/bin/openssl", "/usr/bin/grep", "/usr/bin/awk", "/usr/bin/sed",
        "/usr/bin/security", "/usr/bin/osascript", "/usr/bin/ssh", "/usr/bin/scp",
        "/usr/bin/sftp", "/usr/bin/git", "/usr/bin/pbpaste"
    ]

    public init() {}

    /// Pre-warms cryptographic signature cache for common macOS CLI binaries off the main thread
    /// so the very first CLI interception never pays cold `SecStaticCodeCheckValidity` latency.
    public func prewarmCommonBinaries() {
        let fm = FileManager.default
        for path in Self.commonSystemBinaries where fm.fileExists(atPath: path) {
            _ = inspect(executableOrBundlePath: path, computeHash: false)
        }
    }

    /// Verifies a live kernel guest directly from its generation-bound `audit_token_t` (used by `EndpointSecurity` pre-open hooks).
    public func inspectAuditToken(_ token: audit_token_t) -> CodeSignatureSummary {
        var mutableToken = token
        let tokenData = withUnsafeBytes(of: &mutableToken) { Data($0) }
        let attrs = [kSecGuestAttributeAudit: tokenData] as CFDictionary

        var guest: SecCode?
        var infoRef: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)

        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest) == errSecSuccess,
              let liveGuest = guest,
              SecCodeCheckValidity(liveGuest, [], nil) == errSecSuccess,
              SecCodeCopySigningInformation(unsafeBitCast(liveGuest, to: SecStaticCode.self), flags, &infoRef) == errSecSuccess,
              let dict = infoRef as? [String: Any],
              let status = dict[kSecCodeInfoStatus as String] as? UInt32,
              (status & SecCodeStatus.valid.rawValue) != 0 else {
            return CodeSignatureSummary()
        }

        let staticCode = unsafeBitCast(liveGuest, to: SecStaticCode.self)
        let isApplePlatform = ((status & SecCodeStatus.platform.rawValue) != 0)
            || Self.satisfiesAnchorApple(staticCode)
        return Self.buildSummary(from: dict, isValid: true, isApplePlatform: isApplePlatform, sha256: nil)
    }

    public func inspect(executableOrBundlePath path: String, computeHash: Bool = false) -> CodeSignatureSummary {
        guard !path.isEmpty else {
            return CodeSignatureSummary()
        }

        let currentStamp = Self.captureInodeStamp(for: path)

        lock.lock()
        if !computeHash, let stamp = currentStamp, stamp.isSafeToCache, let cached = cache[path], cached.stamp == stamp {
            lock.unlock()
            return cached.summary
        }
        lock.unlock()

        let url = URL(fileURLWithPath: path)
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            // Unsigned binary: derive a code identity from the file digest so approvals can still be pinned
            let fileDigest = Self.sha256Hex(forFileAt: Self.resolveMainExecutable(for: path))
            let fallback = CodeSignatureSummary(
                isSigned: false,
                isValid: false,
                sha256: computeHash ? fileDigest : nil,
                cdHash: fileDigest.map { "sha256:" + $0 }
            )
            if let stamp = currentStamp, stamp.isSafeToCache {
                storeCache(path: path, stamp: stamp, summary: fallback)
            }
            return fallback
        }

        let validation: SecCSFlags = computeHash && path.hasSuffix(".app")
            ? SecCSFlags(rawValue: kSecCSCheckNestedCode)
            : SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        let validStatus = SecStaticCodeCheckValidity(code, validation, nil)
        let isValid = (validStatus == errSecSuccess)

        var infoRef: CFDictionary?
        let copyStatus = SecCodeCopySigningInformation(
            code,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &infoRef
        )

        let hash: String? = computeHash ? Self.sha256Hex(forFileAt: Self.resolveMainExecutable(for: path)) : nil
        guard copyStatus == errSecSuccess, let dict = infoRef as? [String: Any] else {
            return CodeSignatureSummary(sha256: hash)
        }

        let flags = (dict[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        let isAdHoc = (flags & 0x0002) != 0 // kSecCodeSignatureAdhoc
        let platformID = (dict[kSecCodeInfoPlatformIdentifier as String] as? Int) ?? 0
        let hasThirdPartyTeam = ((dict[kSecCodeInfoTeamIdentifier as String] as? String)?.isEmpty == false)
        let isApplePlatform = isValid && !isAdHoc && (
            platformID > 0 || (!hasThirdPartyTeam && Self.satisfiesAnchorApple(code))
        )
        let summary = Self.buildSummary(from: dict, isValid: isValid, isApplePlatform: isApplePlatform, sha256: hash)
        if let stamp = currentStamp, stamp.isSafeToCache {
            storeCache(path: path, stamp: stamp, summary: summary)
        }
        return summary
    }

    private static func captureInodeStamp(for path: String) -> InodeStamp? {
        var pathStat = stat()
        guard lstat(path, &pathStat) == 0 else {
            return nil
        }
        let pathEntry = StatStamp(pathStat)
        let resolvedExec = resolveMainExecutable(for: path)

        let targetExecutable: StatStamp
        if resolvedExec == path && (pathStat.st_mode & S_IFMT) == S_IFREG {
            targetExecutable = pathEntry
        } else {
            var execStat = stat()
            guard stat(resolvedExec, &execStat) == 0 else {
                return nil
            }
            targetExecutable = StatStamp(execStat)
        }

        var bundleInfoPlist: StatStamp?
        if let contentsRange = resolvedExec.range(of: ".app/Contents/", options: .backwards) {
            let plistPath = String(resolvedExec[..<contentsRange.upperBound]) + "Info.plist"
            var plistStat = stat()
            if lstat(plistPath, &plistStat) == 0 {
                bundleInfoPlist = StatStamp(plistStat)
            }
        }

        return InodeStamp(
            pathEntry: pathEntry,
            targetExecutable: targetExecutable,
            bundleInfoPlist: bundleInfoPlist
        )
    }

    private static func satisfiesAnchorApple(_ code: SecStaticCode) -> Bool {
        guard let appleReq = anchorAppleRequirement else { return false }
        return SecStaticCodeCheckValidity(
            code,
            SecCSFlags(rawValue: kSecCSDoNotValidateResources),
            appleReq
        ) == errSecSuccess
    }

    private static func buildSummary(
        from dict: [String: Any],
        isValid: Bool,
        isApplePlatform: Bool,
        sha256: String?
    ) -> CodeSignatureSummary {
        let bundleID = dict[kSecCodeInfoIdentifier as String] as? String
        let teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String
        let flags = (dict[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        let isAdHoc = (flags & adhocFlag) != 0

        var authority: String?
        if let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate],
           let leaf = certs.first {
            var commonName: CFString?
            if SecCertificateCopyCommonName(leaf, &commonName) == errSecSuccess {
                authority = commonName as String?
            }
        }

        let isSigned = (bundleID != nil) || (authority != nil) || isAdHoc
        let cdHash: String? = (dict[kSecCodeInfoUnique as String] as? Data).flatMap { data in
            data.isEmpty ? nil : data.map { String(format: "%02x", $0) }.joined()
        }
        return CodeSignatureSummary(
            isSigned: isSigned,
            isValid: isValid && isSigned,
            isApplePlatformBinary: isApplePlatform,
            isAdHoc: isAdHoc,
            bundleID: bundleID,
            teamID: teamID,
            signingAuthority: authority,
            sha256: sha256,
            cdHash: cdHash
        )
    }

    private func storeCache(path: String, stamp: InodeStamp, summary: CodeSignatureSummary) {
        lock.lock()
        if cache.count > 512 {
            cache.removeAll(keepingCapacity: true)
        }
        cache[path] = (stamp, summary)
        lock.unlock()
    }

    public static func resolveMainExecutable(for path: String) -> String {
        if path.hasSuffix(".app"), let bundle = Bundle(path: path), let exec = bundle.executablePath {
            return exec
        }
        return path
    }

    public static func sha256Hex(forFileAt path: String) -> String? {
        guard let handle = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? handle.close() }
        var hasher = SHA256()
        while autoreleasepool(invoking: {
            guard let chunk = try? handle.read(upToCount: 64 * 1024), !chunk.isEmpty else {
                return false
            }
            hasher.update(data: chunk)
            return true
        }) {}
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
