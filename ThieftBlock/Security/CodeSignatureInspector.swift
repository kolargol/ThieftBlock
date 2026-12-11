import CryptoKit
import Foundation
import Security

public final class CodeSignatureInspector: @unchecked Sendable {
    public static let shared = CodeSignatureInspector()

    private let lock = NSLock()
    private var cache: [String: (mtime: Date?, summary: CodeSignatureSummary)] = [:]

    // SecCodeSignatureFlags bitmask constants from <Security/CSCommon.h>
    private static let adhocFlag: UInt32 = 0x0002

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

    public func inspect(executableOrBundlePath path: String, computeHash: Bool = false) -> CodeSignatureSummary {
        guard !path.isEmpty else {
            return CodeSignatureSummary()
        }

        let fm = FileManager.default
        let mtime = (try? fm.attributesOfItem(atPath: path)[.modificationDate]) as? Date

        lock.lock()
        if !computeHash, let cached = cache[path], cached.mtime == mtime {
            lock.unlock()
            return cached.summary
        }
        lock.unlock()

        let url = URL(fileURLWithPath: path)
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            let fallback = CodeSignatureSummary(
                isSigned: false,
                isValid: false,
                sha256: computeHash ? Self.sha256Hex(forFileAt: path) : nil
            )
            storeCache(path: path, mtime: mtime, summary: fallback)
            return fallback
        }

        let validStatus = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), nil)
        let isValid = (validStatus == errSecSuccess)

        var infoRef: CFDictionary?
        let copyStatus = SecCodeCopySigningInformation(
            code,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &infoRef
        )

        var isSigned = false
        var isApplePlatform = false
        var isAdHoc = false
        var bundleID: String?
        var teamID: String?
        var authority: String?

        if copyStatus == errSecSuccess, let dict = infoRef as? [String: Any] {
            bundleID = dict[kSecCodeInfoIdentifier as String] as? String
            teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String

            if let flags = dict[kSecCodeInfoFlags as String] as? UInt32 {
                isAdHoc = (flags & Self.adhocFlag) != 0
            }
            if let platform = dict[kSecCodeInfoPlatformIdentifier as String] as? Int, platform > 0 {
                isApplePlatform = true
            }
            if let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate],
               let leaf = certs.first {
                var commonName: CFString?
                if SecCertificateCopyCommonName(leaf, &commonName) == errSecSuccess,
                   let cn = commonName as String? {
                    authority = cn
                    if cn.contains("Apple") && (bundleID?.hasPrefix("com.apple.") == true || path.hasPrefix("/System/") || path.hasPrefix("/usr/")) {
                        isApplePlatform = true
                    }
                }
            }
            isSigned = (bundleID != nil) || (authority != nil) || isAdHoc
        }

        let hash: String? = computeHash ? Self.sha256Hex(forFileAt: Self.resolveMainExecutable(for: path)) : nil

        let summary = CodeSignatureSummary(
            isSigned: isSigned,
            isValid: isValid && isSigned,
            isApplePlatformBinary: isApplePlatform,
            isAdHoc: isAdHoc,
            bundleID: bundleID,
            teamID: teamID,
            signingAuthority: authority,
            sha256: hash
        )
        storeCache(path: path, mtime: mtime, summary: summary)
        return summary
    }

    private func storeCache(path: String, mtime: Date?, summary: CodeSignatureSummary) {
        lock.lock()
        if cache.count > 512 {
            cache.removeAll(keepingCapacity: true)
        }
        cache[path] = (mtime, summary)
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
