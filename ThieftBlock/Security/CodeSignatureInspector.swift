import CryptoKit
import Darwin
import Foundation
import Security

enum ProcessSubject {
    case pid(pid_t)
    case auditToken(audit_token_t)

    var pid: pid_t {
        switch self {
        case .pid(let pid): return pid
        case .auditToken(let token): return audit_token_to_pid(token)
        }
    }

    var guestAttributes: CFDictionary {
        switch self {
        case .pid(let pid): return [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
        case .auditToken(var token):
            return [kSecGuestAttributeAudit: withUnsafeBytes(of: &token) { Data($0) }] as CFDictionary
        }
    }
}

public final class CodeSignatureInspector: Sendable {
    public static let shared = CodeSignatureInspector()

    public init() {}

    func inspectRunning(_ subject: ProcessSubject) -> CodeSignatureSummary {
        var guest: SecCode?
        var information: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
        guard subject.pid > 0,
              SecCodeCopyGuestWithAttributes(nil, subject.guestAttributes, [], &guest) == errSecSuccess,
              let guest,
              SecCodeCheckValidity(guest, [], nil) == errSecSuccess,
              // SecCode.h accepts SecCodeRef here; Swift imports only the const (SecStaticCode) spelling.
              SecCodeCopySigningInformation(unsafeBitCast(guest, to: SecStaticCode.self), flags, &information) == errSecSuccess,
              let dict = information as? [String: Any],
              dict[kSecCodeInfoFlags as String] is UInt32,
              let status = dict[kSecCodeInfoStatus as String] as? UInt32,
              status & SecCodeStatus.valid.rawValue != 0 else {
            return CodeSignatureSummary()
        }
        return Self.summary(dict, valid: true, platform: status & SecCodeStatus.platform.rawValue != 0, hash: nil)
    }

    /// Offline file/bundle inspection for identity reports, never process authorization.
    public func inspect(executableOrBundlePath path: String, computeHash: Bool = false) -> CodeSignatureSummary {
        guard !path.isEmpty else {
            return CodeSignatureSummary()
        }

        let url = URL(fileURLWithPath: path)
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            return CodeSignatureSummary(
                isSigned: false,
                isValid: false,
                sha256: computeHash ? Self.sha256Hex(forFileAt: path) : nil
            )
        }

        let validStatus = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), nil)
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
        let platform = (dict[kSecCodeInfoPlatformIdentifier as String] as? Int ?? 0) > 0
        return Self.summary(dict, valid: isValid, platform: platform, hash: hash)
    }

    private static func summary(_ dict: [String: Any], valid: Bool, platform: Bool, hash: String?) -> CodeSignatureSummary {
        let bundleID = dict[kSecCodeInfoIdentifier as String] as? String
        let flags = dict[kSecCodeInfoFlags as String] as? UInt32 ?? 0
        var commonName: CFString?
        if let leaf = (dict[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first {
            _ = SecCertificateCopyCommonName(leaf, &commonName)
        }
        let isSigned = bundleID != nil
        return CodeSignatureSummary(
            isSigned: isSigned,
            isValid: valid && isSigned,
            isApplePlatformBinary: platform,
            isAdHoc: flags & SecCodeSignatureFlags.adhoc.rawValue != 0,
            bundleID: bundleID,
            teamID: dict[kSecCodeInfoTeamIdentifier as String] as? String,
            signingAuthority: commonName as String?,
            sha256: hash
        )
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
