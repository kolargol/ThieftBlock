import CryptoKit
import Darwin
import Foundation
import Security

@_silgen_name("csops")
private func tb_csops(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?, _ usersize: Int) -> Int32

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
    private var fileDigestCache: [String: (stamp: StatStamp, sha256: String)] = [:]
    private var bundlePlistIDCache: [String: (stamp: StatStamp, bundleID: String)] = [:]

    /// Reads a regular file without following symlinks or blocking on FIFOs/device nodes (`CWE-59`, `CWE-367`, `CWE-400`).
    private static func readBoundedRegularFileNoFollow(at path: String, maxBytes: Int) -> (data: Data, stamp: StatStamp)? {
        guard !path.isEmpty, path.hasPrefix("/"), maxBytes > 0 else { return nil }
        var lst = stat()
        guard lstat(path, &lst) == 0,
              (lst.st_mode & S_IFMT) == S_IFREG,
              lst.st_size >= 0,
              lst.st_size <= off_t(maxBytes) else {
            return nil
        }
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var fst = stat()
        guard fstat(fd, &fst) == 0,
              fst.st_dev == lst.st_dev,
              fst.st_ino == lst.st_ino,
              (fst.st_mode & S_IFMT) == S_IFREG,
              fst.st_size >= 0,
              fst.st_size <= off_t(maxBytes) else {
            return nil
        }
        let expected = Int(fst.st_size)
        if expected == 0 {
            return (Data(), StatStamp(fst))
        }
        var data = Data(capacity: expected)
        var chunk = [UInt8](repeating: 0, count: min(max(expected, 4096), 65_536))
        while data.count <= maxBytes {
            let n = chunk.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base, raw.count)
            }
            if n > 0 {
                if data.count + n > maxBytes {
                    return nil
                }
                data.append(chunk, count: n)
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }
        return (data, StatStamp(fst))
    }

    /// Fast, non-blocking `CFBundleIdentifier` lookup for ancestry attribution (`< 1 µs` on cache hit, zero `SecStaticCode` calls).
    public func cachedOrBundlePlistIdentifier(forExecutablePath executablePath: String) -> String? {
        guard executablePath.hasPrefix("/") else { return nil }
        lock.lock()
        if let sigID = cache[executablePath]?.summary.bundleID, !sigID.isEmpty {
            lock.unlock()
            return sigID
        }
        lock.unlock()

        guard let appRange = executablePath.range(of: ".app/Contents/", options: .backwards) else {
            return nil
        }
        let infoPlistPath = String(executablePath[..<appRange.upperBound]) + "Info.plist"
        var lst = stat()
        guard lstat(infoPlistPath, &lst) == 0,
              (lst.st_mode & S_IFMT) == S_IFREG,
              lst.st_size > 0,
              lst.st_size <= 1_048_576 else {
            return nil
        }
        let probeStamp = StatStamp(lst)
        lock.lock()
        if let cachedEntry = bundlePlistIDCache[infoPlistPath], cachedEntry.stamp == probeStamp {
            lock.unlock()
            return cachedEntry.bundleID.isEmpty ? nil : cachedEntry.bundleID
        }
        lock.unlock()

        guard let loaded = Self.readBoundedRegularFileNoFollow(at: infoPlistPath, maxBytes: 1_048_576) else {
            return nil
        }
        var resolvedID = ""
        if let plist = try? PropertyListSerialization.propertyList(from: loaded.data, options: [], format: nil) as? [String: Any],
           let rawID = plist["CFBundleIdentifier"] as? String {
            resolvedID = rawID.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        lock.lock()
        if bundlePlistIDCache.count >= 512 {
            bundlePlistIDCache.removeAll(keepingCapacity: true)
        }
        bundlePlistIDCache[infoPlistPath] = (loaded.stamp, resolvedID)
        lock.unlock()
        return resolvedID.isEmpty ? nil : resolvedID
    }

    // SecCodeSignatureFlags / <sys/codesign.h> bitmask & csops constants
    private static let csOpsStatus: UInt32 = 0
    private static let csOpsCDHash: UInt32 = 5
    private static let csValidFlag: UInt32 = 0x0000_0001
    private static let adhocFlag: UInt32 = 0x0000_0002
    private static let csPlatformFlag: UInt32 = 0x0400_0000
    private static let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)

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
              SecCodeCheckValidity(liveGuest, [], nil) == errSecSuccess else {
            return CodeSignatureSummary()
        }
        let dynamicAsStatic = unsafeBitCast(liveGuest, to: SecStaticCode.self)
        guard SecCodeCopySigningInformation(dynamicAsStatic, flags, &infoRef) == errSecSuccess,
              let dict = infoRef as? [String: Any],
              let status = dict[kSecCodeInfoStatus as String] as? UInt32,
              (status & SecCodeStatus.valid.rawValue) != 0 else {
            return CodeSignatureSummary()
        }

        return Self.buildSummary(from: dict, isValid: true, sha256: nil) {
            SecCodeCheckValidity(liveGuest, [], $0) == errSecSuccess
        }
    }

    private enum VMMappingMatch {
        case matched
        case mismatched
        case unavailable
    }

    /// Inspects the running process's loaded code identity (`kSecGuestAttributePid` + VM text-vnode check)
    /// rather than blindly trusting whatever file currently sits at `executablePath` on disk (CWE-367 TOCTOU defense).
    public func inspectLiveProcess(
        pid: Int32,
        startSec: UInt64 = 0,
        startUsec: UInt64 = 0,
        executablePath: String
    ) -> CodeSignatureSummary {
        guard pid > 0 else {
            return CodeSignatureSummary()
        }

        let isImmutableSystemOrRootPath = !executablePath.isEmpty && (
            PolicyEngine.isAppleSystemBinaryPath(executablePath)
                || PolicyEngine.isRootProtectedExecutablePath(executablePath)
        )

        let currentStamp = !executablePath.isEmpty ? Self.captureInodeStamp(for: executablePath) : nil
        let vmMatch = Self.verifyLiveMappedExecutable(
            pid: pid,
            executablePath: executablePath,
            precomputedTarget: currentStamp?.targetExecutable
        )
        if vmMatch == .mismatched,
           Self.isSameProcessGenerationAlive(pid: pid, startSec: startSec, startUsec: startUsec) {
            // The file currently at `executablePath` on disk is not the binary mapped in `pid` (post-exec rename/unlink).
            return CodeSignatureSummary()
        }

        // Kernel-verified fast path (~5 µs vs ~3–6 ms for full SecCodeCheckValidity):
        // Reuses a previously validated signature summary ONLY when:
        //  1) On-disk InodeStamp (including .app/Contents/Info.plist) is unchanged,
        //  2) Live VM __TEXT mapping matches that exact (dev, ino) (or immutable SSV/root path),
        //  3) Live XNU `csops(CS_OPS_STATUS)` confirms dynamic `CS_VALID` is still active and ad-hoc/platform bits match,
        //  4) Live XNU `csops(CS_OPS_CDHASH)` 20-byte in-kernel CDHash matches `cached.summary.cdHash` byte-for-byte,
        //  5) Process birth timestamp `(startSec, startUsec)` is unchanged after the checks.
        if let stamp = currentStamp,
           stamp.isSafeToCache,
           (vmMatch == .matched || isImmutableSystemOrRootPath) {
            lock.lock()
            let cachedEntry = cache[executablePath]
            lock.unlock()

            if let cached = cachedEntry,
               cached.stamp == stamp,
               cached.summary.isSigned,
               cached.summary.isValid,
               let expectedCDHash = cached.summary.cdHash,
               expectedCDHash.utf8.count == 40,
               let liveKernel = Self.queryLiveKernelCodeIdentity(pid: pid),
               (liveKernel.flags & Self.csValidFlag) != 0,
               ((liveKernel.flags & Self.adhocFlag) != 0) == cached.summary.isAdHoc,
               (!cached.summary.isApplePlatformBinary || (liveKernel.flags & Self.csPlatformFlag) != 0 || PolicyEngine.isAppleSystemBinaryPath(executablePath)),
               liveKernel.cdHashHex == expectedCDHash,
               Self.isSameProcessGenerationAlive(pid: pid, startSec: startSec, startUsec: startUsec) {
                return cached.summary
            }
        }

        let attrs = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
        var guest: SecCode?
        var infoRef: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)

        if SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest) == errSecSuccess,
           let liveGuest = guest {
            let validStatus = SecCodeCheckValidity(liveGuest, [], nil)
            let dynamicAsStatic = unsafeBitCast(liveGuest, to: SecStaticCode.self)
            if SecCodeCopySigningInformation(dynamicAsStatic, infoFlags, &infoRef) == errSecSuccess,
               let dict = infoRef as? [String: Any] {
                guard Self.isSameProcessGenerationAlive(pid: pid, startSec: startSec, startUsec: startUsec) else {
                    return isImmutableSystemOrRootPath
                        ? inspect(executableOrBundlePath: executablePath)
                        : CodeSignatureSummary()
                }
                if Self.verifyLiveMappedExecutable(pid: pid, executablePath: executablePath) == .mismatched {
                    return CodeSignatureSummary()
                }
                let status = (dict[kSecCodeInfoStatus as String] as? UInt32) ?? 0
                let hasValidDynamicFlag = (dict[kSecCodeInfoStatus as String] == nil)
                    || ((status & SecCodeStatus.valid.rawValue) != 0)
                let isValid = (validStatus == errSecSuccess) && hasValidDynamicFlag
                let summary = Self.buildSummary(from: dict, isValid: isValid, sha256: nil) {
                    SecCodeCheckValidity(liveGuest, [], $0) == errSecSuccess
                }
                if summary.isValid,
                   let stamp = currentStamp,
                   stamp.isSafeToCache,
                   (vmMatch == .matched || isImmutableSystemOrRootPath) {
                    storeCache(path: executablePath, stamp: stamp, summary: summary)
                }
                return summary
            }
        }

        // Safe fallback 1: Apple Signed System Volume or root-owned non-writable directory hierarchy
        // (cannot be replaced by a user-space attacker; covers root daemons and ultra-fast exited system CLIs).
        if isImmutableSystemOrRootPath {
            return inspect(executableOrBundlePath: executablePath)
        }

        // Safe fallback 2: Genuinely unsigned live executable whose mapped VM text vnode still matches the on-disk inode.
        if vmMatch == .matched,
           !executablePath.isEmpty,
           Self.isSameProcessGenerationAlive(pid: pid, startSec: startSec, startUsec: startUsec) {
            let url = URL(fileURLWithPath: executablePath)
            var diskCode: SecStaticCode?
            guard SecStaticCodeCreateWithPath(url as CFURL, [], &diskCode) != errSecSuccess else {
                // On-disk binary is signed, yet dynamic guest lookup/validation failed -> swapped or invalidated binary.
                return CodeSignatureSummary()
            }
            let resolvedExec = Self.resolveMainExecutable(for: executablePath)
            let digest = Self.sha256Hex(forFileAt: resolvedExec)
            guard Self.isSameProcessGenerationAlive(pid: pid, startSec: startSec, startUsec: startUsec),
                  Self.verifyLiveMappedExecutable(pid: pid, executablePath: executablePath) == .matched else {
                return CodeSignatureSummary()
            }
            return CodeSignatureSummary(
                isSigned: false,
                isValid: false,
                sha256: nil,
                cdHash: digest.map { "sha256:" + $0 }
            )
        }

        return CodeSignatureSummary()
    }

    static func queryLiveKernelCodeIdentity(pid: Int32) -> (flags: UInt32, cdHashHex: String)? {
        var flags: UInt32 = 0
        guard tb_csops(pid, csOpsStatus, &flags, MemoryLayout<UInt32>.size) == 0 else {
            return nil
        }
        var rawHash: (UInt64, UInt64, UInt32) = (0, 0, 0)
        let rc = withUnsafeMutableBytes(of: &rawHash) { buf in
            tb_csops(pid, csOpsCDHash, buf.baseAddress, 20)
        }
        guard rc == 0 else {
            return nil
        }
        let hex = withUnsafeBytes(of: &rawHash) { raw -> String in
            var out = [UInt8](repeating: 0, count: 40)
            for idx in 0..<20 {
                let byte = raw[idx]
                out[idx &* 2] = hexDigits[Int(byte >> 4)]
                out[idx &* 2 &+ 1] = hexDigits[Int(byte & 0x0F)]
            }
            return String(decoding: out, as: UTF8.self)
        }
        return (flags, hex)
    }

    private static func isSameProcessGenerationAlive(pid: Int32, startSec: UInt64, startUsec: UInt64) -> Bool {
        var bsd = proc_bsdinfo()
        let sz = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, sz) == sz else {
            return false
        }
        if startSec == 0 && startUsec == 0 {
            return true
        }
        return bsd.pbi_start_tvsec == startSec && bsd.pbi_start_tvusec == startUsec
    }

    static let maxInspectedVMRegions = 2048

    private static func verifyLiveMappedExecutable(
        pid: Int32,
        executablePath: String,
        precomputedTarget: StatStamp? = nil,
        maxRegions: Int = maxInspectedVMRegions
    ) -> VMMappingMatch {
        guard pid > 0, !executablePath.isEmpty, executablePath.hasPrefix("/") else {
            return .unavailable
        }
        let expectedDev: UInt32
        let expectedIno: ino_t
        if let target = precomputedTarget {
            expectedDev = UInt32(bitPattern: target.dev)
            expectedIno = target.ino
        } else {
            let resolvedExec = resolveMainExecutable(for: executablePath)
            var diskStat = stat()
            guard stat(resolvedExec, &diskStat) == 0 else {
                // The path no longer exists on disk (e.g. unlinked after exec).
                var probe = proc_regionwithpathinfo()
                let probeSz = Int32(MemoryLayout<proc_regionwithpathinfo>.size)
                return proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, 0, &probe, probeSz) == probeSz
                    ? .mismatched
                    : .unavailable
            }
            expectedDev = UInt32(bitPattern: diskStat.st_dev)
            expectedIno = diskStat.st_ino
        }
        let regionSize = Int32(MemoryLayout<proc_regionwithpathinfo>.size)
        var address: UInt64 = 0
        var sawAnyRegion = false

        for _ in 0..<max(1, maxRegions) {
            var reg = proc_regionwithpathinfo()
            let ret = proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, address, &reg, regionSize)
            guard ret == regionSize else {
                break
            }
            sawAnyRegion = true
            let vstat = reg.prp_vip.vip_vi.vi_stat
            if vstat.vst_ino != 0 && vstat.vst_dev == expectedDev && vstat.vst_ino == expectedIno {
                return .matched
            }
            let (nextAddr, overflowed) = reg.prp_prinfo.pri_address.addingReportingOverflow(reg.prp_prinfo.pri_size)
            if overflowed || nextAddr <= address {
                break
            }
            address = nextAddr
        }

        return sawAnyRegion ? .mismatched : .unavailable
    }

    /// Walks live VM mappings past `__PAGEZERO` and anonymous regions to extract `<dev>:<ino>:<mtime>:<mtimensec>`
    /// for the process's mapped executable image when `csops(CS_OPS_CDHASH)` is unavailable (e.g. unsigned Mach-O binaries).
    static func queryLiveMappedExecutableVnodeToken(
        pid: Int32,
        executablePath: String,
        maxRegions: Int = maxInspectedVMRegions
    ) -> String? {
        guard pid > 0 else { return nil }
        let resolvedExec = !executablePath.isEmpty ? resolveMainExecutable(for: executablePath) : ""
        var expectedDev: UInt32 = 0
        var expectedIno: ino_t = 0
        var hasExpectedInode = false
        if !resolvedExec.isEmpty, resolvedExec.hasPrefix("/") {
            var st = stat()
            if stat(resolvedExec, &st) == 0 {
                expectedDev = UInt32(bitPattern: st.st_dev)
                expectedIno = st.st_ino
                hasExpectedInode = st.st_ino != 0
            }
        }

        let regionSize = Int32(MemoryLayout<proc_regionwithpathinfo>.size)
        var address: UInt64 = 0
        var firstExecutableFallback: String?

        for _ in 0..<max(1, maxRegions) {
            var reg = proc_regionwithpathinfo()
            let ret = proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, address, &reg, regionSize)
            guard ret == regionSize else {
                break
            }
            let vstat = reg.prp_vip.vip_vi.vi_stat
            if vstat.vst_ino != 0 {
                let token = "\(vstat.vst_dev):\(vstat.vst_ino):\(vstat.vst_mtime):\(vstat.vst_mtimensec)"
                if hasExpectedInode && vstat.vst_dev == expectedDev && vstat.vst_ino == expectedIno {
                    return token
                }
                if firstExecutableFallback == nil,
                   (reg.prp_prinfo.pri_protection & UInt32(VM_PROT_EXECUTE)) != 0 {
                    firstExecutableFallback = token
                    if !hasExpectedInode {
                        return token
                    }
                }
            }
            let (nextAddr, overflowed) = reg.prp_prinfo.pri_address.addingReportingOverflow(reg.prp_prinfo.pri_size)
            if overflowed || nextAddr <= address {
                break
            }
            address = nextAddr
        }
        return firstExecutableFallback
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

        let summary = Self.buildSummary(from: dict, isValid: isValid, sha256: hash) {
            SecStaticCodeCheckValidity(code, validation, $0) == errSecSuccess
        }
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
        } else {
            let parentDir = (resolvedExec as NSString).deletingLastPathComponent
            if parentDir.hasSuffix(".app") || parentDir.hasSuffix("/WrappedBundle") {
                let plistPath = (parentDir as NSString).appendingPathComponent("Info.plist")
                var plistStat = stat()
                if lstat(plistPath, &plistStat) == 0 {
                    bundleInfoPlist = StatStamp(plistStat)
                }
            }
        }

        return InodeStamp(
            pathEntry: pathEntry,
            targetExecutable: targetExecutable,
            bundleInfoPlist: bundleInfoPlist
        )
    }

    /// Constructs the Apple `SecRequirement` string verifying a third-party distribution certificate chain:
    /// - Developer ID (`1.2.840.113635.100.6.1.13` under intermediate `.2.6`) binds the vendor Team ID in `certificate leaf[subject.OU]`.
    /// - Mac App Store (`.1.9`), iOS-on-Mac App Store (`.1.3`), and TestFlight (`.1.25.1`) are signed by Apple's App Store HSM
    ///   leaf certificate (whose `subject.OU` is Apple's, while the vendor Team ID is cryptographically authenticated inside
    ///   the Apple-CMS-signed `CS_CodeDirectory` header returned via `kSecCodeInfoTeamIdentifier`).
    /// Callers matching a specific `team` on App Store binaries must also verify `kSecCodeInfoTeamIdentifier == team` (as `buildSummary` does).
    static func requirementString(forTeam team: String, developerIDOnly: Bool) -> String? {
        guard team.wholeMatch(of: #/[A-Z0-9]{10}/#) != nil else { return nil }
        let developerID = "(certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"\(team)\")"
        let appStore = "(certificate leaf[field.1.2.840.113635.100.6.1.9] exists or certificate leaf[field.1.2.840.113635.100.6.1.3] exists or certificate leaf[field.1.2.840.113635.100.6.1.25.1] exists)"
        let distribution = developerIDOnly ? developerID : "(\(developerID) or \(appStore))"
        return "anchor apple generic and \(distribution)"
    }

    static func teamRequirement(_ team: String, developerIDOnly: Bool) -> SecRequirement? {
        guard let expression = requirementString(forTeam: team, developerIDOnly: developerIDOnly) else { return nil }
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(expression as CFString, [], &requirement) == errSecSuccess else { return nil }
        return requirement
    }

    private static func buildSummary(
        from dict: [String: Any],
        isValid: Bool,
        sha256: String?,
        satisfies: (SecRequirement) -> Bool
    ) -> CodeSignatureSummary {
        let bundleID = dict[kSecCodeInfoIdentifier as String] as? String
        let flags = (dict[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        let isAdHoc = (flags & adhocFlag) != 0

        let anchored = isValid && !isAdHoc
        let isApplePlatform = anchored && anchorAppleRequirement.map(satisfies) == true
        var teamID: String?
        if anchored, !isApplePlatform,
           let claim = dict[kSecCodeInfoTeamIdentifier as String] as? String,
           let requirement = teamRequirement(claim, developerIDOnly: bundleID == AutoUpdateSecurityPolicy.expectedBundleID),
           satisfies(requirement) {
            teamID = claim
        }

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

    private static func validBundleExecutableName(fromPlistAt plistPath: String) -> String? {
        guard let loaded = readBoundedRegularFileNoFollow(at: plistPath, maxBytes: 1_048_576),
              !loaded.data.isEmpty,
              let plist = try? PropertyListSerialization.propertyList(from: loaded.data, options: [], format: nil) as? [String: Any],
              let execName = plist["CFBundleExecutable"] as? String,
              !execName.isEmpty,
              !execName.utf8.contains(0),
              !execName.contains("/"),
              execName != ".",
              execName != ".." else {
            return nil
        }
        return execName
    }

    public static func resolveMainExecutable(for path: String) -> String {
        guard path.hasSuffix(".app") else { return path }

        // Read Info.plist directly from disk so in-place bundle replacements never hit stale NSBundle caches,
        // supporting both macOS (`Contents/MacOS/<Exec>`) and iOS-on-Mac (`WrappedBundle/<Exec>`) layouts.
        let macPlist = (path as NSString).appendingPathComponent("Contents/Info.plist")
        if let execName = validBundleExecutableName(fromPlistAt: macPlist) {
            let candidate = ((path as NSString).appendingPathComponent("Contents/MacOS") as NSString)
                .appendingPathComponent(execName)
            var st = stat()
            if stat(candidate, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG {
                return candidate
            }
        }

        for iosBundleDir in [(path as NSString).appendingPathComponent("WrappedBundle"), path] {
            let iosPlist = (iosBundleDir as NSString).appendingPathComponent("Info.plist")
            if let execName = validBundleExecutableName(fromPlistAt: iosPlist) {
                let candidate = (iosBundleDir as NSString).appendingPathComponent(execName)
                var st = stat()
                if stat(candidate, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG {
                    return candidate
                }
            }
        }

        if let bundle = Bundle(path: path), let exec = bundle.executablePath {
            return exec
        }
        return path
    }

    public static func sha256Hex(forFileAt path: String) -> String? {
        guard !path.isEmpty, path.hasPrefix("/") else { return nil }
        var lst = stat()
        guard lstat(path, &lst) == 0,
              (lst.st_mode & S_IFMT) == S_IFREG,
              lst.st_size >= 0,
              lst.st_size <= 134_217_728 else {
            return nil
        }
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var fst = stat()
        guard fstat(fd, &fst) == 0,
              fst.st_dev == lst.st_dev,
              fst.st_ino == lst.st_ino,
              (fst.st_mode & S_IFMT) == S_IFREG,
              fst.st_size == lst.st_size else {
            return nil
        }

        var hasher = SHA256()
        var buf = [UInt8](repeating: 0, count: 64 * 1024)
        var remaining = Int(fst.st_size) + 1
        while remaining > 0 {
            let n = buf.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base, raw.count)
            }
            if n > 0 {
                remaining -= n
                if remaining < 0 { return nil }
                hasher.update(data: buf.prefix(n))
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Returns the SHA-256 hex digest of a regular file (up to 16 MiB), caching the result against its nanosecond
    /// `(dev, ino, mode, uid, size, mtimespec, ctimespec)` inode stamp so repeated script-rule checks avoid disk I/O
    /// while immediately invalidating if the script is overwritten or replaced (`CWE-345`).
    public func cachedSHA256Hex(forRegularFileAt path: String) -> String? {
        guard !path.isEmpty, path.hasPrefix("/") else { return nil }
        var st = stat()
        guard lstat(path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size >= 0,
              st.st_size <= 16_777_216 else {
            return nil
        }
        let stamp = StatStamp(st)
        let canCache = !(stamp.uid != 0 && stamp.ctimeNsec == 0 && stamp.mtimeNsec == 0)
        if canCache {
            lock.lock()
            if let hit = fileDigestCache[path], hit.stamp == stamp {
                lock.unlock()
                return hit.sha256
            }
            lock.unlock()
        }

        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var fst = stat()
        guard fstat(fd, &fst) == 0,
              fst.st_dev == st.st_dev,
              fst.st_ino == st.st_ino,
              (fst.st_mode & S_IFMT) == S_IFREG,
              fst.st_size == st.st_size else {
            return nil
        }

        var hasher = SHA256()
        var buf = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = buf.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base, raw.count)
            }
            if n > 0 {
                hasher.update(data: buf.prefix(n))
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }
        let hex = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        if canCache {
            lock.lock()
            if fileDigestCache.count > 512 {
                fileDigestCache.removeAll(keepingCapacity: true)
            }
            fileDigestCache[path] = (stamp, hex)
            lock.unlock()
        }
        return hex
    }
}
