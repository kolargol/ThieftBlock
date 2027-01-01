import CryptoKit
import Darwin
import Foundation

/// Descriptor-pinned, symlink-rejecting (`O_NOFOLLOW_ANY`), bounded regular-file I/O helpers (`CWE-59`, `CWE-367`, `CWE-400`).
enum SecureFileIO {
    /// Translates macOS root firmlinks/symlinks (`/var`, `/tmp`, `/etc`) to their physical `/private/...` paths
    /// so `O_NOFOLLOW_ANY` succeeds on standard temporary/system paths without ever resolving user symlinks.
    static func physicalSystemPath(_ path: String) -> String {
        if path == "/var" || path == "/tmp" || path == "/etc" {
            return "/private" + path
        }
        if path.hasPrefix("/var/") || path.hasPrefix("/tmp/") || path.hasPrefix("/etc/") {
            return "/private" + path
        }
        return path
    }

    static func pathEntryExistsNoFollow(_ path: String) -> Bool {
        var st = stat()
        return lstat(physicalSystemPath(path), &st) == 0
    }

    /// Opens an existing (or newly created) directory owned by `getuid()` using `O_DIRECTORY | O_NOFOLLOW_ANY`,
    /// rejecting symlinks at every non-system path component and optionally tightening permissions via `fchmod`.
    static func openVerifiedOwnedDirectory(
        at url: URL,
        createIfMissing: Bool,
        enforceMode: mode_t?,
        allowRootOwnedParent: Bool = false
    ) throws -> Int32 {
        let physPath = physicalSystemPath(url.path)
        let currentUID = getuid()
        let isPermittedOwner: (uid_t) -> Bool = { uid in
            uid == currentUID || (allowRootOwnedParent && uid == 0)
        }
        var preStat = stat()
        if lstat(physPath, &preStat) != 0 {
            let err = errno
            guard err == ENOENT, createIfMissing else {
                if err == ENOENT {
                    throw CocoaError(.fileNoSuchFile)
                }
                if err == ELOOP {
                    throw CocoaError(.fileWriteNoPermission)
                }
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
            }
            let createMode = Int(enforceMode ?? 0o700)
            try FileManager.default.createDirectory(
                atPath: physPath,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: createMode]
            )
        } else if (preStat.st_mode & S_IFMT) != S_IFDIR || !isPermittedOwner(preStat.st_uid) {
            throw CocoaError(.fileWriteNoPermission)
        }

        let dirFD = open(physPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard dirFD >= 0 else {
            let err = errno
            if err == ENOENT {
                throw CocoaError(.fileNoSuchFile)
            }
            if err == ELOOP || err == ENOTDIR {
                throw CocoaError(.fileWriteNoPermission)
            }
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        var dirStat = stat()
        guard fstat(dirFD, &dirStat) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              isPermittedOwner(dirStat.st_uid) else {
            close(dirFD)
            throw CocoaError(.fileWriteNoPermission)
        }

        if let enforceMode, (dirStat.st_mode & 0o777) != enforceMode {
            guard fchmod(dirFD, enforceMode) == 0 else {
                let code = Int(errno)
                close(dirFD)
                throw NSError(domain: NSPOSIXErrorDomain, code: code)
            }
        }
        return dirFD
    }

    /// Reads an owned regular file up to `maxBytes` without following symlinks (`O_NOFOLLOW_ANY`).
    /// Returns `nil` strictly when `errno == ENOENT`.
    static func readOwnedRegularFile(
        at url: URL,
        maxBytes: Int,
        requireCurrentUID: Bool = true,
        tightenModeTo0600: Bool = false
    ) throws -> Data? {
        guard maxBytes > 0 else { throw CocoaError(.fileReadTooLarge) }
        let physPath = physicalSystemPath(url.path)
        let fd = open(physPath, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT {
                return nil
            }
            if errno == ELOOP {
                throw CocoaError(.fileReadNoPermission)
            }
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              (!requireCurrentUID || st.st_uid == getuid()) else {
            throw CocoaError(.fileReadNoPermission)
        }
        guard st.st_size >= 0, st.st_size <= Int64(maxBytes) else {
            throw CocoaError(.fileReadTooLarge)
        }
        if tightenModeTo0600 && st.st_uid == getuid() && (st.st_mode & 0o077) != 0 {
            _ = fchmod(fd, 0o600)
        }

        var result = Data()
        result.reserveCapacity(Int(min(st.st_size, Int64(maxBytes))))
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = buffer.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return 0 }
                return Darwin.read(fd, base, rawBuf.count)
            }
            if n > 0 {
                if result.count + n > maxBytes {
                    throw CocoaError(.fileReadTooLarge)
                }
                result.append(buffer, count: n)
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
        }
        return result
    }

    /// Atomically writes `data` to `url` inside an `O_NOFOLLOW_ANY`-verified directory descriptor with strict `mode`
    /// (`0600` by default) from file birth, refusing to overwrite symlinks, non-regular files, or foreign-owned targets.
    static func writeOwnedRegularFileAtomically(
        data: Data,
        to url: URL,
        mode: mode_t = 0o600,
        enforceSecureParentMode: mode_t? = 0o700,
        createParentIfMissing: Bool = true,
        allowRootOwnedParent: Bool = false
    ) throws {
        let parentURL = url.deletingLastPathComponent()
        let fileName = url.lastPathComponent
        guard !fileName.isEmpty, fileName != ".", fileName != "..", !fileName.contains("/") else {
            throw CocoaError(.fileWriteInvalidFileName)
        }

        let dirFD = try openVerifiedOwnedDirectory(
            at: parentURL,
            createIfMissing: createParentIfMissing,
            enforceMode: enforceSecureParentMode,
            allowRootOwnedParent: allowRootOwnedParent
        )
        defer { close(dirFD) }

        var existingStat = stat()
        if fstatat(dirFD, fileName, &existingStat, AT_SYMLINK_NOFOLLOW) == 0 {
            guard (existingStat.st_mode & S_IFMT) == S_IFREG,
                  existingStat.st_uid == getuid() else {
                throw CocoaError(.fileWriteNoPermission)
            }
        } else if errno != ENOENT {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        let tmpName = ".\(fileName).tmp-\(UUID().uuidString)"
        let tmpFD = openat(
            dirFD,
            tmpName,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            mode
        )
        guard tmpFD >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var tmpClosed = false

        do {
            guard fchmod(tmpFD, mode) == 0 else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            try data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var written = 0
                while written < rawBuf.count {
                    let n = Darwin.write(tmpFD, base.advanced(by: written), rawBuf.count - written)
                    if n > 0 {
                        written += n
                    } else if n < 0 && errno == EINTR {
                        continue
                    } else {
                        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                    }
                }
            }
            _ = fsync(tmpFD)
            close(tmpFD)
            tmpClosed = true

            guard renameat(dirFD, tmpName, dirFD, fileName) == 0 else {
                let code = Int(errno)
                _ = unlinkat(dirFD, tmpName, 0)
                throw NSError(domain: NSPOSIXErrorDomain, code: code)
            }
        } catch {
            if !tmpClosed {
                close(tmpFD)
            }
            _ = unlinkat(dirFD, tmpName, 0)
            throw error
        }
    }

    /// Removes an owned regular file inside an `O_NOFOLLOW_ANY`-verified parent directory without traversing symlinks.
    static func unlinkOwnedRegularFileIfPresent(at url: URL) throws {
        let parentURL = url.deletingLastPathComponent()
        let fileName = url.lastPathComponent
        guard !fileName.isEmpty, fileName != ".", fileName != "..", !fileName.contains("/") else {
            throw CocoaError(.fileWriteInvalidFileName)
        }
        let physParent = physicalSystemPath(parentURL.path)
        var parentStat = stat()
        if lstat(physParent, &parentStat) != 0 && errno == ENOENT {
            return
        }
        let dirFD = try openVerifiedOwnedDirectory(
            at: parentURL,
            createIfMissing: false,
            enforceMode: nil
        )
        defer { close(dirFD) }

        var targetStat = stat()
        if fstatat(dirFD, fileName, &targetStat, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT { return }
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        guard (targetStat.st_mode & S_IFMT) == S_IFREG,
              targetStat.st_uid == getuid() else {
            throw CocoaError(.fileWriteNoPermission)
        }
        guard unlinkat(dirFD, fileName, 0) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
    }
}

struct ActivityHistory: Codable, Sendable {
    var events: [AccessEvent]
    var markers: [ActivityMarker]
    var viewedVaultAlertID: UUID?
    var resolvedIncidentEvents: [UUID: Date]?
    var recoveryChecks: [UUID: Set<String>]?
}

struct ActivityHistoryStore: Sendable {
    private static let maxEncryptedHistoryBytes = 32 * 1024 * 1024

    private let url: URL
    private let key: SymmetricKey
    private let queue = DispatchQueue(label: "pro.thieftblock.activity-history", qos: .utility)

    init(url: URL, configurationKey: SymmetricKey) {
        self.url = url
        self.key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: configurationKey,
            info: Data("ThieftBlock Activity History v1".utf8),
            outputByteCount: 32
        )
    }

    func load() throws -> ActivityHistory? {
        guard let rawData = try SecureFileIO.readOwnedRegularFile(
            at: url,
            maxBytes: Self.maxEncryptedHistoryBytes,
            requireCurrentUID: true,
            tightenModeTo0600: true
        ) else {
            return nil
        }
        let sealed = try AES.GCM.SealedBox(combined: rawData)
        return try JSONDecoder().decode(ActivityHistory.self, from: AES.GCM.open(sealed, using: key))
    }

    func save(_ history: ActivityHistory, completion: @escaping @Sendable (Result<Void, Error>) -> Void) {
        queue.async {
            completion(Result { try write(history) })
        }
    }

    func flush(_ history: ActivityHistory) throws {
        try queue.sync { try write(history) }
    }

    private func write(_ history: ActivityHistory) throws {
        let data = try JSONEncoder().encode(history)
        let sealed = try AES.GCM.seal(data, using: key)
        guard let combined = sealed.combined else { throw CocoaError(.fileWriteUnknown) }
        try SecureFileIO.writeOwnedRegularFileAtomically(
            data: combined,
            to: url,
            mode: 0o600,
            enforceSecureParentMode: 0o700
        )
    }
}
