import Darwin
import Foundation

// MARK: - Transfer Destination, Confidence & Delivery State Models

public enum TransferDestinationKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case removableMedia = "removableMedia"
    case networkShare = "networkShare"
    case cloudSyncFolder = "cloudSyncFolder"
    case systemBackup = "systemBackup"

    public var id: String { rawValue }

    public var symbolName: String {
        switch self {
        case .removableMedia: return "externaldrive.fill.badge.arrow.right"
        case .networkShare: return "externaldrive.connected.to.line.below.fill"
        case .cloudSyncFolder: return "icloud.and.arrow.up.fill"
        case .systemBackup: return "clock.arrow.circlepath"
        }
    }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .removableMedia:
            return L10n.tr("Removable Media", "Nośnik wymienny", lang: lang)
        case .networkShare:
            return L10n.tr("Network Share", "Udział sieciowy", lang: lang)
        case .cloudSyncFolder:
            return L10n.tr("Cloud Sync Folder", "Katalog synchronizacji", lang: lang)
        case .systemBackup:
            return L10n.tr("System Backup", "Kopia zapasowa systemu", lang: lang)
        }
    }
}

public enum TransferConfidence: String, Codable, CaseIterable, Comparable, Sendable {
    case low = "low"
    case medium = "medium"
    case high = "high"

    private var rank: Int {
        switch self {
        case .low: return 0
        case .medium: return 1
        case .high: return 2
        }
    }

    public static func < (lhs: TransferConfidence, rhs: TransferConfidence) -> Bool {
        lhs.rank < rhs.rank
    }

    public func localizedBadge(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .high: return L10n.tr("High confidence", "Wysoka pewność", lang: lang)
        case .medium: return L10n.tr("Medium confidence", "Średnia pewność", lang: lang)
        case .low: return L10n.tr("Low confidence", "Niska pewność", lang: lang)
        }
    }
}

public enum TransferEvidenceBasis: String, Codable, Equatable, Sendable {
    case explicitCommandOperands = "explicitCommandOperands"
    case matchedOpenDescriptors = "matchedOpenDescriptors"
    case concurrentWriteDescriptor = "concurrentWriteDescriptor"

    public func localizedExplanation(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .explicitCommandOperands:
            return L10n.tr(
                "Command arguments explicitly reference both the protected source and destination",
                "Argumenty polecenia wskazują wprost źródło chronione oraz lokalizację docelową",
                lang: lang
            )
        case .matchedOpenDescriptors:
            return L10n.tr(
                "Process holds an open source descriptor and a matching writable destination descriptor",
                "Proces utrzymuje otwarty deskryptor źródła i pasujący deskryptor zapisu w miejscu docelowym",
                lang: lang
            )
        case .concurrentWriteDescriptor:
            return L10n.tr(
                "Process holds an open secret descriptor and a concurrent writable destination descriptor (data flow unconfirmed)",
                "Proces utrzymuje otwarty deskryptor sekretu oraz równoległy deskryptor zapisu (przepływ danych niepotwierdzony)",
                lang: lang
            )
        }
    }
}

public enum TransferDeliveryState: String, Codable, Equatable, Sendable {
    case commandIntentOnly = "commandIntentOnly"
    case localRemovableWriteObserved = "localRemovableWriteObserved"
    case mountedShareWriteObserved = "mountedShareWriteObserved"
    case localSyncFolderWriteUnconfirmedUpload = "localSyncFolderWriteUnconfirmedUpload"

    public func localizedExplanation(
        destinationKind: TransferDestinationKind,
        lang: ResolvedLanguage = L10n.current
    ) -> String {
        switch self {
        case .commandIntentOnly:
            if destinationKind == .cloudSyncFolder {
                return L10n.tr(
                    "Command targets local sync folder; neither local write nor remote upload is confirmed",
                    "Polecenie wskazuje lokalny katalog synchronizacji; nie potwierdzono zapisu ani wysłania w chmurę",
                    lang: lang
                )
            }
            return L10n.tr(
                "Command intent observed; destination write completion is not confirmed",
                "Zaobserwowano zamiar polecenia; ukończenie zapisu docelowego nie jest potwierdzone",
                lang: lang
            )
        case .localRemovableWriteObserved:
            return L10n.tr(
                "Writable file descriptor observed on local removable volume",
                "Zaobserwowano otwarty deskryptor zapisu na lokalnym nośniku wymiennym",
                lang: lang
            )
        case .mountedShareWriteObserved:
            return L10n.tr(
                "Writable file descriptor observed on mounted network share",
                "Zaobserwowano otwarty deskryptor zapisu na zamontowanym udziale sieciowym",
                lang: lang
            )
        case .localSyncFolderWriteUnconfirmedUpload:
            return L10n.tr(
                "Local sync-folder file open for writing; neither a write nor a remote upload is confirmed",
                "Plik w lokalnym katalogu synchronizacji otwarto do zapisu; nie potwierdzono zapisu ani wysłania do chmury",
                lang: lang
            )
        }
    }
}

public struct ApprovedTransferDrive: Codable, Identifiable, Equatable, Sendable {
    /// Filesystem volume UUID. Mount paths and transient filesystem IDs are not approval identities.
    public var id: String
    public var displayName: String
    public var lastMountPath: String
    public var filesystemType: String?
    public var addedAt: Date

    public init(
        id: String,
        displayName: String,
        lastMountPath: String,
        filesystemType: String? = nil,
        addedAt: Date = Date()
    ) {
        self.id = id
        self.displayName = displayName
        self.lastMountPath = lastMountPath
        self.filesystemType = filesystemType
        self.addedAt = addedAt
    }
}

public struct DetectedTransferDestination: Identifiable, Equatable, Sendable {
    public var id: String
    public var rootPath: String
    public var displayName: String
    public var kind: TransferDestinationKind
    public var providerOrFilesystem: String?
    public var volumeIdentifier: String?
    public var isMounted: Bool
    public var syncOwnerBundlePrefixes: [String]

    public init(
        id: String,
        rootPath: String,
        displayName: String,
        kind: TransferDestinationKind,
        providerOrFilesystem: String? = nil,
        volumeIdentifier: String? = nil,
        isMounted: Bool = true,
        syncOwnerBundlePrefixes: [String] = []
    ) {
        self.id = id
        self.rootPath = rootPath
        self.displayName = displayName
        self.kind = kind
        self.providerOrFilesystem = providerOrFilesystem
        self.volumeIdentifier = volumeIdentifier
        self.isMounted = isMounted
        self.syncOwnerBundlePrefixes = syncOwnerBundlePrefixes
    }
}

public struct TransferObservation: Codable, Equatable, Sendable {
    public var sourcePath: String
    public var sourceVaultID: String
    public var sourceVaultName: String
    public var destinationPath: String
    public var destinationRootPath: String
    public var destinationLabel: String
    public var destinationKind: TransferDestinationKind
    public var providerOrFilesystem: String?
    public var volumeIdentifier: String?
    public var isApprovedDestination: Bool
    public var confidence: TransferConfidence
    public var evidenceBasis: TransferEvidenceBasis
    public var deliveryState: TransferDeliveryState

    public init(
        sourcePath: String,
        sourceVaultID: String,
        sourceVaultName: String,
        destinationPath: String,
        destinationRootPath: String,
        destinationLabel: String,
        destinationKind: TransferDestinationKind,
        providerOrFilesystem: String? = nil,
        volumeIdentifier: String? = nil,
        isApprovedDestination: Bool = false,
        confidence: TransferConfidence,
        evidenceBasis: TransferEvidenceBasis,
        deliveryState: TransferDeliveryState
    ) {
        self.sourcePath = sourcePath
        self.sourceVaultID = sourceVaultID
        self.sourceVaultName = sourceVaultName
        self.destinationPath = destinationPath
        self.destinationRootPath = destinationRootPath
        self.destinationLabel = destinationLabel
        self.destinationKind = destinationKind
        self.providerOrFilesystem = providerOrFilesystem
        self.volumeIdentifier = volumeIdentifier
        self.isApprovedDestination = isApprovedDestination
        self.confidence = confidence
        self.evidenceBasis = evidenceBasis
        self.deliveryState = deliveryState
    }

    public func destinationDisplayTitle(lang: ResolvedLanguage = L10n.current) -> String {
        var parts = [destinationLabel, destinationKind.localizedTitle(lang: lang)]
        if let meta = providerOrFilesystem, !meta.isEmpty,
           meta.caseInsensitiveCompare(destinationLabel) != .orderedSame {
            parts.append(meta)
        }
        if isApprovedDestination {
            parts.append(L10n.tr("Approved drive", "Zatwierdzony dysk", lang: lang))
        }
        return parts.joined(separator: " · ")
    }

    public func compactRowBadge(lang: ResolvedLanguage = L10n.current) -> String {
        let syncNote = destinationKind == .cloudSyncFolder
            ? L10n.tr("local sync folder", "lokalny katalog synchronizacji", lang: lang)
            : destinationKind.localizedTitle(lang: lang)
        let approvedSuffix = isApprovedDestination
            ? " · " + L10n.tr("approved", "zatwierdzony", lang: lang)
            : ""
        return "→ \(destinationLabel) (\(syncNote) · \(confidence.localizedBadge(lang: lang))\(approvedSuffix))"
    }

    public func isDestinationCurrentlyConnected(in snapshot: TransferDestinationSnapshot) -> Bool {
        if destinationKind == .cloudSyncFolder {
            return true
        }
        if let volID = volumeIdentifier {
            return snapshot.mountedVolumeIDs.contains(volID)
        }
        return snapshot.mountedRootPaths.contains(destinationRootPath)
    }
}

// MARK: - Immutable Zero-Polling Destination Index Snapshot

public struct TransferDestinationSnapshot: Equatable, Sendable {
    /// Sorted longest-`rootPath`-first so the most specific mount or sync container wins in `O(k)`.
    public let destinations: [DetectedTransferDestination]
    public let approvedDriveIDs: Set<String>
    public let homeDirectory: String
    /// Compact deduplicated UTF-8 byte prefixes for zero-allocation C-stack `FWRITE` vnode filtering.
    public let cPrefixes: [[UInt8]]
    public let mountedVolumeIDs: Set<String>
    public let mountedRootPaths: Set<String>

    private let cloudStoragePrefix: String
    private let directoryPrefixes: [String]

    public init(
        destinations: [DetectedTransferDestination],
        approvedDriveIDs: Set<String> = [],
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) {
        let normHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: homeDirectory)
        self.homeDirectory = normHome
        self.cloudStoragePrefix = "\(normHome)/Library/CloudStorage"
        self.approvedDriveIDs = approvedDriveIDs

        var normalizedList: [DetectedTransferDestination] = []
        normalizedList.reserveCapacity(destinations.count)
        var volIDs = Set<String>()
        var rootPaths = Set<String>()

        for var item in destinations {
            item.rootPath = TransferAuditEngine.normalizeDestinationPath(item.rootPath, homeDirectory: normHome)
            guard !item.rootPath.isEmpty, item.rootPath != "/" else { continue }
            normalizedList.append(item)
            if item.isMounted && item.kind != .cloudSyncFolder {
                rootPaths.insert(item.rootPath)
                if let vid = item.volumeIdentifier, !vid.isEmpty {
                    volIDs.insert(vid)
                }
            }
        }
        normalizedList.sort { $0.rootPath.utf8.count > $1.rootPath.utf8.count }
        self.destinations = normalizedList
        self.directoryPrefixes = normalizedList.map { $0.rootPath + "/" }
        self.mountedVolumeIDs = volIDs
        self.mountedRootPaths = rootPaths
        self.cPrefixes = Self.buildCompactCPrefixes(destinations: normalizedList, cloudStoragePrefix: self.cloudStoragePrefix)
    }

    public func withApprovedDriveIDs(_ ids: Set<String>) -> TransferDestinationSnapshot {
        TransferDestinationSnapshot(
            destinations: destinations,
            approvedDriveIDs: ids,
            homeDirectory: homeDirectory
        )
    }

    public func isApproved(_ destination: DetectedTransferDestination) -> Bool {
        guard destination.kind == .removableMedia,
              let vid = destination.volumeIdentifier, !vid.isEmpty else { return false }
        return approvedDriveIDs.contains(vid)
    }

    /// Pure in-memory `O(k)` destination classification with ZERO filesystem syscalls (never touches potentially hung SMB/USB mounts).
    public func classify(path rawPath: String) -> DetectedTransferDestination? {
        let norm = TransferAuditEngine.normalizeDestinationPath(rawPath, homeDirectory: homeDirectory)
        return classifyNormalized(norm)
    }

    func classifyNormalized(_ norm: String) -> DetectedTransferDestination? {
        guard !norm.isEmpty, norm.utf8.first == UInt8(ascii: "/") else { return nil }

        for index in destinations.indices {
            if norm.hasPrefix(directoryPrefixes[index]) || norm == destinations[index].rootPath {
                return destinations[index]
            }
        }

        // Dynamic fallback for newly created `~/Library/CloudStorage/<ProviderFolder>/...` directories
        // that appeared after the last snapshot build: zero disk I/O needed!
        let prefixWithSlash = cloudStoragePrefix + "/"
        if norm.hasPrefix(prefixWithSlash) {
            let remainder = norm.dropFirst(prefixWithSlash.count)
            let folderName = String(remainder.prefix { $0 != "/" })
            if !folderName.isEmpty, !folderName.hasPrefix(".") {
                let root = prefixWithSlash + folderName
                let meta = Self.inferCloudProvider(fromFolderName: folderName)
                return DetectedTransferDestination(
                    id: "sync:\(root)",
                    rootPath: root,
                    displayName: meta.providerName,
                    kind: .cloudSyncFolder,
                    providerOrFilesystem: meta.providerName,
                    volumeIdentifier: nil,
                    isMounted: true,
                    syncOwnerBundlePrefixes: meta.bundlePrefixes
                )
            }
        }

        return nil
    }

    private static func buildCompactCPrefixes(
        destinations: [DetectedTransferDestination],
        cloudStoragePrefix: String
    ) -> [[UInt8]] {
        let mobileDocsPrefix = (cloudStoragePrefix as NSString).deletingLastPathComponent + "/Mobile Documents"
        var rawStrings: [String] = ["/Volumes", cloudStoragePrefix, mobileDocsPrefix]
        for dest in destinations {
            var p = dest.rootPath
            // Collapse sibling volume mounts under any `<parent>/Volumes/<MountName>` root into a single `<parent>/Volumes` C prefix
            let parent = (p as NSString).deletingLastPathComponent
            if ProcessInspector.fastLastPathComponent(parent) == "Volumes" {
                p = parent
            }
            if rawStrings.contains(where: { PolicyEngine.pathMatchesVaultPrefix(p, vaultPrefix: $0) }) {
                continue
            }
            rawStrings.removeAll { PolicyEngine.pathMatchesVaultPrefix($0, vaultPrefix: p) }
            rawStrings.append(p)
        }
        var bytes: [[UInt8]] = []
        bytes.reserveCapacity(rawStrings.count + 2)
        for s in rawStrings where !s.isEmpty {
            bytes.append(Array(s.utf8))
            if s.hasPrefix("/var/") || s.hasPrefix("/tmp/") {
                bytes.append(Array(("/private" + s).utf8))
            }
        }
        return bytes
    }

    // MARK: - Background host discovery

    public static func discoverHost(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path,
        approvedDriveIDs: Set<String> = []
    ) -> TransferDestinationSnapshot {
        let normHome = PolicyEngine.normalizePath(homeDirectory, homeDirectory: homeDirectory)
        let realUserHome = PolicyEngine.normalizePath(
            FileManager.default.homeDirectoryForCurrentUser.path,
            homeDirectory: FileManager.default.homeDirectoryForCurrentUser.path
        )
        let isRealHostHome = (normHome == realUserHome)
        var discovered: [DetectedTransferDestination] = []

        // 1. Discover known cloud sync directories under `homeDirectory`
        discovered.append(contentsOf: discoverCloudSyncFolders(homeDirectory: normHome))

        // 2. Discover live removable drives, network shares, and Time Machine backup volumes via `getfsstat(MNT_NOWAIT)`
        //    (Skip host-wide `/Volumes` enumeration when running in an isolated tempHome XCTest sandbox)
        if isRealHostHome {
            discovered.append(contentsOf: discoverMountedVolumesNonBlocking())
        }

        return TransferDestinationSnapshot(
            destinations: discovered,
            approvedDriveIDs: approvedDriveIDs,
            homeDirectory: normHome
        )
    }

    public static func discoverCloudSyncFolders(homeDirectory normHome: String) -> [DetectedTransferDestination] {
        let fm = FileManager.default
        var results: [DetectedTransferDestination] = []
        var seenRoots = Set<String>()

        func addSync(root: String, provider: String, bundles: [String]) {
            let normRoot = TransferAuditEngine.normalizeDestinationPath(root, homeDirectory: normHome)
            guard seenRoots.insert(normRoot).inserted else { return }
            results.append(
                DetectedTransferDestination(
                    id: "sync:\(normRoot)",
                    rootPath: normRoot,
                    displayName: provider,
                    kind: .cloudSyncFolder,
                    providerOrFilesystem: provider,
                    volumeIdentifier: nil,
                    isMounted: true,
                    syncOwnerBundlePrefixes: bundles
                )
            )
        }

        // iCloud Drive (`~/Library/Mobile Documents/com~apple~CloudDocs` & app iCloud containers)
        let mobileDocs = "\(normHome)/Library/Mobile Documents"
        let cloudDocs = "\(mobileDocs)/com~apple~CloudDocs"
        let iCloudBundles = ["com.apple.bird", "com.apple.cloudd", "com.apple.FileProvider", "com.apple.iCloudDrive"]
        if fm.fileExists(atPath: cloudDocs) {
            addSync(root: cloudDocs, provider: "iCloud Drive", bundles: iCloudBundles)
        }
        if fm.fileExists(atPath: mobileDocs) {
            addSync(root: mobileDocs, provider: "iCloud Drive", bundles: iCloudBundles)
        }

        // macOS FileProvider `~/Library/CloudStorage/<Provider>`
        let cloudStorage = "\(normHome)/Library/CloudStorage"
        if let entries = try? fm.contentsOfDirectory(atPath: cloudStorage) {
            for entry in entries where !entry.hasPrefix(".") {
                let full = "\(cloudStorage)/\(entry)"
                let meta = inferCloudProvider(fromFolderName: entry)
                addSync(root: full, provider: meta.providerName, bundles: meta.bundlePrefixes)
            }
        }

        // Classic home sync folders (only registered if present on disk to keep prefix list minimal)
        let classicCandidates: [(folder: String, provider: String, bundles: [String])] = [
            ("Dropbox", "Dropbox", ["com.getdropbox."]),
            ("Google Drive", "Google Drive", ["com.google.drivefs"]),
            ("OneDrive", "OneDrive", ["com.microsoft.OneDrive"]),
            ("Box", "Box", ["com.box.desktop"]),
            ("Box Sync", "Box", ["com.box.desktop"]),
            ("MEGA", "MEGA", ["mega.mac"]),
            ("Nextcloud", "Nextcloud", ["com.nextcloud.desktopclient"]),
            ("ownCloud", "ownCloud", ["com.owncloud.desktopclient"]),
            ("Proton Drive", "Proton Drive", ["ch.protonmail.drive"]),
            ("pCloud Drive", "pCloud", ["com.pcloud.pcloud"]),
            ("Tresorit", "Tresorit", ["com.tresorit."]),
            ("Sync", "Sync.com", ["com.sync.desktop"])
        ]
        for item in classicCandidates {
            let candidatePath = "\(normHome)/\(item.folder)"
            if fm.fileExists(atPath: candidatePath) {
                addSync(root: candidatePath, provider: item.provider, bundles: item.bundles)
            }
        }

        return results
    }

    private static let networkFilesystemTypes: Set<String> = [
        "smbfs", "nfs", "afpfs", "webdav", "cifs", "ftp", "sshfs"
    ]

    private static let ignoredVirtualFilesystemTypes: Set<String> = [
        "devfs", "autofs", "mtmfs", "procfs", "fdesc", "nullfs", "lifs"
    ]

    public static func discoverMountedVolumesNonBlocking() -> [DetectedTransferDestination] {
        // `MNT_NOWAIT` reads cached kernel mount entries without issuing blocking I/O to unresponsive SMB/NFS/USB devices.
        let count = getfsstat(nil, 0, MNT_NOWAIT)
        guard count > 0 else { return [] }
        let capacity = Int(count) + 8
        var emptyMount = statfs()
        memset(&emptyMount, 0, MemoryLayout<statfs>.size)
        var mounts = Array(repeating: emptyMount, count: capacity)
        let bufBytes = Int32(capacity * MemoryLayout<statfs>.stride)
        let actual = mounts.withUnsafeMutableBufferPointer { buf in
            getfsstat(buf.baseAddress, bufBytes, MNT_NOWAIT)
        }
        guard actual > 0 else { return [] }

        var results: [DetectedTransferDestination] = []
        let keys: Set<URLResourceKey> = [
            .volumeNameKey,
            .volumeUUIDStringKey,
            .volumeIsRemovableKey,
            .volumeIsEjectableKey,
            .volumeIsInternalKey,
            .volumeIsLocalKey
        ]

        for idx in 0..<Int(min(actual, Int32(capacity))) {
            let entry = mounts[idx]
            let mountOn = withUnsafePointer(to: entry.f_mntonname) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) }
            }
            let fsType = withUnsafePointer(to: entry.f_fstypename) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MFSTYPENAMELEN)) { String(cString: $0) }
            }.lowercased()
            let mountFrom = withUnsafePointer(to: entry.f_mntfromname) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) }
            }

            guard !mountOn.isEmpty,
                  mountOn != "/",
                  !ignoredVirtualFilesystemTypes.contains(fsType),
                  !mountOn.hasPrefix("/System/"),
                  !mountOn.hasPrefix("/private/"),
                  !mountOn.hasPrefix("/dev"),
                  !mountOn.hasPrefix("/Library/") else {
                continue
            }

            if mountOn.hasPrefix(PolicyEngine.localSnapshotsRoot) || mountOn.hasPrefix("/Volumes/.timemachine") {
                results.append(
                    DetectedTransferDestination(
                        id: "backup:\(mountOn)",
                        rootPath: mountOn,
                        displayName: "Time Machine",
                        kind: .systemBackup,
                        providerOrFilesystem: fsType.uppercased(),
                        volumeIdentifier: nil,
                        isMounted: true
                    )
                )
                continue
            }

            let isLocalFlag = (entry.f_flags & UInt32(MNT_LOCAL)) != 0
            let isNetworkFS = !isLocalFlag || networkFilesystemTypes.contains(fsType)

            if isNetworkFS {
                let display = ProcessInspector.fastLastPathComponent(mountOn)
                let proto = fsType.uppercased()
                let sanitizedRemote = sanitizeMountSource(mountFrom)
                let meta = sanitizedRemote.isEmpty ? proto : "\(proto) (\(sanitizedRemote))"
                results.append(
                    DetectedTransferDestination(
                        id: "net:\(mountOn)",
                        rootPath: mountOn,
                        displayName: display.isEmpty ? mountOn : display,
                        kind: .networkShare,
                        providerOrFilesystem: meta,
                        volumeIdentifier: nil,
                        isMounted: true
                    )
                )
                continue
            }

            // Local mounted volume (typically `/Volumes/<ExternalDrive>`)
            guard mountOn.hasPrefix("/Volumes/") else { continue }
            let baseName = ProcessInspector.fastLastPathComponent(mountOn)
            // Skip ThieftBlock's own temporary verified DMG verification mount if active
            if baseName.lowercased().hasPrefix("thieftblock") && (entry.f_flags & UInt32(MNT_RDONLY)) != 0 {
                continue
            }

            let url = URL(fileURLWithPath: mountOn, isDirectory: true)
            let values = try? url.resourceValues(forKeys: keys)
            let isRemovable = values?.volumeIsRemovable ?? false
            let isEjectable = values?.volumeIsEjectable ?? false
            let isInternal = values?.volumeIsInternal ?? true
            let isExternalFS = ["exfat", "msdos", "ntfs", "udf"].contains(fsType)

            // Check if this external volume is a dedicated Time Machine backup disk
            if FileManager.default.fileExists(atPath: "\(mountOn)/Backups.backupdb")
                || baseName.lowercased().contains("time machine") {
                let volUUID = values?.volumeUUIDString
                results.append(
                    DetectedTransferDestination(
                        id: volUUID ?? "backup:\(mountOn)",
                        rootPath: mountOn,
                        displayName: values?.volumeName ?? baseName,
                        kind: .systemBackup,
                        providerOrFilesystem: fsType.uppercased(),
                        volumeIdentifier: volUUID,
                        isMounted: true
                    )
                )
                continue
            }

            guard isRemovable || isEjectable || !isInternal || isExternalFS else {
                continue
            }

            let volUUID = values?.volumeUUIDString
            let fsidKey = "fsid:\(entry.f_fsid.val.0):\(entry.f_fsid.val.1):\(baseName)"
            let stableID = volUUID.flatMap { $0.isEmpty ? nil : $0 }
            results.append(
                DetectedTransferDestination(
                    id: stableID ?? fsidKey,
                    rootPath: mountOn,
                    displayName: values?.volumeName ?? baseName,
                    kind: .removableMedia,
                    providerOrFilesystem: fsType.uppercased(),
                    volumeIdentifier: stableID,
                    isMounted: true
                )
            )
        }

        return results
    }

    /// Strips any embedded `user@` or `user:password@` credentials from `statfs.f_mntfromname` (e.g. `//alice:secret@nas.local/share`).
    public static func sanitizeMountSource(_ rawSource: String) -> String {
        let trimmed = rawSource.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("/dev/") else { return "" }
        if let atIdx = trimmed.lastIndex(of: "@") {
            let prefixScheme: String
            if let schemeRange = trimmed.range(of: "://"), schemeRange.upperBound <= atIdx {
                prefixScheme = String(trimmed[..<schemeRange.upperBound])
            } else if trimmed.hasPrefix("//") {
                prefixScheme = "//"
            } else {
                prefixScheme = ""
            }
            return prefixScheme + String(trimmed[trimmed.index(after: atIdx)...])
        }
        return trimmed
    }

    public static func inferCloudProvider(fromFolderName rawFolder: String) -> (providerName: String, bundlePrefixes: [String]) {
        let lower = rawFolder.lowercased()
        if lower.hasPrefix("dropbox") {
            return ("Dropbox", ["com.getdropbox."])
        }
        if lower.hasPrefix("googledrive") || lower.hasPrefix("google drive") {
            return ("Google Drive", ["com.google.drivefs"])
        }
        if lower.hasPrefix("onedrive") {
            return ("OneDrive", ["com.microsoft.OneDrive"])
        }
        if lower.hasPrefix("box") {
            return ("Box", ["com.box.desktop"])
        }
        if lower.hasPrefix("protondrive") || lower.hasPrefix("proton drive") {
            return ("Proton Drive", ["ch.protonmail.drive"])
        }
        if lower.hasPrefix("nextcloud") {
            return ("Nextcloud", ["com.nextcloud.desktopclient"])
        }
        if lower.hasPrefix("owncloud") {
            return ("ownCloud", ["com.owncloud.desktopclient"])
        }
        if lower.hasPrefix("pcloud") {
            return ("pCloud", ["com.pcloud.pcloud"])
        }
        if lower.hasPrefix("tresorit") {
            return ("Tresorit", ["com.tresorit."])
        }
        if lower.hasPrefix("mega") {
            return ("MEGA", ["mega.mac"])
        }
        if lower.hasPrefix("icloud") || lower.contains("clouddocs") {
            return ("iCloud Drive", ["com.apple.bird", "com.apple.cloudd", "com.apple.FileProvider"])
        }
        let cleaned = rawFolder.split(separator: "-", maxSplits: 1).first.map(String.init) ?? rawFolder
        return (cleaned, [])
    }
}

// MARK: - Low-Overhead Transfer Evidence & False-Positive Filter Engine

public enum TransferAuditEngine {
    private static let positionalCopyTools: Set<String> = [
        "cp", "gcp", "mv", "gmv", "ditto", "install", "rsync", "scp", "rclone"
    ]

    private static let archiveOutputTools: Set<String> = [
        "tar", "bsdtar", "gtar", "zip", "7z", "7za", "7zr", "hdiutil"
    ]

    private static let inlineShellNames: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh", "fish"
    ]

    /// Generic basenames that are too common across unrelated files to use loose prefix-stem matching.
    private static let genericCommonStems: Set<String> = [
        "config", "data", "default", "cache", "index", "main", "info", "settings", "preferences", "local", "state", "db"
    ]

    /// Normalizes a destination path **without** stripping `/Volumes/...` (unlike `PolicyEngine.vaultVolumePath`, which maps
    /// Time Machine snapshot paths back onto `/`), without Objective-C `NSCharacterSet` bridging on clean POSIX paths,
    /// and without issuing blocking `realpath()` calls against external/network mounts.
    public static func normalizeDestinationPath(_ rawPath: String, homeDirectory: String) -> String {
        guard !rawPath.isEmpty else { return "" }
        let utf8 = rawPath.utf8
        let needsTrim: Bool = {
            guard let first = utf8.first, let last = utf8.last else { return false }
            return first <= 32 || last <= 32
        }()
        var path = needsTrim ? rawPath.trimmingCharacters(in: .whitespacesAndNewlines) : rawPath
        guard !path.isEmpty else { return "" }

        let firstByte = path.utf8.first!
        if firstByte == UInt8(ascii: "~") {
            if path == "~" {
                path = homeDirectory
            } else if path.hasPrefix("~/") {
                path = homeDirectory + String(path.dropFirst(1))
            }
        } else if firstByte == UInt8(ascii: "$") {
            if path.hasPrefix("$HOME/") {
                path = homeDirectory + String(path.dropFirst("$HOME".count))
            } else if path.hasPrefix("${HOME}/") {
                path = homeDirectory + String(path.dropFirst("${HOME}".count))
            }
        }

        if path.utf8.count > 9 {
            if path.hasPrefix("/private/") {
                if path.hasPrefix("/private/var/") {
                    path = "/var/" + String(path.dropFirst("/private/var/".count))
                } else if path.hasPrefix("/private/tmp/") {
                    path = "/tmp/" + String(path.dropFirst("/private/tmp/".count))
                } else if path == "/private/tmp" {
                    path = "/tmp"
                }
            } else if path.hasPrefix("/System/Volumes/Data/") {
                path = String(path.dropFirst("/System/Volumes/Data".count))
            }
        }

        if path.contains("/.") || path.contains("//") {
            let isAbs = path.utf8.first == UInt8(ascii: "/")
            var stack: [Substring] = []
            for part in path.split(separator: "/", omittingEmptySubsequences: true) {
                if part == "." {
                    continue
                } else if part == ".." {
                    if !stack.isEmpty { stack.removeLast() }
                } else {
                    stack.append(part)
                }
            }
            path = (isAbs ? "/" : "") + stack.joined(separator: "/")
        } else {
            while path.utf8.count > 1 && path.utf8.last == UInt8(ascii: "/") {
                path.removeLast()
            }
        }
        return path
    }

    public static func mayContainCommandTransferIntent(processName: String, arguments: [String]) -> Bool {
        guard arguments.count >= 2 else { return false }
        let lower = processName.lowercased()
        if positionalCopyTools.contains(lower) || archiveOutputTools.contains(lower) || lower == "dd" {
            return true
        }
        if inlineShellNames.contains(lower) && arguments.contains("-c") {
            return arguments.contains { $0.contains(">") || $0.contains("/Volumes/") || $0.contains("CloudStorage") || $0.contains("Mobile Documents") || $0.contains("Dropbox") || $0.contains("OneDrive") }
        }
        return false
    }

    // MARK: - 1. Command-Line (`EVFILT_PROC`) Explicit Source -> Destination Evidence

    public static func detectCommandTransfer(
        actor: ProcessInfoRecord,
        sourcePath: String,
        vault: ProtectedVault,
        cwd: String?,
        snapshot: TransferDestinationSnapshot,
        homeDirectory: String
    ) -> TransferObservation? {
        guard actor.arguments.count >= 2 else { return nil }
        let normHome = snapshot.homeDirectory
        let normSource = sourcePath.hasPrefix("/") && !sourcePath.contains("/.") && !sourcePath.hasPrefix("/private/") && !sourcePath.hasPrefix("/System/Volumes/")
            ? sourcePath
            : PolicyEngine.normalizePath(sourcePath, homeDirectory: normHome)

        let candidateDests = extractCommandDestinationPaths(
            processName: actor.processName,
            arguments: actor.arguments,
            source: normSource,
            cwd: cwd,
            homeDirectory: normHome
        )
        guard !candidateDests.isEmpty else { return nil }

        for normDest in candidateDests {
            guard !normDest.isEmpty, normDest != normSource else { continue }
            guard let destination = snapshot.classifyNormalized(normDest) else { continue }
            if shouldIgnoreAsBackupOrRoutineSync(
                actor: actor,
                vault: vault,
                sourcePath: normSource,
                destination: destination
            ) {
                continue
            }
            // Do not report intra-root operations where the source vault itself lives inside the exact same sync root
            if PolicyEngine.pathMatchesVaultPrefix(normSource, vaultPrefix: destination.rootPath) {
                continue
            }

            return TransferObservation(
                sourcePath: normSource,
                sourceVaultID: vault.id,
                sourceVaultName: vault.name,
                destinationPath: normDest,
                destinationRootPath: destination.rootPath,
                destinationLabel: destination.displayName,
                destinationKind: destination.kind,
                providerOrFilesystem: destination.providerOrFilesystem,
                volumeIdentifier: destination.volumeIdentifier,
                isApprovedDestination: snapshot.isApproved(destination),
                confidence: .high,
                evidenceBasis: .explicitCommandOperands,
                deliveryState: .commandIntentOnly
            )
        }
        return nil
    }

    // MARK: - 2. Open File-Descriptor (`VNode/libproc` `FREAD` + `FWRITE`) Evidence

    public static func detectOpenDescriptorTransfer(
        actor: ProcessInfoRecord,
        sourcePath: String,
        vault: ProtectedVault,
        sourceAccessAuthorized: Bool,
        writableDestinationPaths: [String],
        snapshot: TransferDestinationSnapshot,
        homeDirectory _: String
    ) -> TransferObservation? {
        guard !writableDestinationPaths.isEmpty else { return nil }
        let normHome = snapshot.homeDirectory
        // A hidden component such as .ssh needs no rewriting. Avoid a full string search
        // and Foundation trimming for absolute vnode paths with an ordinary filename.
        let normSource: String
        if sourcePath.hasPrefix("/"),
           let last = sourcePath.utf8.last, last > 32, last < 127, last != UInt8(ascii: "/"),
           !sourcePath.hasPrefix("/private/"), !sourcePath.hasPrefix("/System/Volumes/"),
           !sourcePath.hasPrefix(PolicyEngine.localSnapshotsRoot) {
            normSource = sourcePath
        } else {
            normSource = PolicyEngine.normalizePath(sourcePath, homeDirectory: normHome)
        }

        var bestObservation: TransferObservation?

        for rawDest in writableDestinationPaths {
            let normDest = normalizeDestinationPath(rawDest, homeDirectory: normHome)
            guard !normDest.isEmpty, normDest != normSource else { continue }
            guard let destination = snapshot.classifyNormalized(normDest) else { continue }

            // 1. Account for verified system backups (`backupd`) & normal background cloud sync daemons
            if shouldIgnoreAsBackupOrRoutineSync(
                actor: actor,
                vault: vault,
                sourcePath: normSource,
                destination: destination
            ) {
                continue
            }

            // 2. Skip if the protected vault itself is stored inside that exact sync/mount root
            if PolicyEngine.pathMatchesVaultPrefix(normSource, vaultPrefix: destination.rootPath) {
                continue
            }

            // 3. Check artifact/filename match between open protected source and writable destination FD
            let filenameMatches = destinationFilenameCorrespondsToSource(
                sourcePath: normSource,
                destinationPath: normDest
            )

            let confidence: TransferConfidence
            let basis: TransferEvidenceBasis
            if filenameMatches {
                confidence = .medium
                basis = .matchedOpenDescriptors
            } else {
                // Reject unrelated simultaneous writes (e.g. Chrome holding Cookies open while downloading invoice.pdf
                // to a USB drive, Finder holding a workspace file open while copying vacation.jpg, or a rule-allowed
                // tool writing an unrelated filename). Only record low-confidence concurrent write evidence when the
                // process is an UNAUTHORIZED non-owner holding an actual secret/credential vault open!
                if sourceAccessAuthorized
                    || vault.category == .agentWorkspace
                    || isAppleDesktopFileManager(actor) {
                    continue
                }
                confidence = .low
                basis = .concurrentWriteDescriptor
            }

            let deliveryState: TransferDeliveryState
            switch destination.kind {
            case .cloudSyncFolder:
                deliveryState = .localSyncFolderWriteUnconfirmedUpload
            case .networkShare:
                deliveryState = .mountedShareWriteObserved
            case .removableMedia, .systemBackup:
                deliveryState = .localRemovableWriteObserved
            }

            let candidate = TransferObservation(
                sourcePath: normSource,
                sourceVaultID: vault.id,
                sourceVaultName: vault.name,
                destinationPath: normDest,
                destinationRootPath: destination.rootPath,
                destinationLabel: destination.displayName,
                destinationKind: destination.kind,
                providerOrFilesystem: destination.providerOrFilesystem,
                volumeIdentifier: destination.volumeIdentifier,
                isApprovedDestination: snapshot.isApproved(destination),
                confidence: confidence,
                evidenceBasis: basis,
                deliveryState: deliveryState
            )

            if candidate.confidence == .medium && !candidate.isApprovedDestination { return candidate }
            if let best = bestObservation {
                if candidate.confidence < best.confidence { continue }
                if candidate.confidence == best.confidence && (!best.isApprovedDestination || candidate.isApprovedDestination) {
                    continue
                }
            }
            bestObservation = candidate
        }

        return bestObservation
    }

    // MARK: - Backup, Normal Sync & Filename Correspondence Helpers

    public static func shouldIgnoreAsBackupOrRoutineSync(
        actor: ProcessInfoRecord,
        vault: ProtectedVault,
        sourcePath: String,
        destination: DetectedTransferDestination
    ) -> Bool {
        // Never suppress Canary decoy tripwires
        if vault.category == .canaryTrap || vault.id == "canary.honeypot" {
            return false
        }

        let sig = actor.codeSignature
        let bundleID = sig.bundleID ?? ""
        let isVerifiedApplePlatform = sig.isSigned
            && sig.isValid
            && sig.isApplePlatformBinary
            && !sig.isAdHoc
            && !actor.hasInjectionOrDebugAbuse
            && actor.supplyChainManager == nil

        // A. Verified Apple Time Machine backup service (`backupd` / `backupd-helper`)
        if isVerifiedApplePlatform && (
            bundleID.hasPrefix("com.apple.backupd")
            || actor.executablePath.hasPrefix("/System/Library/CoreServices/backupd.bundle/")
        ) {
            return true
        }

        // B. Normal macOS iCloud / FileProvider background sync daemons (`bird`, `cloudd`, `fileproviderd`, `SafariBookmarksSyncAgent`, etc.)
        if destination.kind == .cloudSyncFolder && isVerifiedApplePlatform && actor.ppid == 1 {
            let appleSyncBundles = [
                "com.apple.bird",
                "com.apple.cloudd",
                "com.apple.FileProvider",
                "com.apple.SafariBookmarksSyncAgent",
                "com.apple.Notes",
                "com.apple.accountsd",
                "com.apple.imagent",
                "com.apple.IMDPersistenceAgent"
            ]
            if appleSyncBundles.contains(where: { bundleID.hasPrefix($0) }) {
                return true
            }
        }

        // C. Verified third-party cloud sync clients (`Dropbox`, `OneDrive`, `Google Drive`, `Box`, `Proton Drive`, `Nextcloud`, etc.)
        //    reading their own OAuth token from macOS Keychain (`pm.keychain`) while syncing files inside their own managed sync folder.
        if destination.kind == .cloudSyncFolder,
           vault.id == "pm.keychain",
           sig.hasVerifiedDeveloperTeam,
           !actor.hasInjectionOrDebugAbuse,
           actor.supplyChainManager == nil,
           !bundleID.isEmpty,
           destination.syncOwnerBundlePrefixes.contains(where: { bundleID.hasPrefix($0) }) {
            let destBase = ProcessInspector.fastLastPathComponent(destination.rootPath).lowercased()
            let srcBase = ProcessInspector.fastLastPathComponent(sourcePath).lowercased()
            if !srcBase.isEmpty && destBase != srcBase {
                return true
            }
        }

        return false
    }

    private static func isAppleDesktopFileManager(_ actor: ProcessInfoRecord) -> Bool {
        guard actor.codeSignature.isSigned,
              actor.codeSignature.isValid,
              actor.codeSignature.isApplePlatformBinary,
              !actor.codeSignature.isAdHoc else {
            return false
        }
        return actor.executablePath.hasPrefix("/System/Library/CoreServices/Finder.app/")
            || actor.executablePath.hasPrefix("/System/Library/PrivateFrameworks/DesktopServicesPriv.framework/")
    }

    public static func destinationFilenameCorrespondsToSource(
        sourcePath: String,
        destinationPath: String
    ) -> Bool {
        let rawSourceBase = ProcessInspector.fastLastPathComponent(sourcePath)
        let rawDestBase = ProcessInspector.fastLastPathComponent(destinationPath)
        guard !rawSourceBase.isEmpty, rawSourceBase != "/",
              !rawDestBase.isEmpty, rawDestBase != "/" else {
            return false
        }
        if rawSourceBase == rawDestBase {
            return true
        }

        let cleanSource = canonicalizeTransferArtifactName(rawSourceBase)
        let cleanDest = canonicalizeTransferArtifactName(rawDestBase)
        guard !cleanSource.isEmpty, !cleanDest.isEmpty else { return false }

        if cleanSource == cleanDest {
            return true
        }

        // Check stem match before archive/copy suffix (e.g. `id_ed25519` -> `id_ed25519.bak` or `login.keychain-db` -> `login.keychain-db.zip`)
        if cleanSource.count >= 5, !genericCommonStems.contains(cleanSource) {
            if cleanDest.hasPrefix(cleanSource + ".") || cleanDest.hasPrefix(cleanSource + "-") || cleanDest.hasPrefix(cleanSource + "_") {
                return true
            }
        }

        return false
    }

    /// Strips Finder duplicate markers (`id_ed25519 copy`, `keys copy 2.pem`, `plik kopia.pem`),
    /// `rsync` dot-temp wrappers (`.id_ed25519.a8F12z`), and partial-write extensions (`.tmp`, `.part`, `.download`, `.crdownload`, `.sb-*`)
    /// using zero-regex character scanning so hot-path FD checks allocate zero ICU `NSRegularExpression` objects.
    public static func canonicalizeTransferArtifactName(_ rawName: String) -> String {
        guard !rawName.isEmpty else { return "" }
        var start = rawName.startIndex
        var end = rawName.endIndex
        while start < end && (rawName[start] == " " || rawName[start] == "\t") {
            start = rawName.index(after: start)
        }
        while end > start {
            let prev = rawName.index(before: end)
            if rawName[prev] == " " || rawName[prev] == "\t" {
                end = prev
            } else {
                break
            }
        }
        guard start < end else { return "" }

        // Fast path for normal filenames without leading dot, temp suffixes, or Finder copy spaces (>98% of files)
        let slice = rawName[start..<end]
        let hasDot = slice.contains(".")
        let hasSpace = slice.contains(" ")
        if !hasDot && !hasSpace {
            return slice.lowercased()
        }

        var name = String(slice)

        // 1. rsync / atomic save hidden temp pattern: `.filename.XXXXXX`
        if name.utf8.first == UInt8(ascii: "."), let lastDot = name.lastIndex(of: "."), lastDot > name.startIndex {
            let suffix = name[name.index(after: lastDot)...]
            let middle = name[name.index(after: name.startIndex)..<lastDot]
            if !middle.isEmpty && suffix.count >= 5 && suffix.count <= 10
                && suffix.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) }) {
                name = String(middle)
            }
        }

        // 2. Strip temporary download / atomic-save extensions without regex
        if hasDot {
            let lowerCheck = name.lowercased()
            for tempExt in [".crdownload", ".download", ".partial", ".part", ".tmp", ".temp", ".atomic"] {
                if lowerCheck.hasSuffix(tempExt), name.count > tempExt.count {
                    name = String(name.dropLast(tempExt.count))
                    break
                }
            }
            if let sbRange = lowerCheck.range(of: ".sb-"), sbRange.lowerBound > lowerCheck.startIndex {
                let afterSB = lowerCheck[sbRange.upperBound...]
                let hexPrefixCount = afterSB.prefix {
                    ($0 >= "0" && $0 <= "9") || ($0 >= "a" && $0 <= "f")
                }.count
                if hexPrefixCount >= 6 {
                    let keepCount = lowerCheck.distance(from: lowerCheck.startIndex, to: sbRange.lowerBound)
                    name = String(name.prefix(keepCount))
                }
            }
        }

        // 3. Strip Finder duplicate suffixes (` copy`, ` copy 2`, ` kopia`, ` kopia 2`) without regex
        if hasSpace {
            let dotIdx = name.lastIndex(of: ".")
            let hasExt = dotIdx != nil && dotIdx! > name.startIndex
            var stem = hasExt ? String(name[..<dotIdx!]) : name
            let ext = hasExt ? String(name[name.index(after: dotIdx!)...]) : ""

            if let stripped = stripFinderCopySuffix(from: stem) {
                stem = stripped
            }
            return (ext.isEmpty ? stem : "\(stem).\(ext)").lowercased()
        }

        return name.lowercased()
    }

    private static func stripFinderCopySuffix(from stem: String) -> String? {
        var working = stem[...]
        // Optional trailing ` <digits>` (e.g. ` copy 2`)
        var digitEnd = working.endIndex
        var digitCount = 0
        while digitEnd > working.startIndex {
            let prev = working.index(before: digitEnd)
            let ch = working[prev]
            if ch >= "0" && ch <= "9" {
                digitEnd = prev
                digitCount += 1
            } else {
                break
            }
        }
        if digitCount > 0 && digitEnd > working.startIndex {
            let beforeDigits = working.index(before: digitEnd)
            if working[beforeDigits] == " " {
                working = working[..<beforeDigits]
            }
        }

        let lowerWorking = working.lowercased()
        for word in [" copy", " kopia"] {
            if lowerWorking.hasSuffix(word), working.count > word.count {
                let keep = working.count - word.count
                return String(working.prefix(keep))
            }
        }
        return nil
    }

    // MARK: - Command Destination Operand Parser

    private static func extractCommandDestinationPaths(
        processName: String,
        arguments: [String],
        source: String,
        cwd: String?,
        homeDirectory: String
    ) -> [String] {
        let lower = processName.lowercased()
        let tokens = Array(arguments.dropFirst())
        guard !tokens.isEmpty else { return [] }

        func resolveToken(_ raw: String) -> String? {
            var cleaned = raw.trimmingCharacters(in: CharacterSet(charactersIn: "\"' \t"))
            guard !cleaned.isEmpty, !cleaned.hasPrefix("-") else { return nil }
            if cleaned.contains("://") { return nil }
            if let colon = cleaned.firstIndex(of: ":"),
               !cleaned.hasPrefix("/"), !cleaned.hasPrefix("~"), !cleaned.hasPrefix(".") {
                let before = cleaned[..<colon]
                if !before.contains("/") { return nil }
            }
            if cleaned == "~" {
                cleaned = homeDirectory
            } else if cleaned.hasPrefix("~/") {
                cleaned = homeDirectory + String(cleaned.dropFirst(1))
            } else if cleaned.hasPrefix("$HOME/") {
                cleaned = homeDirectory + String(cleaned.dropFirst("$HOME".count))
            } else if cleaned.hasPrefix("${HOME}/") {
                cleaned = homeDirectory + String(cleaned.dropFirst("${HOME}".count))
            } else if !cleaned.hasPrefix("/") {
                guard let base = cwd, !base.isEmpty else { return nil }
                cleaned = base == "/" ? "/\(cleaned)" : "\(base)/\(cleaned)"
            }
            return normalizeDestinationPath(cleaned, homeDirectory: homeDirectory)
        }

        func matchesSource(_ token: String) -> Bool {
            resolveToken(token) == source
        }

        if positionalCopyTools.contains(lower) {
            var positional: [String] = []
            var targetDirOpt: String?
            var afterDoubleDash = false
            var idx = 0
            let optsWithValue: Set<String> = ["-t", "--target-directory", "-S", "--suffix", "--backup", "--log-file", "--config"]
            while idx < tokens.count {
                let tok = tokens[idx]
                if !afterDoubleDash && tok == "--" {
                    afterDoubleDash = true
                } else if !afterDoubleDash && (tok == "-t" || tok == "--target-directory"), lower != "rsync", idx + 1 < tokens.count {
                    targetDirOpt = tokens[idx + 1]
                    idx += 1
                } else if !afterDoubleDash && tok.hasPrefix("--target-directory=") {
                    targetDirOpt = String(tok.dropFirst("--target-directory=".count))
                } else if !afterDoubleDash && tok.hasPrefix("-") && tok.count > 1 {
                    if optsWithValue.contains(tok) && lower != "rsync" { idx += 1 }
                } else {
                    positional.append(tok)
                }
                idx += 1
            }
            if let explicitDir = targetDirOpt, let resolved = resolveToken(explicitDir) {
                return positional.contains(where: matchesSource) ? [resolved] : []
            }
            if lower == "rclone" {
                guard positional.count == 3,
                      ["copy", "copyto", "move", "moveto", "sync"].contains(positional[0]) else { return [] }
                positional.removeFirst()
            }
            guard positional.dropLast().contains(where: matchesSource),
                  let last = positional.last, let resolved = resolveToken(last) else {
                return []
            }
            return [resolved]
        }

        if lower == "dd" {
            guard tokens.contains(where: { $0.hasPrefix("if=") && matchesSource(String($0.dropFirst(3))) }) else { return [] }
            for tok in tokens where tok.hasPrefix("of=") {
                if let resolved = resolveToken(String(tok.dropFirst(3))) {
                    return [resolved]
                }
            }
            return []
        }

        if lower == "tar" || lower == "bsdtar" || lower == "gtar" {
            guard tokens.contains(where: matchesSource),
                  tokens.enumerated().contains(where: { idx, token in
                      token == "--create" || token == "--append" || token == "--update"
                          || ((idx == 0 || token.hasPrefix("-")) && !token.hasPrefix("--")
                              && token.prefix(while: { $0 != "f" }).contains(where: { "cru".contains($0) }))
                  }) else { return [] }
            for (idx, tok) in tokens.enumerated() {
                if (tok == "-f" || tok == "--file"), idx + 1 < tokens.count {
                    if let resolved = resolveToken(tokens[idx + 1]) { return [resolved] }
                } else if tok.hasPrefix("--file=") {
                    if let resolved = resolveToken(String(tok.dropFirst("--file=".count))) { return [resolved] }
                } else if !tok.hasPrefix("--") && tok.contains("f") {
                    // Handle `tar cf /Volumes/USB/keys.tar ~/.ssh` or `tar -czf /Volumes/USB/keys.tgz ~/.ssh`
                    let isBundleFlags = tok.hasPrefix("-") || idx == 0
                    if isBundleFlags, let fPos = tok.firstIndex(of: "f") {
                        let attached = String(tok[tok.index(after: fPos)...])
                        if !attached.isEmpty, let resolved = resolveToken(attached) {
                            return [resolved]
                        } else if idx + 1 < tokens.count, let resolved = resolveToken(tokens[idx + 1]) {
                            return [resolved]
                        }
                    }
                }
            }
            return []
        }

        if lower == "zip" || lower == "7z" || lower == "7za" || lower == "7zr" {
            let nonFlags = tokens.filter { !$0.hasPrefix("-") }
            let archiveIdx = (lower == "zip") ? 0 : 1 // `zip out.zip src` vs `7z a out.7z src`
            guard nonFlags.count > archiveIdx + 1,
                  lower == "zip" || ["a", "u"].contains(nonFlags[0]),
                  nonFlags.dropFirst(archiveIdx + 1).contains(where: matchesSource),
                  let resolved = resolveToken(nonFlags[archiveIdx]) else {
                return []
            }
            return [resolved]
        }

        if lower == "hdiutil" {
            guard tokens.first?.lowercased() == "create", tokens.dropLast().contains(where: matchesSource),
                  let last = tokens.last, let resolved = resolveToken(last) else {
                return []
            }
            return [resolved]
        }

        if inlineShellNames.contains(lower), let cIdx = tokens.firstIndex(of: "-c"), cIdx + 1 < tokens.count {
            let script = tokens[cIdx + 1]
            return script.components(separatedBy: CharacterSet(charactersIn: ";&|\n")).flatMap { clause in
                let parts = splitShellWords(clause)
                guard let command = parts.first else { return [String]() }
                let cmd = ProcessInspector.fastLastPathComponent(command).lowercased()
                if positionalCopyTools.contains(cmd) || archiveOutputTools.contains(cmd) || cmd == "dd" {
                    return extractCommandDestinationPaths(processName: cmd, arguments: parts, source: source,
                                                          cwd: cwd, homeDirectory: homeDirectory)
                }
                guard let redirect = clause.firstIndex(of: ">"),
                      splitShellWords(String(clause[..<redirect])).dropFirst().contains(where: matchesSource)
                else { return [] }
                return extractInlineShellRedirectTargets(in: clause, cwd: cwd, homeDirectory: homeDirectory)
            }
        }

        return []
    }

    private static func extractInlineShellRedirectTargets(
        in script: String,
        cwd: String?,
        homeDirectory: String
    ) -> [String] {
        var found: [String] = []

        // 1. Check shell output redirections (`> /Volumes/USB/out`, `>> "~/Library/CloudStorage/Dropbox/key"`)
        var searchRange = script.startIndex..<script.endIndex
        while let gt = script.range(of: ">", range: searchRange) {
            var after = gt.upperBound
            if after < script.endIndex && script[after] == ">" {
                after = script.index(after: after)
            }
            searchRange = after..<script.endIndex
            // Ignore fd duplications like `2>&1`
            while after < script.endIndex && (script[after] == " " || script[after] == "\t") {
                after = script.index(after: after)
            }
            guard after < script.endIndex, script[after] != "&" else { continue }

            let token: String
            if script[after] == "\"" || script[after] == "'" {
                let quote = script[after]
                let contentStart = script.index(after: after)
                if let endQuote = script[contentStart...].firstIndex(of: quote) {
                    token = String(script[contentStart..<endQuote])
                } else {
                    continue
                }
            } else {
                let end = script[after...].firstIndex(where: { " \t\r\n;|&)".contains($0) }) ?? script.endIndex
                token = String(script[after..<end])
            }
            guard !token.isEmpty, token != "/dev/null" else { continue }
            var expanded = token
            if !expanded.hasPrefix("/") && !expanded.hasPrefix("~") && !expanded.hasPrefix("$HOME") && !expanded.hasPrefix("${HOME}") {
                if let base = cwd, !base.isEmpty {
                    expanded = base == "/" ? "/\(expanded)" : "\(base)/\(expanded)"
                } else {
                    continue
                }
            }
            let norm = normalizeDestinationPath(expanded, homeDirectory: homeDirectory)
            if norm.hasPrefix("/"), !found.contains(norm) {
                found.append(norm)
            }
        }

        return found
    }

    private static func splitShellWords(_ text: String) -> [String] {
        var words: [String] = []
        var current = ""
        var activeQuote: Character?
        for ch in text {
            if let q = activeQuote {
                if ch == q {
                    activeQuote = nil
                } else {
                    current.append(ch)
                }
            } else if ch == "\"" || ch == "'" {
                activeQuote = ch
            } else if ch == " " || ch == "\t" {
                if !current.isEmpty {
                    words.append(current)
                    current.removeAll(keepingCapacity: true)
                }
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty {
            words.append(current)
        }
        return words
    }
}
